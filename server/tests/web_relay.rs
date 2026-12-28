//! The browser entrance end to end (doc 63 §8, §3.13), with the real server and
//! relay programs, a simulated browser and simulated devices, all on loopback.

mod ports;

use hbb_common::{
    protobuf::Message as _,
    qrd_web_ticket::{sign_login, verify_login, verify_ticket, WebTicket},
    rendezvous_proto::{
        rendezvous_message::Union, LocalAddr, PunchHoleRequest, RegisterPeer, RegisterPk,
        RelayResponse, RendezvousMessage, RequestRelay,
    },
    tokio::runtime::Runtime,
    AddrMangle,
};
use ports::Ports;
use qrdeskserver::{
    account,
    database::{Database, OpenMode, User},
    qrd, totp,
    web::relay::{
        ANSWER_TIMEOUT, CHECK_EVERY, FIRST_FRAME, HEARTBEAT_WAIT, RELAY_TIMEOUT, STOP_WAIT,
    },
};
use serde_json::{json, Value};
use sodiumoxide::crypto::sign;
use std::{
    collections::HashSet,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant, SystemTime},
};
use tungstenite::{Message, WebSocket};

const HOST: &str = "control.example.test";
/// What the API's certificate names, in the tests that load one.
const API_HOST: &str = "rd.example.org";
const WILDCARD: &str = "*.example.test";
const API_SIBLING: &str = "rd.example.test";
/// What a busy machine may take on top of the time the product allows itself: a wait here ends
/// after both, so it is the product that gives up first and says why. A quick machine never gets
/// near it.
const SLACK: Duration = Duration::from_secs(30);
/// The steps up to `open`, each as long as the server may take for it.
const TO_ANSWER: Duration = HEARTBEAT_WAIT.saturating_add(ANSWER_TIMEOUT);
const TO_RELAY: Duration = RELAY_TIMEOUT.saturating_mul(2);
const PW: &str = "correct horse battery";
type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

// ------------------------------------------------------------------ the programs

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Server {
    port: u16,
    web: u16,
    pk: sign::PublicKey,
    key: String,
    db: Database,
    rt: Runtime,
    child: Killed,
    _relay: Killed,
    /// Nobody else takes them meanwhile, also not between a stop and the next start.
    _ports: Ports,
    dir: PathBuf,
    env: Vec<(String, String)>,
}

/// One directory for the whole run: the key file is named by the environment, for this program
/// and the servers it starts. The key is there from the beginning. Left to the first account
/// that needs it, two tests at a time would make it, and one of them fail.
fn home() -> &'static Path {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        sodiumoxide::init().unwrap();
        let key = d.path().join("secret.key");
        std::fs::write(&key, sodiumoxide::randombytes::randombytes(32)).unwrap();
        std::env::set_var("QRD_SECRET_KEY", key);
        d
    })
    .path()
}

/// Held while ports are tried and while a program is started: one started in between can inherit
/// a socket of the trial (macOS marks them close-on-exec only after making them), and the port
/// then stays in use for as long as it runs.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Nine ports in a row; the server's is the third.
fn free_ports() -> Ports {
    let _one = one_at_a_time();
    ports::take()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// `product`: how long the product may take for it by its own limits; [`SLACK`] comes on top.
#[track_caller]
fn until<T>(what: &str, product: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let t0 = Instant::now();
    loop {
        if let Some(x) = f() {
            return x;
        }
        let waited = t0.elapsed();
        assert!(waited < product + SLACK, "waited {waited:.1?} for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A self-signed pair for `name`: `<file>.pem` and `<file>.key`.
fn write_cert(dir: &Path, file: &str, name: &str) {
    let kp = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    std::fs::write(dir.join(format!("{file}.pem")), c.pem()).unwrap();
    std::fs::write(dir.join(format!("{file}.key")), kp.serialize_pem()).unwrap();
}

/// Starts QRDeskServer in `dir`, whose main port is `port`.
fn launch(dir: &Path, port: u16, env: &[(&str, &str)]) -> Killed {
    let web = port + 6;
    let out = |f: &str| {
        Stdio::from(
            std::fs::File::options()
                .create(true)
                .append(true)
                .open(dir.join(f))
                .unwrap(),
        )
    };
    let mut c = Command::new(env!("CARGO_BIN_EXE_QRDeskServer"));
    c.current_dir(dir)
        .args(["-p", &port.to_string(), "-b", "127.0.0.1"])
        .args(["-r", &format!("127.0.0.1:{}", port + 1)])
        // Its check of itself ends the server when it had no answer for 12 s, and it takes a computer that
        // stood still for that. Every session is gone then, which is nothing that is tested here.
        // 服务端的自检 12 秒没有应答就退出，整机停顿也会算进去，会话随之全断；这里测的不是它。
        .env("TEST_HBBS", "no")
        .env("QRD_PLAIN_API", "full")
        .env("QRD_TLS_DIR", dir.join("tls"))
        .env("QRD_WEB_PORT", web.to_string())
        .env("QRD_WEB_TLS_CERT", dir.join("web.pem"))
        .env("QRD_WEB_TLS_KEY", dir.join("web.key"))
        .env("QRD_BACKUP_DIR", dir.join("backup"))
        .stdout(out("server.log"))
        .stderr(out("server.err"));
    for (k, v) in env {
        match *k {
            // The entrance on the server's own port, so far above the main one.
            "SAME_PORT" => {
                let p = port + v.parse::<u16>().unwrap();
                c.env("QRD_WEB_PORT", p.to_string())
            }
            "ONE_DOMAIN" => continue,
            _ => c.env(k, v),
        };
    }
    let _one = one_at_a_time();
    Killed(c.spawn().unwrap())
}

/// What both programs said so far.
fn said(dir: &Path) -> String {
    ["server.log", "server.err", "relay.log", "relay.err"]
        .map(|f| std::fs::read_to_string(dir.join(f)).unwrap_or_default())
        .concat()
}

/// Whether one of the ports was in use after all. Nothing else is worth another try.
fn port_taken(dir: &Path) -> bool {
    said(dir).contains("Address already in use")
}

fn start(name: &str, env: &[(&str, &str)]) -> Server {
    start_on(name, env, free_ports)
}

/// `start`, with ports from `pick`; again with others while one of them turns out to be in use.
fn start_on(name: &str, env: &[(&str, &str)], mut pick: impl FnMut() -> Ports) -> Server {
    const TRIES: usize = 5;
    // Before anything else: not every test has called it.
    home();
    for n in 1..=TRIES {
        let ports = pick();
        let base = ports.base;
        if let Some(srv) = try_start(name, env, ports) {
            return srv;
        }
        let dir = home().join(name);
        eprintln!("{name}: a port from {base} on is in use, try {n}");
        assert!(n < TRIES, "{name}: ports in use {n} times: {}", said(&dir));
        std::fs::remove_dir_all(dir).unwrap();
    }
    unreachable!()
}

/// `None` if a port was in use; any other failure ends the test.
fn try_start(name: &str, env: &[(&str, &str)], ports: Ports) -> Option<Server> {
    let dir = home().join(name);
    std::fs::create_dir(&dir).unwrap();
    // Both under one domain, the entrance's a wildcard; otherwise two that have nothing in common.
    let one = env.iter().any(|(k, _)| *k == "ONE_DOMAIN");
    write_cert(&dir, "web", if one { WILDCARD } else { HOST });
    write_cert(&dir, "api", if one { API_SIBLING } else { API_HOST });
    let port = ports.base + 2;
    let web = port + 6;
    let out = |f: &str| Stdio::from(std::fs::File::create(dir.join(f)).unwrap());
    let mut child = launch(&dir, port, env);
    // Until `ready`, a port in use, or a program that has ended.
    let wait = |what: &str, programs: &mut [&mut Killed], ready: &dyn Fn() -> bool| {
        until(what, Duration::ZERO, || {
            if port_taken(&dir) {
                return Some(false);
            }
            if ready() {
                return Some(true);
            }
            for p in programs.iter_mut() {
                if let Some(end) = p.0.try_wait().unwrap() {
                    // It may have said so just now.
                    if port_taken(&dir) {
                        return Some(false);
                    }
                    panic!("{name}: {end} before {what}: {}", said(&dir));
                }
            }
            None
        })
    };
    let read_key = || {
        std::fs::read_to_string(dir.join("id_ed25519.pub"))
            .ok()
            .map(|k| k.trim().to_owned())
            .filter(|k| k.len() >= 44)
    };
    if !wait("the server's key", &mut [&mut child], &|| {
        read_key().is_some()
    }) {
        return None;
    }
    let key = read_key().unwrap();
    let one = one_at_a_time();
    let relay = Command::new(env!("CARGO_BIN_EXE_QRDeskRelay"))
        .current_dir(&dir)
        .args(["-p", &(port + 1).to_string(), "-b", "127.0.0.1", "-k", &key])
        .stdout(out("relay.log"))
        .stderr(out("relay.err"))
        .spawn()
        .unwrap();
    let mut relay = Killed(relay);
    drop(one);
    let set = |k: &str| env.iter().rev().find(|x| x.0 == k).map(|x| x.1);
    let mut open = vec![port, port + 1, port - 2];
    if set("QRD_TLS_PORT") != Some("0") {
        open.push(port + 4);
    }
    for p in open {
        let what = format!("{name}: port {p} (main {port})");
        if !wait(&what, &mut [&mut child, &mut relay], &|| {
            TcpStream::connect(("127.0.0.1", p)).is_ok()
        }) {
            return None;
        }
    }
    // The entrance opens last, or says why not.
    if set("QRD_WEB") == Some("Y")
        && !wait("the entrance", &mut [&mut child, &mut relay], &|| {
            let log = said(&dir);
            log.contains("browser entrance listening")
                || log.contains("browser entrance not served")
        })
    {
        return None;
    }
    let rt = Runtime::new().unwrap();
    let db = rt
        .block_on(Database::open(
            dir.join("db_v2.sqlite3").to_str().unwrap(),
            OpenMode::Existing,
        ))
        .unwrap();
    let pk = sign::PublicKey::from_slice(&base64::decode(&key).unwrap()).unwrap();
    Some(Server {
        port,
        web,
        pk,
        key,
        db,
        rt,
        child,
        _relay: relay,
        _ports: ports,
        dir,
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    })
}

impl Server {
    /// Starts it again after it has ended.
    fn again(&mut self) {
        let env: Vec<_> = self
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.child = launch(&self.dir, self.port, &env);
        until("the entrance", Duration::ZERO, || tls(self.web, HOST).ok());
    }

    /// Asks it to stop, as systemd does; returns when it has.
    fn stop(&mut self) {
        let pid = self.child.0.id().to_string();
        assert!(Command::new("kill").arg(&pid).status().unwrap().success());
        until("the end of the server", STOP_WAIT, || {
            self.child.0.try_wait().unwrap()
        });
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }

    /// Resident memory of the server, in KiB.
    fn rss(&self) -> u64 {
        let _one = one_at_a_time();
        let o = Command::new("ps")
            .args(["-o", "rss=", "-p", &self.child.0.id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().parse().unwrap()
    }

    /// An account with two-step verification on, and its secret.
    fn account(&self, name: &str) -> (User, Vec<u8>) {
        self.rt.block_on(async {
            let h = account::hash_password(PW).unwrap();
            self.db.insert_user(name, &h, false).await.unwrap();
            let u = self.db.get_user_by_name(name).await.unwrap().unwrap();
            let past = now_secs() - 300;
            let bind = totp::issue_bind_code(&self.db, &u.guid, past)
                .await
                .unwrap();
            let e = totp::begin_bind(&self.db, &u.guid, name, &bind, past)
                .await
                .unwrap();
            let key = unbase32(&e.secret);
            let code = totp::code_at(&key, totp::step_of(past)).unwrap();
            totp::confirm_bind(&self.db, &u.guid, &bind, &code, past)
                .await
                .unwrap();
            (u, key)
        })
    }

    /// A signed-in session of `u`, as the login handler stores it.
    fn session(&self, u: &User) -> String {
        let t = account::generate_token();
        assert!(self
            .rt
            .block_on(self.db.insert_webctl_session(&t, u, "test"))
            .unwrap());
        t
    }

    fn own(&self, d: &Device, u: &User) {
        self.rt
            .block_on(self.db.set_peer_user(&d.id, Some(&u.guid)))
            .unwrap();
    }
}

fn unbase32(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|x| *x == c)
            .unwrap();
        acc = acc << 5 | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

// ------------------------------------------------------------------ frames

fn put_frame(s: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    s.write_all(&head(data.len()))?;
    s.write_all(data)
}

fn head(n: usize) -> Vec<u8> {
    let used = match n {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3f_ffff => 3,
        _ => 4,
    };
    ((n as u32) << 2 | (used - 1) as u32).to_le_bytes()[..used].to_vec()
}

fn get_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b[..1])?;
    let more = (b[0] & 3) as usize;
    s.read_exact(&mut b[1..=more])?;
    let mut v = vec![0u8; (u32::from_le_bytes(b) >> 2) as usize];
    s.read_exact(&mut v)?;
    Ok(v)
}

fn put_msg(s: &mut TcpStream, m: &RendezvousMessage) {
    put_frame(s, &m.write_to_bytes().unwrap()).unwrap();
}

// ------------------------------------------------------------------ a device

/// What a device does once it is at the relay.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    /// Says its name and page key, then sends back what it gets.
    Echo,
    /// Sends 16 MiB frames as fast as they are taken.
    Flood,
    /// Announces 16 MiB, sends nothing of it.
    Announce,
    /// Announces more than any frame may have.
    TooLong,
    /// Never answers.
    Silent,
    /// Answers that it does not want to.
    Refuse,
    /// `Echo`, but answers a second late.
    Late,
    /// Comes to the relay and says nothing.
    Mute,
}

struct Device {
    id: String,
    pk: sign::PublicKey,
    sk: sign::SecretKey,
    tickets: mpsc::Receiver<WebTicket>,
    /// Bytes given to the relay connection by `Flood`.
    sent: Arc<AtomicU64>,
    /// How many relay connections of `Flood` are open.
    floods: Arc<AtomicU64>,
    does: Arc<Mutex<Does>>,
    /// The relay it names instead of the one it was told.
    relay: Arc<Mutex<Option<String>>>,
}

/// The LAN address devices report.
const LAN: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4567);
const FLOOD_FRAME: usize = 16 * 1024 * 1024;

/// The first `n` bytes of the test pattern. Made once: 16 MiB take an unoptimized test up to
/// seconds on a busy machine, and a device that makes them only when asked is silent meanwhile.
fn pattern(n: usize) -> &'static [u8] {
    static ALL: OnceLock<Vec<u8>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        let byte = |i: usize| (i * 31 + i / 65521) as u8;
        (0..FLOOD_FRAME).map(byte).collect()
    });
    &all[..n]
}

impl Device {
    /// Registers and, if `stay`, keeps itself online.
    fn new(srv: &Server, id: &str, stay: bool) -> Device {
        let (pk, sk) = sign::gen_keypair();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.connect(("127.0.0.1", srv.port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: id.to_owned(),
            uuid: id.as_bytes().to_vec().into(),
            pk: pk.0.to_vec().into(),
            ..Default::default()
        });
        let m = m.write_to_bytes().unwrap();
        let mut buf = [0u8; 2048];
        // Sent again when nothing comes, like QRDesk: the answer waits for the database.
        let (t0, mut sent) = (Instant::now(), None::<Instant>);
        let n = loop {
            if sent.map_or(true, |at| at.elapsed() > Duration::from_secs(3)) {
                sent = Some(Instant::now());
                let _ = udp.send(&m);
            }
            match udp.recv(&mut buf) {
                Ok(n) => break n,
                Err(e) => assert!(
                    t0.elapsed() < SLACK,
                    "{id}: no answer to RegisterPk after {:.1?}: {e}",
                    t0.elapsed()
                ),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let a = RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap();
        assert!(matches!(a.union, Some(Union::RegisterPkResponse(_))));
        let (tx, tickets) = mpsc::channel();
        let d = Device {
            id: id.to_owned(),
            pk,
            sk,
            tickets,
            sent: Default::default(),
            floods: Default::default(),
            does: Arc::new(Mutex::new(Does::Echo)),
            relay: Default::default(),
        };
        if stay {
            let w = Worker {
                id: d.id.clone(),
                server: ("127.0.0.1", srv.port).into_addr(),
                server_pk: srv.pk,
                key: srv.key.clone(),
                tx,
                sent: d.sent.clone(),
                floods: d.floods.clone(),
                does: d.does.clone(),
                relay: d.relay.clone(),
            };
            std::thread::spawn(move || w.run(udp));
        }
        d
    }

    /// The signed heartbeat, with the capability (doc 63 §3.6).
    fn beat(&self, srv: &Server, web: Value) {
        let mut body = json!({"id": self.id});
        if !web.is_null() {
            body["qrd_web"] = web;
        }
        self.post(srv, "/api/heartbeat", &body);
    }

    fn post(&self, srv: &Server, path: &str, body: &Value) {
        let body = body.to_string();
        let ts = now_secs().to_string();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let m = qrd::request_message_v2("POST", path, &ts, &nonce, body.as_bytes());
        let sig = base64::encode(sign::sign_detached(&m, &self.sk).to_bytes());
        let mut s = TcpStream::connect(("127.0.0.1", srv.port - 2)).unwrap();
        let hs = [
            ("content-type", "application/json"),
            ("x-qrd-id", &self.id),
            ("x-qrd-ts", &ts),
            ("x-qrd-nonce", &nonce),
            ("x-qrd-sig2", &sig),
        ];
        let (status, _, text) = http(&mut s, "POST", path, &hs, Some(&body));
        assert_eq!(status, 200, "{path}: {text}");
    }

    fn set(&self, d: Does) {
        *self.does.lock().unwrap() = d;
    }

    #[track_caller]
    fn ticket(&self) -> WebTicket {
        let t0 = Instant::now();
        // Called again every few seconds for as long as this.
        self.tickets
            .recv_timeout(ANSWER_TIMEOUT + SLACK)
            .unwrap_or_else(|e| panic!("{}: no ticket after {:.1?}: {e}", self.id, t0.elapsed()))
    }
}

trait IntoAddr {
    fn into_addr(self) -> SocketAddr;
}

impl IntoAddr for (&str, u16) {
    fn into_addr(self) -> SocketAddr {
        SocketAddr::new(self.0.parse::<IpAddr>().unwrap(), self.1)
    }
}

#[derive(Clone)]
struct Worker {
    id: String,
    server: SocketAddr,
    server_pk: sign::PublicKey,
    key: String,
    tx: mpsc::Sender<WebTicket>,
    sent: Arc<AtomicU64>,
    floods: Arc<AtomicU64>,
    does: Arc<Mutex<Does>>,
    relay: Arc<Mutex<Option<String>>>,
}

impl Worker {
    fn run(self, udp: UdpSocket) {
        let mut buf = [0u8; 4096];
        let mut last = Instant::now() - Duration::from_secs(60);
        // The server repeats a request that is not answered soon. Like QRDesk, answer it once.
        let mut seen = HashSet::new();
        loop {
            if last.elapsed() > Duration::from_secs(5) {
                last = Instant::now();
                let mut m = RendezvousMessage::new();
                m.set_register_peer(RegisterPeer {
                    id: self.id.clone(),
                    ..Default::default()
                });
                let _ = udp.send(&m.write_to_bytes().unwrap());
            }
            let n = match udp.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue
                }
                Err(_) => return,
            };
            let m = RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap();
            match m.union {
                Some(Union::PunchHole(ph)) => {
                    let ticket = &ph.qrd_web_ticket;
                    if !ticket.is_empty() && !seen.insert(ticket.clone()) {
                        continue;
                    }
                    let w = self.clone();
                    std::thread::spawn(move || w.meet(ph));
                }
                // A native controller with the same address.
                Some(Union::FetchLocalAddr(f)) => {
                    let mut m = RendezvousMessage::new();
                    m.set_local_addr(LocalAddr {
                        id: self.id.clone(),
                        socket_addr: f.socket_addr,
                        local_addr: AddrMangle::encode(LAN).into(),
                        relay_server: f.relay_server,
                        version: "1.0.0".into(),
                        ..Default::default()
                    });
                    put_msg(&mut TcpStream::connect(self.server).unwrap(), &m);
                }
                _ => {}
            }
        }
    }

    fn meet(self, ph: hbb_common::rendezvous_proto::PunchHole) {
        assert!(ph.force_relay, "{}: asked to punch", self.id);
        let does = *self.does.lock().unwrap();
        let mut hello = json!({"device": self.id});
        if !ph.qrd_web_ticket.is_empty() {
            assert!(ph.socket_addr_v6.is_empty() && ph.udp_port == 0);
            let t = verify_ticket(&self.server_pk.0, &ph.qrd_web_ticket, &self.id, now_secs())
                .expect("a valid ticket");
            hello["page_pk"] = json!(base64::encode(t.page_pk));
            let _ = self.tx.send(t);
        }
        match does {
            Does::Silent => return,
            Does::Late => std::thread::sleep(Duration::from_secs(1)),
            _ => {}
        }
        let own = self.relay.lock().unwrap().clone();
        let relay = own.clone().unwrap_or(ph.relay_server);
        let uuid = base64::encode(sodiumoxide::randombytes::randombytes(16));
        let mut m = RendezvousMessage::new();
        let mut rr = RelayResponse {
            socket_addr: ph.socket_addr,
            uuid: uuid.clone(),
            relay_server: relay.clone(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        if does == Does::Refuse {
            rr.refuse_reason = "no".into();
        }
        rr.set_id(self.id.clone());
        m.set_relay_response(rr);
        put_msg(&mut TcpStream::connect(self.server).unwrap(), &m);
        if does == Does::Refuse || own.is_some() {
            return;
        }
        let mut s = TcpStream::connect(relay).unwrap();
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            licence_key: self.key.clone(),
            uuid,
            ..Default::default()
        });
        put_msg(&mut s, &m);
        match does {
            Does::Echo | Does::Late => {
                if put_frame(&mut s, hello.to_string().as_bytes()).is_err() {
                    return;
                }
                while let Ok(f) = get_frame(&mut s) {
                    let r = if f.starts_with(b"big:") {
                        let n: usize = String::from_utf8_lossy(&f[4..]).parse().unwrap();
                        put_frame(&mut s, pattern(n))
                    } else {
                        put_frame(&mut s, &f)
                    };
                    if r.is_err() {
                        return;
                    }
                }
            }
            Does::Flood => {
                self.floods.fetch_add(1, Ordering::Relaxed);
                // Closes when the relay does, as a real one: until then the relay takes everything.
                let mut other = s.try_clone().unwrap();
                std::thread::spawn(move || {
                    while matches!(other.read(&mut [0u8; 1024]), Ok(1..)) {}
                    // Not `Both`: after the other side's end macOS refuses that.
                    let _ = other.shutdown(std::net::Shutdown::Write);
                });
                let v = pattern(FLOOD_FRAME);
                let mut open = true;
                while open {
                    open = s.write_all(&head(v.len())).is_ok()
                        && v.chunks(64 * 1024).all(|c| {
                            let ok = s.write_all(c).is_ok();
                            self.sent.fetch_add(c.len() as u64, Ordering::Relaxed);
                            ok
                        });
                }
                self.floods.fetch_sub(1, Ordering::Relaxed);
            }
            Does::Mute => {
                let _ = s.read(&mut [0u8; 1]);
            }
            Does::Announce => {
                let _ = s.write_all(&head(FLOOD_FRAME));
                let _ = s.read(&mut [0u8; 1]);
            }
            Does::TooLong => {
                let _ = s.write_all(&[0xff; 4]);
                let _ = s.read(&mut [0u8; 1]);
            }
            Does::Silent | Does::Refuse => {}
        }
    }
}

// ------------------------------------------------------------------ a browser

/// Takes any certificate and keeps it, to look at what was served.
#[derive(Default)]
struct Any(Mutex<Vec<u8>>);

impl rustls::client::ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        leaf: &rustls::Certificate,
        _: &[rustls::Certificate],
        _: &rustls::ServerName,
        _: &mut dyn Iterator<Item = &[u8]>,
        _: &[u8],
        _: SystemTime,
    ) -> Result<rustls::client::ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = leaf.0.clone();
        Ok(rustls::client::ServerCertVerified::assertion())
    }
}

/// A finished handshake asking for `name` (empty: no name at all), and the certificate that came.
fn tls(port: u16, name: &str) -> std::io::Result<(Tls, Vec<u8>)> {
    let seen = Arc::new(Any::default());
    let mut cfg = rustls::ClientConfig::builder()
        .with_safe_defaults()
        .with_custom_certificate_verifier(seen.clone())
        .with_no_client_auth();
    cfg.enable_sni = !name.is_empty();
    let sn = rustls::ServerName::try_from(if name.is_empty() { HOST } else { name }).unwrap();
    let mut c = rustls::ClientConnection::new(Arc::new(cfg), sn).unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(SLACK))?;
    s.set_write_timeout(Some(SLACK))?;
    while c.is_handshaking() {
        c.complete_io(&mut s)?;
    }
    let leaf = seen.0.lock().unwrap().clone();
    Ok((rustls::StreamOwned::new(c, s), leaf))
}

/// One request; status, headers in lower case, body.
fn http<S: Read + Write>(
    s: &mut S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (u16, String, String) {
    let mut q = format!("{method} {path} HTTP/1.1\r\nhost: {HOST}\r\nconnection: close\r\n");
    for (k, v) in headers {
        q += &format!("{k}: {v}\r\n");
    }
    if let Some(b) = body {
        q += &format!("content-length: {}\r\n", b.len());
    }
    q += "\r\n";
    q += body.unwrap_or("");
    s.write_all(q.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut out = Vec::new();
    // A TLS peer may end without close_notify.
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).into_owned();
    let (h, b) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = h
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    (status, h.to_ascii_lowercase(), b.to_owned())
}

/// The page's throw-away key.
fn page_key() -> (sign::PublicKey, sign::SecretKey) {
    sign::keypair_from_seed(&sign::Seed([9; 32]))
}

struct Page<'a> {
    srv: &'a Server,
    cookie: String,
}

impl<'a> Page<'a> {
    fn new(srv: &'a Server, token: &str) -> Self {
        Page {
            srv,
            cookie: format!("{}={token}", qrdeskserver::web::COOKIE),
        }
    }

    fn origin(&self) -> String {
        format!("https://{HOST}:{}", self.srv.web)
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let token = self.cookie.split_once('=').unwrap().1;
        let csrf = qrdeskserver::web::csrf_for(token);
        let origin = self.origin();
        let hs = [
            ("content-type", "application/json"),
            ("cookie", self.cookie.as_str()),
            ("origin", origin.as_str()),
            ("x-qrd-csrf", csrf.as_str()),
        ];
        let (mut s, _) = tls(self.srv.web, HOST).unwrap();
        let body = body.map(|b| b.to_string());
        let (st, _, b) = http(&mut s, method, path, &hs, body.as_deref());
        (st, serde_json::from_str(&b).unwrap_or(Value::Null))
    }

    fn connect(&self, target: &str) -> String {
        self.ask(target, Value::Null).unwrap()
    }

    /// The `cid`, or how it was refused. `kind` is null for the screen.
    fn ask(&self, target: &str, kind: Value) -> Result<String, (u16, String)> {
        let page_pk = base64::encode(page_key().0 .0);
        let body = json!({"target": target, "page_pk": page_pk, "kind": kind});
        let (st, v) = self.call("POST", "/web/api/connect", Some(body));
        match v["cid"].as_str() {
            Some(c) if st == 200 => Ok(c.to_owned()),
            _ => Err((st, v["error"].as_str().unwrap_or("").to_owned())),
        }
    }

    fn ask_files(&self, d: &Device) -> Result<String, (u16, String)> {
        self.ask(&d.id, json!("files"))
    }

    /// A file connection to an `Echo` device, past its first frame.
    fn files(&self, d: &Device) -> Ws {
        let mut ws = self.open_with(&self.ask_files(d).unwrap());
        ws.joined(&self.srv.pk, d);
        ws
    }

    fn ws_as(&self, origin: &str) -> Result<Ws, u16> {
        let uri: tungstenite::http::Uri = format!("wss://{HOST}:{}/web/ws", self.srv.web)
            .parse()
            .unwrap();
        let req = tungstenite::ClientRequestBuilder::new(uri)
            .with_header("cookie", self.cookie.as_str())
            .with_header("origin", origin);
        let (s, _) = tls(self.srv.web, HOST).unwrap();
        match tungstenite::client::client(req, s) {
            Ok((ws, _)) => Ok(Ws {
                ws,
                dir: self.srv.dir.clone(),
            }),
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(r))) => {
                Err(r.status().as_u16())
            }
            Err(e) => panic!("{e}"),
        }
    }

    /// A WebSocket that has sent `cid`.
    fn open_with(&self, cid: &str) -> Ws {
        let mut ws = self.ws_as(&self.origin()).unwrap();
        ws.ws
            .send(Message::Text(
                json!({"t": "open", "cid": cid}).to_string().into(),
            ))
            .unwrap();
        ws
    }

    fn open(&self, target: &str) -> Ws {
        self.open_with(&self.connect(target))
    }

    /// A session with an `Echo` device, past its first frame.
    #[track_caller]
    fn talk(&self, d: &Device) -> Ws {
        let mut ws = self.open(&d.id);
        let hello = ws.joined(&self.srv.pk, d);
        assert_eq!(hello["device"], json!(d.id), "somebody else's session");
        ws
    }
}

struct Ws {
    ws: WebSocket<Tls>,
    /// Where the programs log, for a wait that fails.
    dir: PathBuf,
}

impl Ws {
    /// The next message. Fails when nothing at all has come for `product`, the longest the product
    /// may be silent at this step, and [`SLACK`].
    #[track_caller]
    fn next(&mut self, what: &str, product: Duration) -> tungstenite::Result<Message> {
        let limit = product + SLACK;
        self.ws
            .get_ref()
            .sock
            .set_read_timeout(Some(limit))
            .unwrap();
        let t0 = Instant::now();
        let r = self.ws.read();
        if t0.elapsed() > Duration::from_secs(3) {
            eprintln!("{:.1?} for {what}", t0.elapsed());
        }
        if let Err(tungstenite::Error::Io(e)) = &r {
            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                panic!(
                    "waited {:.1?} for {what}, the product may take {product:?}{}",
                    t0.elapsed(),
                    self.logs()
                );
            }
        }
        r
    }

    /// The last lines of what both programs logged.
    fn logs(&self) -> String {
        let last = |f: &str| {
            let all = std::fs::read_to_string(self.dir.join(f)).unwrap_or_default();
            let lines: Vec<&str> = all.lines().collect();
            let from = lines.len().saturating_sub(40);
            format!("\n--- {f}\n{}", lines[from..].join("\n"))
        };
        last("server.log") + &last("relay.log")
    }

    #[track_caller]
    fn text(&mut self, what: &str, product: Duration) -> Value {
        loop {
            match self.next(what, product) {
                Ok(Message::Text(t)) => return serde_json::from_str(&t).unwrap(),
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                m => panic!("expected {what}, got {m:?}{}", self.logs()),
            }
        }
    }

    /// The next state, which must be `s`.
    #[track_caller]
    fn state(&mut self, s: &str) {
        let product = match s {
            "relay" => TO_ANSWER,
            "open" => TO_RELAY,
            _ => Duration::ZERO,
        };
        let v = self.text(&format!("state {s:?}"), product);
        assert_eq!(v, json!({"t": "state", "s": s}), "{}", self.logs());
    }

    #[track_caller]
    fn frame(&mut self) -> Vec<u8> {
        self.frame_in("an answer of the device", Duration::ZERO)
    }

    #[track_caller]
    fn frame_in(&mut self, what: &str, product: Duration) -> Vec<u8> {
        loop {
            match self.next(what, product) {
                Ok(Message::Binary(b)) => return b.to_vec(),
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                m => panic!("expected {what}, got {m:?}{}", self.logs()),
            }
        }
    }

    fn send(&mut self, b: &[u8]) {
        self.ws.send(Message::Binary(b.to_vec().into())).unwrap();
    }

    /// Waiting, relay, open, then the device's signed key and the ticket's nonce.
    #[track_caller]
    fn opened(&mut self, server: &sign::PublicKey, d: &Device) -> Vec<u8> {
        for s in ["waiting", "relay", "open"] {
            self.state(s);
        }
        let v = self.text("the device's key", Duration::ZERO);
        assert_eq!(v["t"], "peer");
        let signed = base64::decode(v["pk"].as_str().unwrap()).unwrap();
        let b = sign::verify(&signed, server).expect("signed by the server");
        let p = hbb_common::message_proto::IdPk::parse_from_bytes(&b).unwrap();
        assert_eq!((p.id.as_str(), &p.pk[..]), (d.id.as_str(), &d.pk.0[..]));
        base64::decode(v["nonce"].as_str().unwrap()).unwrap()
    }

    #[track_caller]
    fn joined(&mut self, server: &sign::PublicKey, d: &Device) -> Value {
        let nonce = self.opened(server, d);
        let mut hello: Value = {
            let b = self.frame_in("the device's first frame", FIRST_FRAME);
            serde_json::from_slice(&b).unwrap()
        };
        hello["nonce"] = json!(nonce);
        hello
    }

    /// The code of the error message that ends the session, or the close reason
    /// if only that came; frames before it are dropped.
    #[track_caller]
    fn ended(&mut self) -> String {
        loop {
            match self.next("the end of the session", TO_ANSWER) {
                Ok(Message::Text(t)) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["t"] == "error" {
                        return v["code"].as_str().unwrap().to_owned();
                    }
                }
                Ok(Message::Close(f)) => {
                    return f.map(|f| f.reason.to_string()).unwrap_or_default()
                }
                Ok(_) => {}
                Err(e) => return format!("cut: {e}"),
            }
        }
    }
}

// ------------------------------------------------------------------ the tests

#[test]
fn browser_sessions_end_to_end() {
    home();
    let srv = start(
        "on",
        &[
            ("QRD_WEB", "Y"),
            ("QRD_WEB_HOST", HOST),
            ("QRD_WEB_MAX_PER_IP", "5"),
            ("QRD_LOGIN_PLAIN", "loopback"),
            ("QRD_WEB_CONNECT_PER_MIN", "1000"),
        ],
    );
    let on = json!({"v": 1, "on": true});
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let (alice, key) = srv.account("alice");
    let (bob, _) = srv.account("bob");
    let d1 = Device::new(&srv, "900000001", true);
    let d2 = Device::new(&srv, "900000002", true);
    // Registers once and falls silent: offline 30 seconds later.
    let gone = Device::new(&srv, "900000003", false);
    let gone_at = Instant::now();
    for d in [&d1, &d2, &gone] {
        srv.own(d, &alice);
    }

    // Sign-in over the entrance itself.
    let origin = format!("https://{HOST}:{}", srv.web);
    let code = totp::code_at(&key, totp::step_of(now_secs())).unwrap();
    let body = json!({"username": "alice", "password": PW, "code": code}).to_string();
    let (st, h, b) = http(
        &mut tls(srv.web, HOST).unwrap().0,
        "POST",
        "/web/api/login",
        &[
            ("content-type", "application/json"),
            ("origin", origin.as_str()),
        ],
        Some(&body),
    );
    assert_eq!(st, 200, "{b}");
    let token = h
        .split("__host-qrd_web=")
        .nth(1)
        .map(|x| x.split(';').next().unwrap().to_owned())
        .unwrap();
    let a = Page::new(&srv, &token);

    // Online without a heartbeat, as after a restart of the server: neither old nor refused.
    let states = || {
        let (_, v) = a.call("GET", "/web/api/devices", None);
        let state = |d: &Value| d["browser"].as_str().unwrap().to_owned();
        let all = v["devices"].as_array().unwrap();
        all.iter().map(state).collect::<Vec<_>>()
    };
    assert_eq!(states(), ["unknown"; 3]);
    let mut early = a.open(&d2.id);
    early.state("waiting");
    std::thread::sleep(Duration::from_millis(500));
    d2.beat(&srv, on.clone());
    for s in ["relay", "open"] {
        early.state(s);
    }
    drop(early);
    d2.ticket();
    let t0 = Instant::now();
    let mut unheard = a.open(&d1.id);
    assert_eq!(unheard.ended(), "not_ready");
    let took = t0.elapsed();
    let least = HEARTBEAT_WAIT - Duration::from_secs(1);
    assert!((least..HEARTBEAT_WAIT + SLACK).contains(&took), "{took:?}");
    // A heartbeat that says nothing of browsers: too old. Switched off: refused.
    d1.beat(&srv, Value::Null);
    assert!(states().contains(&"old".to_owned()));
    assert_eq!(a.open(&d1.id).ended(), "old_version");
    d1.beat(&srv, json!({"v": 1, "on": false}));
    assert_eq!(a.open(&d1.id).ended(), "refused");
    d1.beat(&srv, on.clone());
    let mut all = states();
    all.sort();
    assert_eq!(all, ["on", "on", "unknown"]);

    // The whole way, and what the device was told.
    let mut w = a.open(&d1.id);
    let hello = w.joined(&srv.pk, &d1);
    let (page_pk, page_sk) = page_key();
    assert_eq!(hello["page_pk"], json!(base64::encode(page_pk.0)));
    let t = d1.ticket();
    assert_eq!((t.account.as_str(), t.page_pk), ("alice", page_pk.0));
    // What the page was told is enough to sign its login as the device checks it.
    let nonce: [u8; 16] = serde_json::from_value(hello["nonce"].clone()).unwrap();
    let sig = sign_login(&page_sk, &d1.id, "challenge", &[3; 32], &nonce).unwrap();
    verify_login(&t, "challenge", &[3; 32], &sig).unwrap();
    assert_eq!(t.ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    let up = pattern(256 * 1024);
    for f in [&b"x"[..], &up[..63], &up[..64], &up[..20_000], up] {
        w.send(f);
        assert!(w.frame() == f, "a frame of {} bytes changed", f.len());
    }
    for n in [64 * 1024, 64 * 1024 + 1, 5_000_001, FLOOD_FRAME] {
        w.send(format!("big:{n}").as_bytes());
        let got = w.frame();
        assert_eq!(got.len(), n);
        assert!(got == pattern(n), "a frame of {n} bytes changed");
    }

    // The device's report is marked by the server; a native one is not, nor is a
    // session of another device or a made-up one.
    let auth = |peer: String, conn: i64| {
        json!({"peer": [peer, "alice"], "conn_id": conn, "type": 0,
               "nonce": uuid::Uuid::new_v4().to_string()})
    };
    d1.post(
        &srv,
        "/api/audit/conn",
        &auth(format!("web:{}", t.session), 1),
    );
    d2.post(
        &srv,
        "/api/audit/conn",
        &auth(format!("web:{}", t.session), 2),
    );
    d1.post(&srv, "/api/audit/conn", &auth("web:made-up".into(), 3));
    d1.post(&srv, "/api/audit/conn", &auth("123456789".into(), 4));
    let marked = count(
        &srv,
        "select sum(conn_id) from audit_conn where source = 'browser'",
    );
    assert_eq!(marked, 1);

    // Two browsers with one address, two devices: nobody gets the other's.
    let mut w2 = a.talk(&d2);
    for i in 0..20u8 {
        w.send(&[1, i]);
        w2.send(&[2, i]);
        assert_eq!((w.frame(), w2.frame()), (vec![1, i], vec![2, i]));
    }
    drop((w, w2));

    // What does not get in.
    let bob_page = Page::new(&srv, &srv.session(&bob));
    assert_eq!(a.ws_as("https://evil.example").err(), Some(403));
    assert_eq!(Page::new(&srv, "nonsense").ws_as(&origin).err(), Some(401));
    let (st, _) = bob_page.call(
        "POST",
        "/web/api/connect",
        Some(json!({"target": d1.id, "page_pk": base64::encode([1u8; 32])})),
    );
    assert_eq!(st, 404, "bob asked for alice's device");
    let cid = a.connect(&d1.id);
    assert_eq!(bob_page.open_with(&cid).ended(), "expired", "bob's sign-in");
    let mut w = a.open_with(&cid);
    w.joined(&srv.pk, &d1);
    assert_eq!(a.open_with(&cid).ended(), "expired", "used twice");
    assert_eq!(a.open_with("made-up").ended(), "expired");
    drop(w);

    // A relay that is not on the list is not dialled.
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    *d1.relay.lock().unwrap() = Some(trap.local_addr().unwrap().to_string());
    assert_eq!(a.open(&d1.id).ended(), "relay_not_listed");
    std::thread::sleep(Duration::from_millis(300));
    assert!(trap.accept().is_err(), "the server connected to it");
    *d1.relay.lock().unwrap() = None;
    d1.set(Does::Refuse);
    assert_eq!(a.open(&d1.id).ended(), "refused");

    // A length alone costs nothing; one over the limit ends the session.
    let idle = srv.rss();
    d1.set(Does::Announce);
    let mut held: Vec<Ws> = (0..3).map(|_| a.open(&d1.id)).collect();
    for w in &mut held {
        w.opened(&srv.pk, &d1);
    }
    std::thread::sleep(Duration::from_millis(500));
    let grown = srv.rss().saturating_sub(idle);
    assert!(grown < 16 * 1024, "3 announced frames took {grown} KiB");
    drop(held);
    d1.set(Does::TooLong);
    let mut w = a.open(&d1.id);
    w.opened(&srv.pk, &d1);
    let t0 = Instant::now();
    w.ended();
    assert!(t0.elapsed() < SLACK, "{:?}", t0.elapsed());

    // A page that does not read holds the device back instead of filling memory.
    d1.set(Does::Flood);
    let idle = srv.rss();
    let mut w = a.open(&d1.id);
    w.opened(&srv.pk, &d1);
    let mut was = 0;
    until("the device to be held back", Duration::ZERO, || {
        std::thread::sleep(Duration::from_millis(700));
        let n = d1.sent.load(Ordering::Relaxed);
        let still = n > 0 && n == was;
        was = n;
        still.then_some(())
    });
    let grown = srv.rss().saturating_sub(idle);
    assert!(grown < 16 * 1024, "a slow page took {grown} KiB");
    assert!(was < 2 * FLOOD_FRAME as u64, "{was} bytes were taken");
    let got = w.frame();
    assert!(got == pattern(FLOOD_FRAME));
    // Cut off in the middle of a frame while the page reads nothing, and the device is told. How
    // much it sends until it knows says nothing: the relay drops that as fast as it comes.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(d1.floods.load(Ordering::Relaxed), 1);
    let ended = count(&srv, ENDED);
    assert_eq!(a.call("POST", "/web/api/logout", Some(json!({}))).0, 200);
    until("the end of a session nobody reads", CHECK_EVERY, || {
        (count(&srv, ENDED) > ended).then_some(())
    });
    until("the device to be told", Duration::ZERO, || {
        (d1.floods.load(Ordering::Relaxed) == 0).then_some(())
    });
    w.ended();
    d1.set(Does::Echo);

    // A message over 256 KiB from the page ends the session.
    let a = Page::new(&srv, &srv.session(&alice));
    let mut w = a.talk(&d1);
    let _ = w.ws.send(Message::Binary(vec![0u8; 256 * 1024 + 1].into()));
    w.ended();
    until("the place to be free", Duration::ZERO, || {
        (count(&srv, ENDED) == count(&srv, STARTED)).then_some(())
    });

    // Limits: the fifth of one account is refused, a native client is served.
    let mut held: Vec<Ws> = (0..4).map(|_| a.talk(&d1)).collect();
    assert_eq!(a.open(&d2.id).ended(), "busy");
    native_client(&srv, &d2);
    // Its place comes back.
    held.pop();
    held.push(until("a place", Duration::ZERO, || {
        let mut w = a.open(&d2.id);
        (w.text("a state", Duration::ZERO)["s"] == "waiting").then_some(w)
    }));
    drop(held);
    until("the places to be free", Duration::ZERO, || {
        (count(&srv, ENDED) == count(&srv, STARTED)).then_some(())
    });

    // Every record of a browser connection is marked, whichever of them named the controller.
    // The connection numbers begin again when a device restarts.
    let marks = || {
        count(
            &srv,
            "select sum(source = 'browser') * 100 + sum(source = '') from audit_conn where conn_id = 7",
        )
    };
    for (peer, want) in [("web:", 300), ("123456789", 303), ("web:", 603)] {
        let peer = if peer == "web:" {
            while d1.tickets.try_recv().is_ok() {}
            drop(a.talk(&d1));
            format!("web:{}", d1.ticket().session)
        } else {
            peer.to_owned()
        };
        let report = |mut v: Value| {
            v["conn_id"] = json!(7);
            v["nonce"] = json!(uuid::Uuid::new_v4().to_string());
            d1.post(&srv, "/api/audit/conn", &v);
        };
        report(json!({"action": "new", "ip": "198.51.100.7"}));
        report(auth(peer, 7));
        report(json!({"action": "close"}));
        assert_eq!(marks(), want);
    }
    // A `new` of long ago is another connection's, when this one's never arrived.
    for (age, want) in [("-61 minutes", 1), ("-59 minutes", 3)] {
        let old = format!(
            "insert into audit_conn(device_id, conn_id, action, nonce, created_at)
             select device_id, 8, 'new', '{age}', datetime('now', '{age}') from audit_conn
             where conn_id = 7 limit 1"
        );
        exec(&srv, &old);
        while d1.tickets.try_recv().is_ok() {}
        drop(a.talk(&d1));
        let mut v = auth(format!("web:{}", d1.ticket().session), 8);
        v["conn_id"] = json!(8);
        v["nonce"] = json!(uuid::Uuid::new_v4().to_string());
        d1.post(&srv, "/api/audit/conn", &v);
        let marked = "select sum(source = 'browser') from audit_conn where conn_id = 8";
        assert_eq!(count(&srv, marked), want, "{age}");
    }

    // Signing out, a new password, a disabled account, a device given away.
    let cut = |what: &str, act: &dyn Fn(&Page)| {
        let p = Page::new(&srv, &srv.session(&user(&srv, "alice")));
        let mut w = p.talk(&d1);
        act(&p);
        let t0 = Instant::now();
        assert_eq!(w.ended(), "expired", "{what}");
        assert!(t0.elapsed() < CHECK_EVERY + SLACK, "{what}");
    };
    cut("sign-out", &|p| {
        assert_eq!(p.call("POST", "/web/api/logout", Some(json!({}))).0, 200);
    });
    let run = |f: &str, args: &[&str]| {
        let _one = one_at_a_time();
        // On this server's database and as this account, whatever else is installed here: by
        // itself the tool goes to the installed service's account and data.
        let o = Command::new(env!("CARGO_BIN_EXE_QRDesk-utils"))
            .current_dir(&srv.dir)
            .env("QRD_REEXEC", "1")
            .env("QRD_DATA", &srv.dir)
            .env_remove("DB_URL")
            .args(["user", f])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{f}: {o:?}");
    };
    cut("disabled", &|_| run("disable", &["alice"]));
    run("enable", &["alice"]);
    // Through the interface a native client uses.
    cut("new password", &|_| {
        let api = |path: &str, token: &str, body: Value| {
            let bearer = format!("Bearer {token}");
            let hs = [
                ("content-type", "application/json"),
                ("authorization", bearer.as_str()),
            ];
            let mut s = TcpStream::connect(("127.0.0.1", srv.port - 2)).unwrap();
            let (st, _, b) = http(&mut s, "POST", path, &hs, Some(&body.to_string()));
            assert_eq!(st, 200, "{b}");
            serde_json::from_str::<Value>(&b).unwrap()
        };
        let v = api(
            "/api/login",
            "",
            json!({"username": "alice", "password": PW, "id": "900000001", "uuid": "eA=="}),
        );
        let token = v["access_token"].as_str().expect("a token");
        let new = json!({"old_password": PW, "new_password": "another good password"});
        assert_eq!(api("/api/password", token, new)["ok"], true);
    });
    cut("device given away", &|_| srv.own(&d1, &bob));

    // Silent device, silent for long.
    let u = user(&srv, "alice");
    let p = Page::new(&srv, &srv.session(&u));
    d2.set(Does::Silent);
    let mut slow = p.open(&d2.id);
    let left = Duration::from_secs(31).saturating_sub(gone_at.elapsed());
    std::thread::sleep(left);
    // Offline is what counts, not that nothing is known about it, or that it was old.
    assert_eq!(p.open(&gone.id).ended(), "offline");
    gone.beat(&srv, Value::Null);
    assert_eq!(p.open(&gone.id).ended(), "offline");
    assert_eq!(slow.ended(), "timeout");

    let refused = count(&srv, "select count(*) from audit_alarm where typ = 2025 and json_extract(info, '$.event') = 'refused' and json_extract(info, '$.source') = 'browser'");
    assert!(refused >= 7, "{refused} refusals recorded");
    let log = srv.log();
    assert!(!log.contains(&token), "a session token is in the log");
}

const STARTED: &str =
    "select count(*) from audit_alarm where typ = 2025 and json_extract(info, '$.event') = 'start'";
const ENDED: &str =
    "select count(*) from audit_alarm where typ = 2025 and json_extract(info, '$.event') = 'end'";

fn user(srv: &Server, name: &str) -> User {
    srv.rt
        .block_on(srv.db.get_user_by_name(name))
        .unwrap()
        .unwrap()
}

fn exec(srv: &Server, sql: &str) {
    srv.rt
        .block_on(srv.db.with_conn(|mut c| async move {
            sqlx::query(sql)
                .execute(std::ops::DerefMut::deref_mut(&mut c))
                .await?;
            Ok(())
        }))
        .unwrap()
}

fn count(srv: &Server, sql: &str) -> i64 {
    use sqlx::Row;
    srv.rt
        .block_on(srv.db.with_conn(|mut c| async move {
            Ok(sqlx::query(sql)
                .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
                .await?
                .try_get::<Option<i64>, _>(0)?
                .unwrap_or(0))
        }))
        .unwrap()
}

/// A native controller asks for `d` and is told where to meet it.
fn native_client(srv: &Server, d: &Device) {
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(SLACK)).unwrap();
    let mut m = RendezvousMessage::new();
    m.set_punch_hole_request(PunchHoleRequest {
        id: d.id.clone(),
        licence_key: srv.key.clone(),
        ..Default::default()
    });
    put_msg(&mut s, &m);
    let b = get_frame(&mut s).unwrap();
    match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
        Some(Union::PunchHoleResponse(r)) => {
            assert_eq!(AddrMangle::decode(&r.socket_addr), LAN);
            assert_eq!(r.relay_server, format!("127.0.0.1:{}", srv.port + 1));
            assert!(!r.pk.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

/// A port taken between the trial and the start: once of a listener without which the server
/// ends, once of the API, without which it goes on.
#[test]
fn a_port_in_use_means_other_ports() {
    home();
    for (name, at, ip) in [("taken-id", 2, "127.0.0.1"), ("taken-api", 0, "0.0.0.0")] {
        let mut held = None;
        let mut first = 0;
        let srv = start_on(name, &[], || {
            let p = free_ports();
            if held.is_none() {
                let _one = one_at_a_time();
                held = Some(TcpListener::bind((ip, p.base + at)).unwrap());
                first = p.base;
            }
            p
        });
        assert_ne!(srv.port, first + 2, "{name}");
        let mut s = TcpStream::connect(("127.0.0.1", srv.port - 2)).unwrap();
        assert_eq!(http(&mut s, "GET", "/api/health", &[], None).0, 200);
    }
}

/// Without `QRD_WEB=Y` there is no port and no path, whatever else is set.
#[test]
fn nothing_is_served_while_off() {
    home();
    let srv = start("off", &[("QRD_WEB_HOST", HOST)]);
    let d = Device::new(&srv, "900000009", true);
    native_client(&srv, &d);
    std::thread::sleep(Duration::from_secs(1));
    assert!(TcpStream::connect(("127.0.0.1", srv.web)).is_err());
    for p in ["/web/api/me", "/web/ws", "/web/api/devices"] {
        let mut s = TcpStream::connect(("127.0.0.1", srv.port - 2)).unwrap();
        assert_eq!(http(&mut s, "GET", p, &[], None).0, 404, "{p}");
        let (mut s, _) = tls(srv.port + 4, HOST).unwrap();
        assert_eq!(http(&mut s, "GET", p, &[], None).0, 404, "{p}");
    }
    let log = srv.log();
    assert!(!log.contains("browser entrance"), "{log}");
    assert!(!srv.dir.join("tls-web").exists());
}

/// What a scan of the address sees (doc 63 §3.12). The entrance names itself only to
/// whoever asks for it by name. So does the API with its domain, unless the
/// key-bound certificate is switched off: then everybody is shown the domain.
#[test]
fn certificates_tell_a_scanner_nothing() {
    home();
    let names = |port: u16, asked: &str| {
        let (_, leaf) = tls(port, asked).unwrap();
        let c = qrdeskserver::certmgr::parse(&leaf).unwrap();
        (c.names, c.subject)
    };
    let api = [("QRD_TLS_CERT", "api.pem"), ("QRD_TLS_KEY", "api.key")];
    let on = [("QRD_WEB", "Y"), ("QRD_WEB_HOST", HOST)];
    let srv = start("scan", &[on, api].concat());
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    assert_eq!(names(srv.web, HOST).0, [HOST]);
    for other in ["", "other.example", "localhost", API_HOST] {
        assert!(tls(srv.web, other).is_err(), "served to {other:?}");
    }
    for asked in ["", HOST, "other.example"] {
        let (names, subject) = names(srv.port + 4, asked);
        assert_eq!(names, ["localhost"], "{asked:?}");
        assert!(!subject.contains("example"), "{subject}");
    }
    assert_eq!(names(srv.port + 4, API_HOST).0, [API_HOST]);

    let srv = start("scan-n", &[&api[..], &[("QRD_TLS_PINNED", "N")]].concat());
    until("the API", Duration::ZERO, || tls(srv.port + 4, "").ok());
    assert_eq!(names(srv.port + 4, "").0, [API_HOST], "to everybody");
}

/// The entrance under the API's own domain, with a wildcard certificate (doc 63 §3.12): each port
/// still serves its own certificate to its own host only, and a page of the main host gets
/// nowhere at the entrance.
#[test]
fn a_subdomain_of_the_apis_domain() {
    home();
    let env = [
        ("ONE_DOMAIN", "Y"),
        ("QRD_WEB", "Y"),
        ("QRD_WEB_HOST", HOST),
        ("QRD_TLS_CERT", "api.pem"),
        ("QRD_TLS_KEY", "api.key"),
    ];
    let srv = start("one-domain", &env);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let names = |port: u16, asked: &str| {
        let (_, leaf) = tls(port, asked).unwrap();
        qrdeskserver::certmgr::parse(&leaf).unwrap().names
    };
    assert_eq!(names(srv.web, HOST), [WILDCARD]);
    // The wildcard would do for these; the entrance does not answer to them.
    for other in ["", API_SIBLING, "other.example.test", "example.test"] {
        assert!(tls(srv.web, other).is_err(), "served to {other:?}");
    }
    let api = srv.port + 4;
    assert_eq!(names(api, API_SIBLING), [API_SIBLING]);
    for asked in ["", HOST, "example.test"] {
        assert_eq!(names(api, asked), ["localhost"], "{asked:?}");
    }

    let (alice, _) = srv.account("alice");
    let d = Device::new(&srv, "900000041", true);
    srv.own(&d, &alice);
    d.beat(&srv, json!({"v": 1, "on": true}));
    let a = Page::new(&srv, &srv.session(&alice));
    drop(a.talk(&d));
    for from in [
        format!("https://{API_SIBLING}:{api}"),
        format!("https://{API_SIBLING}:{}", srv.web),
        "https://example.test".to_owned(),
    ] {
        assert_eq!(a.ws_as(&from).err(), Some(403), "{from}");
    }
    assert!(a.ws_as(&a.origin()).is_ok());
}

/// Two native WebSocket clients behind one proxy and one public address, waiting at the same
/// time: each gets the answer of its own device. The server used to know both as
/// `address:0`, so the later one took the place of the earlier.
#[test]
fn clients_behind_one_proxy_do_not_mix() {
    home();
    let srv = start("proxy", &[("TRUSTED_PROXIES", "127.0.0.1")]);
    let ds = ["900000011", "900000012"].map(|id| {
        let d = Device::new(&srv, id, true);
        d.set(Does::Late);
        d
    });
    let mut ws = [&ds[0], &ds[1]].map(|d| {
        let uri = format!("ws://127.0.0.1:{}/", srv.port + 2).parse().unwrap();
        let req = tungstenite::ClientRequestBuilder::new(uri)
            .with_header("x-forwarded-for", "198.51.100.7")
            .with_header("x-real-ip", "198.51.100.7");
        let s = TcpStream::connect(("127.0.0.1", srv.port + 2)).unwrap();
        s.set_read_timeout(Some(SLACK)).unwrap();
        let (mut ws, _) = tungstenite::client::client(req, s).unwrap();
        let mut m = RendezvousMessage::new();
        m.set_punch_hole_request(PunchHoleRequest {
            id: d.id.clone(),
            licence_key: srv.key.clone(),
            force_relay: true,
            ..Default::default()
        });
        ws.send(Message::Binary(m.write_to_bytes().unwrap().into()))
            .unwrap();
        ws
    });
    for (ws, d) in ws.iter_mut().zip(&ds) {
        let b = ws.read().expect("an answer").into_data();
        let m = RendezvousMessage::parse_from_bytes(&b).unwrap();
        let Some(Union::RelayResponse(r)) = m.union else {
            panic!("{m:?}");
        };
        let b = sign::verify(r.pk(), &srv.pk).unwrap();
        let p = hbb_common::message_proto::IdPk::parse_from_bytes(&b).unwrap();
        assert_eq!(p.id, d.id);
    }
}

/// A full entrance refuses more connections; the API's port does not notice.
#[test]
fn a_full_entrance_leaves_the_api_alone() {
    home();
    let srv = start(
        "full",
        &[
            ("QRD_WEB", "Y"),
            ("QRD_WEB_HOST", HOST),
            ("QRD_WEB_MAX_CONN", "3"),
        ],
    );
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    // The connection above is given back first.
    let mut held = Vec::new();
    until("the entrance to be full", Duration::ZERO, || {
        match tls(srv.web, HOST) {
            Ok((s, _)) => {
                held.push(s);
                None
            }
            Err(_) => Some(()),
        }
    });
    assert!((1..=3).contains(&held.len()), "{} held", held.len());
    for _ in 0..5 {
        let (mut s, _) = tls(srv.port + 4, HOST).unwrap();
        assert_eq!(http(&mut s, "GET", "/api/health", &[], None).0, 200);
    }
    drop(held);
    until("room again", Duration::ZERO, || tls(srv.web, HOST).ok());
}

/// Pings from a client that never reads: the answers must not pile up in the
/// server's memory. On the signalling WebSocket nobody has to sign in for that.
#[test]
fn unread_pongs_do_not_pile_up() {
    const PINGS: usize = 120_000;
    const EACH: usize = 125;
    fn flood<S: Read + Write>(srv: &Server, what: &str, ws: &mut WebSocket<S>) {
        let idle = srv.rss();
        for _ in 0..PINGS {
            ws.write(Message::Ping(vec![0u8; EACH].into())).unwrap();
        }
        ws.flush().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let grown = srv.rss().saturating_sub(idle);
        let sent = (PINGS * EACH / 1024) as u64;
        assert!(grown < sent / 3, "{what}: {grown} KiB for {sent} KiB sent");
    }
    home();
    let srv = start("ping", &[("QRD_WEB", "Y"), ("QRD_WEB_HOST", HOST)]);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());

    let uri = format!("ws://127.0.0.1:{}/", srv.port + 2).parse().unwrap();
    let s = TcpStream::connect(("127.0.0.1", srv.port + 2)).unwrap();
    let req = tungstenite::ClientRequestBuilder::new(uri);
    let (mut ws, _) = tungstenite::client::client(req, s).unwrap();
    flood(&srv, "signalling", &mut ws);

    let (alice, _) = srv.account("alice");
    let d = Device::new(&srv, "900000021", true);
    srv.own(&d, &alice);
    d.beat(&srv, json!({"v": 1, "on": true}));
    let mut w = Page::new(&srv, &srv.session(&alice)).talk(&d);
    flood(&srv, "browser session", &mut w.ws);
}

/// The time between `connect` and an open session: a page that leaves gives its place back at
/// once, a sign-in or device that is gone gets no ticket, and the record says who ended what.
#[test]
fn the_wait_for_a_device() {
    home();
    let srv = start(
        "wait",
        &[
            ("QRD_WEB", "Y"),
            ("QRD_WEB_HOST", HOST),
            ("QRD_WEB_CONNECT_PER_MIN", "1000"),
        ],
    );
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let (alice, _) = srv.account("alice");
    let d1 = Device::new(&srv, "900000031", true);
    let d2 = Device::new(&srv, "900000032", true);
    for d in [&d1, &d2] {
        srv.own(d, &alice);
        d.beat(&srv, json!({"v": 1, "on": true}));
    }
    let a = Page::new(&srv, &srv.session(&alice));
    let records = |event: &str, by: &str, reason: &str| {
        count(
            &srv,
            &format!(
                "select count(*) from audit_alarm where typ = 2025
                 and json_extract(info, '$.event') = '{event}' and json_extract(info, '$.by') = '{by}'
                 and coalesce(json_extract(info, '$.reason'), '') = '{reason}'"
            ),
        )
    };

    // Left while waiting, with and without a goodbye: all four places are free again.
    d1.set(Does::Silent);
    for polite in [true, false, true, false] {
        let mut w = a.open(&d1.id);
        w.state("waiting");
        d1.ticket();
        if polite {
            let _ = w.ws.close(None);
            let _ = w.ws.flush();
        }
    }
    until("the four to be gone", Duration::ZERO, || {
        (records("left", "page", "") == 4).then_some(())
    });
    let mut held: Vec<Ws> = (0..4).map(|_| a.talk(&d2)).collect();
    assert_eq!(a.open(&d2.id).ended(), "busy");
    held.clear();

    // Nothing is expected from the page before `peer`.
    let mut w = a.open(&d1.id);
    w.state("waiting");
    w.send(b"early");
    assert_eq!(w.ended(), "refused");

    // Signed out while waiting.
    let b = Page::new(&srv, &srv.session(&alice));
    let mut w = b.open(&d1.id);
    w.state("waiting");
    let t0 = Instant::now();
    assert_eq!(b.call("POST", "/web/api/logout", Some(json!({}))).0, 200);
    assert_eq!(w.ended(), "expired");
    assert!(t0.elapsed() < CHECK_EVERY + SLACK);
    while d1.tickets.recv_timeout(Duration::from_millis(500)).is_ok() {}

    // The `cid` is there, the session is not: the device is given away in between, or the
    // sign-in ends. No ticket is made.
    let cid = a.connect(&d1.id);
    let mut w = a.ws_as(&a.origin()).unwrap();
    srv.rt.block_on(srv.db.set_peer_user(&d1.id, None)).unwrap();
    let open = |cid: &str| Message::Text(json!({"t": "open", "cid": cid}).to_string().into());
    w.ws.send(open(&cid)).unwrap();
    assert_eq!(w.ended(), "expired");
    srv.own(&d1, &alice);
    let b = Page::new(&srv, &srv.session(&alice));
    let cid = b.connect(&d1.id);
    let mut w = b.ws_as(&b.origin()).unwrap();
    assert_eq!(b.call("POST", "/web/api/logout", Some(json!({}))).0, 200);
    w.ws.send(open(&cid)).unwrap();
    assert_eq!(w.ended(), "expired");
    // A database that cannot say so is no yes.
    let cid = a.connect(&d1.id);
    let mut w = a.ws_as(&a.origin()).unwrap();
    let sql = |q: &'static str| {
        let run = srv.db.with_conn(|mut c| async move {
            sqlx::query(q)
                .execute(std::ops::DerefMut::deref_mut(&mut c))
                .await?;
            Ok(())
        });
        srv.rt.block_on(run).unwrap()
    };
    sql("alter table user_token rename to away");
    w.ws.send(open(&cid)).unwrap();
    assert_eq!(w.ended(), "busy");
    sql("alter table away rename to user_token");
    assert!(d1.tickets.recv_timeout(Duration::from_secs(1)).is_err());

    // Who ended a session that ran.
    d1.set(Does::Mute);
    let mut w = a.open(&d1.id);
    w.opened(&srv.pk, &d1);
    drop(w);
    until("the page's end", Duration::ZERO, || {
        // The four with `d2` were the page's too.
        (records("end", "page", "") == 5).then_some(())
    });
    assert_eq!(records("end", "page", "timeout"), 0);
    assert_eq!(records("end", "device", "timeout"), 0);
}

/// Settings with which the entrance could harm the native service or give its domain away: it
/// stays closed, says why, and the API is served as ever.
#[test]
fn unsafe_settings_keep_the_entrance_closed() {
    home();
    let api = [("QRD_TLS_CERT", "api.pem"), ("QRD_TLS_KEY", "api.key")];
    let on = [("QRD_WEB", "Y"), ("QRD_WEB_HOST", HOST)];
    let cases: [(&str, &[(&str, &str)], &str); 4] = [
        // The later setting counts.
        ("api-host", &[("QRD_WEB_HOST", API_HOST)], "web_host_taken"),
        (
            "same-dir",
            &[("QRD_WEB_TLS_DIR", "./x/../tls")],
            "web_dir_conflict",
        ),
        (
            "inside",
            &[("QRD_WEB_TLS_DIR", "tls/web")],
            "web_dir_conflict",
        ),
        ("no-pin", &[("QRD_TLS_PINNED", "N")], "web_api_not_pinned"),
    ];
    let closed = |srv: &Server, code: &str| {
        let (_, leaf) = until("the API", Duration::ZERO, || {
            tls(srv.port + 4, API_HOST).ok()
        });
        let c = qrdeskserver::certmgr::parse(&leaf).unwrap();
        assert_eq!(c.names, [API_HOST], "{code}");
        std::thread::sleep(Duration::from_millis(500));
        assert!(srv.log().contains(code), "{}", srv.log());
        assert!(!srv.log().contains("browser entrance listening"));
    };
    for (name, extra, code) in cases {
        let srv = start(name, &[&api[..], &on, extra].concat());
        closed(&srv, code);
        assert!(
            TcpStream::connect(("127.0.0.1", srv.web)).is_err(),
            "{name}"
        );
    }
    // One of the server's own ports. `start` picks them, so the entrance's is told as it is run.
    let srv = start(
        "same-port",
        &[&api[..], &on, &[("SAME_PORT", "4")]].concat(),
    );
    closed(&srv, "web_port_conflict");
}

/// `QRD_TLS_PORT=0`: no HTTPS API, so no domain to give away there; the entrance is served.
#[test]
fn the_entrance_without_the_https_api() {
    home();
    let env = [
        ("QRD_WEB", "Y"),
        ("QRD_WEB_HOST", HOST),
        ("QRD_TLS_PORT", "0"),
    ];
    let srv = start("no-tls", &env);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    assert!(TcpStream::connect(("127.0.0.1", srv.port + 4)).is_err());
}

/// Doc 66 §6: every session that started has its end in the records, however the server ended;
/// and right after a start a device not heard of yet is a reason to wait, not "offline".
#[test]
fn a_server_that_stops_leaves_no_session_open() {
    let mut srv = start("stops", &[("QRD_WEB", "Y"), ("QRD_WEB_HOST", HOST)]);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let (alice, _) = srv.account("alice");
    let token = srv.session(&alice);
    let ended = "select count(*) from audit_alarm where typ = 2025
        and json_extract(info, '$.event') = 'end' and json_extract(info, '$.reason') = ";
    for (id, how) in [
        ("900000041", "server_stop"),
        ("900000042", "server_interrupted"),
    ] {
        let d = Device::new(&srv, id, true);
        srv.own(&d, &alice);
        d.beat(&srv, json!({"v": 1, "on": true}));
        let session = Page::new(&srv, &token).talk(&d);
        until("the start", Duration::ZERO, || {
            (count(&srv, STARTED) == count(&srv, ENDED) + 1).then_some(())
        });
        let mut late = false;
        if how == "server_stop" {
            let t0 = Instant::now();
            srv.stop();
            // It goes without the record when that takes longer than this; the next run then
            // writes it, as after a crash.
            late = t0.elapsed() >= STOP_WAIT;
        } else {
            srv.child.0.kill().unwrap();
            srv.child.0.wait().unwrap();
        }
        drop(session);
        drop(d);
        srv.again();
        // Written before the entrance opened, and once.
        let n = |reason: &str| {
            count(
                &srv,
                &format!("{ended}'{reason}' and json_extract(info, '$.device') = '{id}'"),
            )
        };
        let (stop, cut) = (n("server_stop"), n("server_interrupted"));
        let clean = how == "server_stop" && !(late && cut == 1);
        assert_eq!(
            (stop, cut),
            (clean as i64, !clean as i64),
            "{how}, late: {late}"
        );
        assert_eq!(count(&srv, STARTED), count(&srv, ENDED));
    }
    // Known to be able to take browsers, but it has not registered with this run yet.
    let (_, v) = Page::new(&srv, &token).call(
        "POST",
        "/web/api/connect",
        Some(json!({"target": "900000042", "page_pk": base64::encode([1u8; 32])})),
    );
    assert_ne!(v["error"], "offline", "{v}");
}

/// Doc 66 §1: what `upgrade.sh` asks a running server through `QRDesk-utils`, and what it is
/// told when the key is not that server's.
#[test]
fn upgrade_checks_a_real_server() {
    let api = [("QRD_TLS_CERT", "api.pem"), ("QRD_TLS_KEY", "api.key")];
    let srv = start("upgrade", &api);
    let caps = srv.port + 4;
    until("the API", Duration::ZERO, || {
        TcpStream::connect(("127.0.0.1", caps)).ok()
    });
    let utils = |args: &[&str]| {
        let _one = one_at_a_time();
        let o = Command::new(env!("CARGO_BIN_EXE_QRDesk-utils"))
            .current_dir(&srv.dir)
            .arg("upgrade")
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(o.status.success(), "{args:?}: {text}");
        text
    };
    // As `ss` prints them.
    let main = format!("127.0.0.1:{}", srv.port);
    let https = format!("*:{caps}");
    let relay = format!("0.0.0.0:{}", srv.port + 1);
    let nobody = "127.0.0.1:1".to_owned();
    let (udp, nat) = (
        format!("udp:{main}"),
        format!("udp:127.0.0.1:{}", srv.port - 1),
    );
    let said = utils(&[
        "probe",
        "id_ed25519.pub",
        &main,
        &https,
        &relay,
        &nobody,
        &udp,
        &nat,
    ]);
    let want = format!(
        "{main} signal\n{https} caps\n{relay} open\n{nobody} closed\n{udp} signal\n{nat} signal\n"
    );
    assert_eq!(said, want);
    let other = base64::encode(sign::gen_keypair().0 .0);
    std::fs::write(srv.dir.join("other.pub"), other).unwrap();
    let said = utils(&["probe", "other.pub", &https]);
    assert_eq!(said, format!("{https} open\n"));

    // The database while the server is using it.
    let said = utils(&["look", "db_v2.sqlite3"]);
    assert!(said.contains("integrity ok"), "{said}");
    assert!(said.contains("mirror no"), "{said}");
    utils(&["copy", "db_v2.sqlite3", "copy.sqlite3"]);
    let said = utils(&["settle", "copy.sqlite3"]);
    assert!(said.contains("integrity ok"), "{said}");
    let said = utils(&["rehearse", "copy.sqlite3"]);
    assert!(said.contains("integrity ok"), "{said}");
}

/// Doc 71 §6: the file connection beside a screen session, and every way it is refused or ended.
#[test]
fn file_connections_end_to_end() {
    home();
    let env = [
        ("QRD_WEB", "Y"),
        ("QRD_WEB_HOST", HOST),
        ("QRD_WEB_FILES", "Y"),
        ("QRD_WEB_FILES_MB_PER_DAY", "1"),
        ("QRD_WEB_MAX_PER_ACCOUNT", "2"),
        ("QRD_WEB_MAX_PER_IP", "3"),
        ("QRD_WEB_CONNECT_PER_MIN", "1000"),
    ];
    let srv = start("files", &env);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let (alice, _) = srv.account("alice");
    let (bob, _) = srv.account("bob");
    let d1 = Device::new(&srv, "900000051", true);
    let d2 = Device::new(&srv, "900000052", true);
    let d3 = Device::new(&srv, "900000053", true);
    let on = json!({"v": 1, "on": true});
    for (d, u) in [(&d1, &alice), (&d2, &alice), (&d3, &bob)] {
        srv.own(d, u);
        d.beat(&srv, on.clone());
    }
    let refused = |st: u16, e: &str| Err((st, e.to_owned()));
    let a = Page::new(&srv, &srv.session(&alice));
    let other = Page::new(&srv, &srv.session(&alice));
    let b = Page::new(&srv, &srv.session(&bob));
    assert_eq!(a.call("GET", "/web/api/me", None).1["files"], true);

    // "Unchanged" over a real connection: no body, and nothing said about a length.
    let ask = |more: &[(&str, &str)]| {
        http(
            &mut tls(srv.web, HOST).unwrap().0,
            "GET",
            "/web/app.js",
            more,
            None,
        )
    };
    let line = |h: &str, k: &str| {
        let k = format!("{k}: ");
        let l = h
            .lines()
            .find_map(|l| l.strip_prefix(&k).map(str::to_owned));
        l.unwrap_or_default()
    };
    let (st, h, body) = ask(&[]);
    assert_eq!(
        (st, line(&h, "content-length")),
        (200, body.len().to_string())
    );
    let tag = line(&h, "etag");
    let (st, h2, none) = ask(&[("if-none-match", &tag)]);
    assert_eq!((st, none.as_str()), (304, ""), "{h2}");
    assert_eq!(
        line(&h2, "content-length"),
        "",
        "a length of 0 would be wrong"
    );
    for k in ["etag", "content-security-policy", "cache-control", "vary"] {
        assert_eq!(line(&h2, k), line(&h, k), "{k}");
    }

    // Only with a screen session of this very sign-in to this very device.
    assert_eq!(a.ask_files(&d1), refused(409, "no_session"));
    let mut screen = a.talk(&d1);
    let on_screen = d1.ticket().session;
    assert_eq!(a.ask_files(&d2), refused(409, "no_session"));
    assert_eq!(other.ask_files(&d1), refused(409, "no_session"));
    assert_eq!(b.ask_files(&d1), refused(404, "not_found"));

    // Its own ticket for the device, and both go on side by side.
    let cid = a.ask_files(&d1).unwrap();
    assert_eq!(other.open_with(&cid).ended(), "expired", "another sign-in");
    let mut f = a.open_with(&cid);
    f.joined(&srv.pk, &d1);
    let t = d1.ticket();
    assert_ne!(t.session, on_screen);
    assert_eq!(t.account, "alice");
    assert_eq!(a.open_with(&cid).ended(), "expired", "used twice");
    for i in 0..20u8 {
        screen.send(&[1, i]);
        f.send(&[2, i]);
        assert_eq!((screen.frame(), f.frame()), (vec![1, i], vec![2, i]));
    }

    // The device reports it as a file transfer of a browser.
    d1.post(
        &srv,
        "/api/audit/conn",
        &json!({"peer": [format!("web:{}", t.session), "alice"], "conn_id": 1, "type": 1,
                "nonce": uuid::Uuid::new_v4().to_string()}),
    );
    let marked = "select count(*) from audit_conn where source = 'browser' and conn_type = 1";
    assert_eq!(count(&srv, marked), 1);

    // It takes no place from the screens: the account may have two of them, and has.
    let screen2 = other.talk(&d1);
    assert_eq!(a.open(&d2.id).ended(), "busy");
    // One of an account at a time. Another sign-in waits, the same one takes over.
    let r = other.open_with(&other.ask_files(&d1).unwrap()).ended();
    assert_eq!(r, "busy");
    f.send(b"still there");
    assert_eq!(f.frame(), b"still there");
    let mut f2 = a.files(&d1);
    assert_eq!(f.ended(), "replaced");
    f2.send(b"new");
    assert_eq!(f2.frame(), b"new");

    // The other sign-in's screen may go; with its own the file connection goes at once.
    drop(screen2);
    std::thread::sleep(Duration::from_millis(500));
    f2.send(b"on");
    assert_eq!(f2.frame(), b"on");
    let cid = a.ask_files(&d1).unwrap();
    drop(screen);
    // Only the end of the screen session gives this code: no check from time to time does.
    assert_eq!(f2.ended(), "no_session");
    assert_eq!(a.open_with(&cid).ended(), "no_session", "asked for before");
    assert_eq!(a.ask_files(&d1), refused(409, "no_session"));

    // The same when the device ends the screen session, or the user signs out.
    let screen = a.talk(&d1);
    let mut f = a.files(&d1);
    assert_eq!(a.call("POST", "/web/api/logout", Some(json!({}))).0, 200);
    let why = f.ended();
    assert!(why == "expired" || why == "no_session", "{why}");
    drop(screen);

    // A device that went back to an old version, or was switched off meanwhile.
    let a = Page::new(&srv, &srv.session(&alice));
    let screen = a.talk(&d1);
    for (says, want) in [
        (Value::Null, "old_version"),
        (json!({"v": 1, "on": false}), "refused"),
    ] {
        d1.beat(&srv, says);
        let r = a.open_with(&a.ask_files(&d1).unwrap()).ended();
        assert_eq!(r, want);
    }
    d1.beat(&srv, on);
    drop(screen);

    // The day's volume, 1 MiB here, both ways together. The screen goes on.
    let mut screen = b.talk(&d3);
    let mut f = b.files(&d3);
    let piece = vec![7u8; 200 * 1024];
    let mut sent = 0;
    while f.ws.send(Message::Binary(piece.clone().into())).is_ok() {
        sent += 1;
        match f.next("the echo or the end", Duration::ZERO) {
            Ok(Message::Binary(got)) => assert_eq!(got.len(), piece.len()),
            Ok(Message::Ping(_)) => {}
            Ok(Message::Text(t)) => {
                assert!(t.contains("quota"), "{t}");
                break;
            }
            // In the middle of a frame only the reason of the closing message is left.
            Ok(Message::Close(c)) => {
                assert_eq!(c.unwrap().reason.as_str(), "quota");
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!((2..=4).contains(&sent), "{sent}");
    assert_eq!(b.ask_files(&d3), refused(403, "quota"));
    let again = Page::new(&srv, &srv.session(&bob));
    let screen2 = again.talk(&d3);
    assert_eq!(again.ask_files(&d3), refused(403, "quota"), "new sign-in");
    screen.send(b"screen");
    assert_eq!(screen.frame(), b"screen");
    drop((screen, screen2));

    // The records: every file connection says so and how much it moved, no screen session does.
    until("the ends to be written", Duration::ZERO, || {
        (count(&srv, ENDED) == count(&srv, STARTED)).then_some(())
    });
    let n = |what: &str| {
        count(
            &srv,
            &format!("select count(*) from audit_alarm where typ = 2025 and {what}"),
        )
    };
    let get = |k: &str| format!("json_extract(info, '$.{k}')");
    let (kind, event, bytes, reason) = (get("kind"), get("event"), get("bytes"), get("reason"));
    assert_eq!(n(&format!("{kind} = 'files' and {event} = 'start'")), 4);
    assert_eq!(
        n(&format!(
            "{kind} = 'files' and {event} = 'end' and {bytes} > 0"
        )),
        4
    );
    assert_eq!(n(&format!("{kind} is null and {bytes} is not null")), 0);
    assert_eq!(n(&format!("{reason} = 'quota' and {bytes} >= 1048576")), 1);
    assert_eq!(n(&format!("{reason} = 'replaced' and {event} = 'end'")), 1);
}

/// Without `QRD_WEB_FILES=Y` everything else works and file transfer does not exist.
#[test]
fn no_file_connections_while_off() {
    home();
    let srv = start("files-off", &[("QRD_WEB", "Y"), ("QRD_WEB_HOST", HOST)]);
    until("the entrance", Duration::ZERO, || tls(srv.web, HOST).ok());
    let (alice, _) = srv.account("alice");
    let d = Device::new(&srv, "900000061", true);
    srv.own(&d, &alice);
    d.beat(&srv, json!({"v": 1, "on": true}));
    let a = Page::new(&srv, &srv.session(&alice));
    let _screen = a.talk(&d);
    assert_eq!(a.call("GET", "/web/api/me", None).1["files"], false);
    assert_eq!(a.ask_files(&d), Err((403, "files_off".to_owned())));
}
