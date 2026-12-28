//! A simulated device for the browser test: real server, real relay, real page, and this in place
//! of the client. It uses the product's own encryption and ticket check (`hbb_common`). Loopback
//! and throw-away keys only.
//!
//! `testhost <server port> <server key> <sample directory> <id>=<kind> …`; kinds are in [`Kind`].
//! Writes one JSON object per line about what it received; reads commands from its input:
//! `<id> <command> [argument]`, see [`Host::command`].

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hbb_common::message_proto::qrd_web_file::Union as F;
use hbb_common::{
    bytes::BytesMut,
    message_proto::{message::Union as M, misc::Union as Mi, option_message::BoolOption, *},
    protobuf::Message as _,
    qrd_web_ticket::{verify_login, verify_ticket, WebTicket},
    rendezvous_proto::{rendezvous_message::Union as R, *},
    tcp::Encrypt,
};
use serde_json::{json, Value};
use sodiumoxide::crypto::{box_, generichash, hash::sha256, sign};
use std::{
    collections::HashMap,
    io::{BufRead, Read, Write},
    net::{TcpStream, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};

const PASSWORD: &str = "device password";
const SALT: &str = "testsalt";

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    /// Lets the page in at once, as with the switch on.
    Open,
    /// Wants [`PASSWORD`], then the code 123456.
    Password,
    /// Someone there accepts after a second.
    Accept,
    /// Says no with a text of its own.
    NoLogin,
    /// The real host's refusals: the first two instead of the challenge, the others to the login.
    WebOff,
    WebIdList,
    WebRefused,
    WebKind,
    Refuse,
    Silent,
    /// Lets the page in, but cannot tell whether it is locked.
    Older,
    /// Never reported that it can do this.
    Old,
    /// Reports that its switch is off.
    Off,
    /// Begins with as much as the relay lets through, made to grow when parsed.
    Huge,
    /// Offers only the old encryption.
    NoV2,
    /// Its session key is signed by another key.
    WrongKey,
    /// Registered once, then gone.
    Offline,
    /// Names a relay that is not on the server's list.
    BadRelay,
}

fn say(id: &str, v: Value) {
    let mut v = v;
    v["id"] = json!(id);
    println!("{v}");
}

fn now_secs() -> i64 {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    t.map_or(0, |d| d.as_secs() as i64)
}

fn put(s: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let n = data.len();
    let used = match n {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3f_ffff => 3,
        _ => 4,
    };
    let head = ((n as u32) << 2 | (used - 1) as u32).to_le_bytes();
    s.write_all(&[&head[..used], data].concat())
}

fn get(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b[..1])?;
    let more = usize::from(b[0] & 3);
    s.read_exact(&mut b[1..=more])?;
    let mut v = vec![0u8; (u32::from_le_bytes(b) >> 2) as usize];
    s.read_exact(&mut v)?;
    Ok(v)
}

// ------------------------------------------------------------------ videos

/// The frames of a file; the first is the key frame.
fn frames(dir: &Path, display: usize, codec: &str) -> Vec<Vec<u8>> {
    if codec.starts_with('h') {
        let b = std::fs::read(dir.join(format!("{display}.{codec}"))).expect("a sample");
        // Cut before every access unit delimiter.
        let delimiter = |i: usize| match codec {
            "h264" => b[i + 4] & 31 == 9,
            _ => b[i + 4] >> 1 & 63 == 35,
        };
        let cuts: Vec<usize> = (0..b.len() - 4)
            .filter(|&i| b[i..i + 4] == [0, 0, 0, 1] && delimiter(i))
            .chain([b.len()])
            .collect();
        return cuts.windows(2).map(|w| b[w[0]..w[1]].to_vec()).collect();
    }
    let b = std::fs::read(dir.join(format!("{display}.{codec}.ivf"))).expect("a sample");
    let (mut at, mut out) = (32, vec![]);
    while at + 12 <= b.len() {
        let n = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize;
        out.push(b[at + 12..at + 12 + n].to_vec());
        at += 12 + n;
    }
    out
}

fn video(codec: &str, display: usize, key: bool, data: Vec<u8>) -> Message {
    let e = EncodedVideoFrames {
        frames: vec![EncodedVideoFrame {
            data: data.into(),
            key,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut f = VideoFrame {
        display: display as i32,
        ..Default::default()
    };
    match codec {
        "vp8" => f.set_vp8s(e),
        "vp9" => f.set_vp9s(e),
        "av1" => f.set_av1s(e),
        "h264" => f.set_h264s(e),
        _ => f.set_h265s(e),
    }
    let mut m = Message::new();
    m.set_video_frame(f);
    m
}

// ------------------------------------------------------------------ a device

/// Heartbeats are held back: `* beats off`. A real device sends one every 15 s, so after a restart
/// of the server there is such a time, but not one a test could count on.
static QUIET: AtomicBool = AtomicBool::new(false);

/// Tokens for file connections with the account they are for; each is good once.
type Tokens = Arc<Mutex<HashMap<Vec<u8>, String>>>;

/// Files to fetch: the number in the last list, name, size.
type Shelf = Arc<Mutex<Vec<(u32, String, u64)>>>;

type Inbox = Arc<Mutex<HashMap<String, mpsc::Sender<Event>>>>;

enum Event {
    Frame(Vec<u8>),
    Command(String, String),
    End,
}

#[derive(Clone)]
struct Device {
    id: String,
    kind: Kind,
    port: u16,
    server_pk: [u8; 32],
    key: String,
    sk: sign::SecretKey,
    pk: sign::PublicKey,
    dir: PathBuf,
    inbox: Inbox,
    tokens: Tokens,
    shelf: Shelf,
    /// Gives files as well, and says so at the login. b81 does not.
    gives: std::sync::Arc<AtomicBool>,
    /// Tickets being served; the server repeats a request until it is answered.
    seen: Arc<Mutex<Vec<[u8; 16]>>>,
}

impl Device {
    fn register(&self) -> UdpSocket {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.connect(("127.0.0.1", self.port)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        udp.send(&self.own_key()).unwrap();
        udp.recv(&mut [0u8; 2048]).expect("RegisterPk answered");
        udp
    }

    fn own_key(&self) -> Vec<u8> {
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: self.id.clone(),
            uuid: self.id.as_bytes().to_vec().into(),
            pk: self.pk.0.to_vec().into(),
            ..Default::default()
        });
        m.write_to_bytes().unwrap()
    }

    /// The signed heartbeat, with or without the ability to serve a browser.
    fn beat(&self) {
        let mut body = json!({"id": self.id});
        if self.kind != Kind::Old {
            body["qrd_web"] = json!({"v": 1, "on": self.kind != Kind::Off});
        }
        let body = body.to_string();
        let (ts, path) = (now_secs().to_string(), "/api/heartbeat");
        let nonce = hex(&sodiumoxide::randombytes::randombytes(16));
        let hash = hex(&sha256::hash(body.as_bytes()).0);
        let text = format!("QRD2Q\nPOST\n{path}\n{ts}\n{nonce}\n{hash}");
        let sig = B64.encode(sign::sign_detached(text.as_bytes(), &self.sk).to_bytes());
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", self.port - 2)) else {
            return;
        };
        let _ = write!(
            s,
            "POST {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
             content-type: application/json\r\ncontent-length: {}\r\nx-qrd-id: {}\r\n\
             x-qrd-ts: {ts}\r\nx-qrd-nonce: {nonce}\r\nx-qrd-sig2: {sig}\r\n\r\n{body}",
            body.len(),
            self.id
        );
        let mut answer = String::new();
        let _ = s.read_to_string(&mut answer);
        // Nothing at all: the server went away meanwhile.
        assert!(
            answer.is_empty() || answer.starts_with("HTTP/1.1 200"),
            "heartbeat: {answer}"
        );
    }

    fn run(self, udp: UdpSocket) {
        let mut buf = [0u8; 4096];
        let mut last: Option<Instant> = None;
        loop {
            if last.map_or(true, |t| t.elapsed() > Duration::from_secs(5)) {
                last = Some(Instant::now());
                let mut m = RendezvousMessage::new();
                m.set_register_peer(RegisterPeer {
                    id: self.id.clone(),
                    ..Default::default()
                });
                let _ = udp.send(&m.write_to_bytes().unwrap());
                if !QUIET.load(Ordering::Relaxed) {
                    self.beat();
                }
            }
            let Ok(n) = udp.recv(&mut buf) else { continue };
            let m = RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap();
            match m.union {
                Some(R::PunchHole(p)) => {
                    let d = self.clone();
                    std::thread::spawn(move || d.meet(p));
                }
                // The server was restarted and does not know the device any more.
                Some(R::RegisterPeerResponse(r)) if r.request_pk => {
                    let _ = udp.send(&self.own_key());
                    last = None;
                    std::thread::sleep(Duration::from_millis(200));
                }
                _ => {}
            }
        }
    }

    fn meet(self, p: PunchHole) {
        let t = verify_ticket(&self.server_pk, &p.qrd_web_ticket, &self.id, now_secs())
            .expect("a valid ticket");
        {
            let mut seen = self.seen.lock().unwrap();
            if seen.contains(&t.nonce) {
                return;
            }
            seen.push(t.nonce);
        }
        say(&self.id, json!({"ev": "asked", "account": t.account}));
        if self.kind == Kind::Silent {
            return;
        }
        let uuid = B64.encode(sodiumoxide::randombytes::randombytes(16));
        let mut rr = RelayResponse {
            socket_addr: p.socket_addr,
            uuid: uuid.clone(),
            relay_server: p.relay_server.clone(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        match self.kind {
            Kind::Refuse => rr.refuse_reason = "no".into(),
            Kind::BadRelay => rr.relay_server = "relay.example.test:41117".into(),
            _ => {}
        }
        rr.set_id(self.id.clone());
        let mut m = RendezvousMessage::new();
        m.set_relay_response(rr);
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        put(&mut s, &m.write_to_bytes().unwrap()).unwrap();
        if matches!(self.kind, Kind::Refuse | Kind::BadRelay) {
            return;
        }
        let mut s = TcpStream::connect(p.relay_server).unwrap();
        s.set_nodelay(true).unwrap();
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            licence_key: self.key.clone(),
            uuid,
            ..Default::default()
        });
        put(&mut s, &m.write_to_bytes().unwrap()).unwrap();
        let id = self.id.clone();
        let why = self.serve(s, t).err().map(|e| e.to_string());
        say(&id, json!({"ev": "end", "why": why}));
    }

    fn serve(self, mut s: TcpStream, ticket: WebTicket) -> std::io::Result<()> {
        if self.kind == Kind::Huge {
            put(&mut s, &many_displays(8_000_000))?;
            let left = get(&mut s).is_err();
            say(&self.id, json!({"ev": "huge", "left": left}));
            return Ok(());
        }
        // The device's half of the handshake, as in client/src/server.rs.
        let (our_pk, our_sk) = box_::gen_keypair();
        let me = IdPk {
            id: self.id.clone(),
            pk: our_pk.0.to_vec().into(),
            qrd_enc: if self.kind == Kind::NoV2 { 0 } else { 2 },
            ..Default::default()
        };
        let other = sign::gen_keypair().1;
        let by = if self.kind == Kind::WrongKey {
            &other
        } else {
            &self.sk
        };
        let signed = sign::sign(&me.write_to_bytes().unwrap(), by);
        let mut m = Message::new();
        m.set_signed_id(SignedId {
            id: signed.clone().into(),
            ..Default::default()
        });
        put(&mut s, &m.write_to_bytes().unwrap())?;
        let first = Message::parse_from_bytes(&get(&mut s)?).unwrap();
        let Some(M::PublicKey(k)) = first.union else {
            panic!("no PublicKey")
        };
        assert_eq!(k.qrd_enc, 2);
        let key = Encrypt::decode(&k.symmetric_value, &k.asymmetric_value, &our_sk).unwrap();
        let parts: [&[u8]; 3] = [&signed, &k.asymmetric_value, &k.symmetric_value];
        let crypto = Encrypt::new_v2(key, &parts, false).unwrap();
        let mut st = generichash::State::new(Some(32), None).unwrap();
        parts.iter().for_each(|p| st.update(p).unwrap());
        let transcript: [u8; 32] = st.finalize().unwrap().as_ref().try_into().unwrap();

        let (tx, rx) = mpsc::channel();
        let before = self
            .inbox
            .lock()
            .unwrap()
            .insert(self.id.clone(), tx.clone());
        let mine = tx.clone();
        let mut r = s.try_clone()?;
        std::thread::spawn(move || {
            while let Ok(f) = get(&mut r) {
                if tx.send(Event::Frame(f)).is_err() {
                    return;
                }
            }
            let _ = tx.send(Event::End);
        });
        let codec = "vp9".to_owned();
        let mut h = Host {
            clips: load(&self.dir, &codec),
            d: self,
            s,
            crypto,
            ticket,
            transcript,
            challenge: hex(&sodiumoxide::randombytes::randombytes(6)),
            active: false,
            signed: false,
            passed: false,
            accept_at: None,
            codec,
            shown: Some(0),
            at: 0,
            waiting: None,
            heavy: 0,
            next: Instant::now(),
            gap: Duration::from_millis(33),
            sent: 0,
            acks: 0,
            tamper: false,
            no_keyboard: false,
            lock: "locked".into(),
            files: false,
            inboxes: Some((before, mine)),
            box_: FileBox::default(),
        };
        h.run(rx)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn load(dir: &Path, codec: &str) -> [Vec<Vec<u8>>; 2] {
    [frames(dir, 0, codec), frames(dir, 1, codec)]
}

/// `PeerInfo` with `n` empty displays of two bytes each.
fn many_displays(n: usize) -> Vec<u8> {
    let field = |number: u64, len: usize| {
        let mut b = vec![];
        for mut v in [number << 3 | 2, len as u64] {
            while v > 0x7f {
                b.push(v as u8 | 0x80);
                v >>= 7;
            }
            b.push(v as u8);
        }
        b
    };
    let one = PeerInfo {
        displays: vec![DisplayInfo::new()],
        ..Default::default()
    };
    let list = one.write_to_bytes().unwrap().repeat(n);
    [field(25, list.len()), list].concat()
}

fn displays(n: usize) -> Vec<DisplayInfo> {
    let d = |x, width, height| DisplayInfo {
        x,
        width,
        height,
        name: format!("Display {x}"),
        online: true,
        ..Default::default()
    };
    [d(0, 1920, 1080), d(1920, 1280, 720)][..n].to_vec()
}

/// What the real host takes from a browser (client/src/qrd_web_host.rs, `early`, `accepts`,
/// `option_for`). Written again here, so that a change on either side shows in the test.
fn takes(u: &M, active: bool, signed: bool) -> bool {
    match u {
        M::TestDelay(_) => true,
        M::Misc(m) if matches!(m.union, Some(Mi::CloseReason(_))) => true,
        M::LoginRequest(l) => {
            // A file connection says nothing else.
            let files = matches!(l.union, Some(login_request::Union::QrdWebFiles(_)));
            !active && (!files || (l.option.is_none() && l.password.is_empty()))
        }
        M::Auth2fa(_) => !active && signed,
        _ if !active => false,
        M::MouseEvent(_) | M::KeyEvent(_) => true,
        M::Clipboard(c) => c.format.enum_value() == Ok(ClipboardFormat::Text),
        M::Misc(m) => match &m.union {
            Some(Mi::Option(o)) => only_listed(o),
            // With a size it would change the resolution.
            Some(Mi::SwitchDisplay(s)) => (s.width, s.height) == (0, 0),
            Some(
                Mi::CaptureDisplays(_)
                | Mi::RefreshVideoDisplay(_)
                | Mi::VideoReceived(_)
                | Mi::QrdHeld(_),
            ) => true,
            Some(Mi::QrdWebLock(l)) => l.state == qrd_web_lock::State::ASK.into(),
            Some(Mi::QrdWebFile(f)) => matches!(f.union, Some(F::Ask(_) | F::OpenFolder(_))),
            _ => false,
        },
        _ => false,
    }
}

/// The same for a file connection (`accepts_on_files` there).
fn takes_on_files(u: &M) -> bool {
    match u {
        M::TestDelay(_) => true,
        M::Misc(m) => match &m.union {
            Some(Mi::CloseReason(_)) => true,
            Some(Mi::QrdWebFile(f)) => matches!(
                f.union,
                Some(
                    F::Offer(_) | F::Data(_) | F::Credit(_) | F::Cancel(_) | F::List(_) | F::Get(_)
                )
            ),
            _ => false,
        },
        _ => false,
    }
}

const BLOCK: usize = 60 * 1024;
const WINDOW: u64 = 1 << 20;

/// A file on its way in.
struct Coming {
    id: u32,
    name: String,
    size: u64,
    credit: u64,
    data: Vec<u8>,
}

/// A file on its way out.
struct Going {
    id: u32,
    size: u64,
    at: u64,
    credit: u64,
}

/// What a file connection has here, in memory instead of on the disk.
#[derive(Default)]
struct FileBox {
    coming: Option<Coming>,
    going: Option<Going>,
    /// Refuses the next one with this code.
    refuse: String,
    /// Gives no credit and sends nothing, as during an administrator's prompt.
    stalled: bool,
    /// Says nothing when a file is complete.
    mute: bool,
    /// Requests that are no content, and since when they are counted.
    requests: (f64, Option<Instant>),
}

/// Content of a file to fetch: nothing that repeats within a block or fits at another place.
fn content(at: u64, n: usize) -> Vec<u8> {
    (at..at + n as u64)
        .map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect()
}

fn word(u: F) -> Mi {
    Mi::QrdWebFile(QrdWebFile {
        union: Some(u),
        ..Default::default()
    })
}

fn answer(id: u32, error: &str) -> QrdWebFileAnswer {
    QrdWebFileAnswer {
        id,
        error: error.into(),
        ..Default::default()
    }
}

fn done(id: u32, error: &str, saved_as: &str) -> Mi {
    word(F::Done(QrdWebFileDone {
        id,
        error: error.into(),
        saved_as: saved_as.into(),
        ..Default::default()
    }))
}

/// One field that is not listed, and the real host drops the whole message.
fn only_listed(o: &OptionMessage) -> bool {
    let kept = OptionMessage {
        image_quality: o.image_quality,
        custom_image_quality: o.custom_image_quality.max(0),
        custom_fps: o.custom_fps.max(0),
        supported_decoding: o.supported_decoding.clone(),
        qrd_view_size: o.qrd_view_size,
        disable_audio: o.disable_audio,
        disable_clipboard: o.disable_clipboard,
        disable_keyboard: o.disable_keyboard,
        show_remote_cursor: o.show_remote_cursor,
        qrd_keep_resolution: o.qrd_keep_resolution,
        ..Default::default()
    };
    kept == *o && o.image_quality.enum_value().is_ok()
}

struct Host {
    d: Device,
    s: TcpStream,
    crypto: Encrypt,
    ticket: WebTicket,
    transcript: [u8; 32],
    challenge: String,
    active: bool,
    /// The page's signature was right.
    signed: bool,
    /// The password was right; the second step is next.
    passed: bool,
    accept_at: Option<Instant>,
    codec: String,
    clips: [Vec<Vec<u8>>; 2],
    shown: Option<usize>,
    at: usize,
    /// Since when an answer to the last frame is due.
    waiting: Option<Instant>,
    /// Bytes to add to the next key frame, once.
    heavy: usize,
    next: Instant,
    gap: Duration,
    sent: u64,
    acks: u64,
    tamper: bool,
    /// The page asked for its input to be ignored; then none may come.
    no_keyboard: bool,
    /// What to answer to a request to lock; empty: nothing.
    lock: String,
    /// This one is for files only.
    files: bool,
    /// Where commands for this device went before, and where to this connection; until the login.
    inboxes: Option<(Option<mpsc::Sender<Event>>, mpsc::Sender<Event>)>,
    box_: FileBox,
}

impl Host {
    /// The login of a file connection: the token, once, and for the same account.
    fn on_files_login(&mut self, l: &LoginRequest) -> std::io::Result<bool> {
        let sig = verify_login(
            &self.ticket,
            &self.challenge,
            &self.transcript,
            &l.qrd_web_sig,
        );
        let token = l.qrd_web_files().token.to_vec();
        let whose = self.d.tokens.lock().unwrap().remove(&token);
        let ok = sig.is_ok() && whose.as_ref() == Some(&self.ticket.account);
        self.say(json!({"ev": "files_login", "ok": ok}));
        // Commands for the device go to the session with the screen again, those for `<id>/f` here.
        if let Some((before, mine)) = self.inboxes.take() {
            let mut all = self.d.inbox.lock().unwrap();
            if let Some(b) = before {
                all.insert(self.d.id.clone(), b);
            }
            all.insert(format!("{}/f", self.d.id), mine);
        }
        if !ok {
            self.login_error("Browser login refused")?;
            std::thread::sleep(Duration::from_millis(300));
            return Ok(false);
        }
        (self.active, self.files, self.shown) = (true, true, None);
        let mut r = LoginResponse::new();
        r.set_peer_info(PeerInfo {
            version: "1.9.0".into(),
            ..Default::default()
        });
        let mut m = Message::new();
        m.set_login_response(r);
        self.send(&m)?;
        Ok(true)
    }

    /// As the real host does it (client/src/server/qrd_web_gate.rs, client/src/qrd_web_files.rs):
    /// one file at a time, blocks that follow on, nothing beyond the credit, and not too many requests.
    fn on_file(&mut self, u: F) -> std::io::Result<bool> {
        if !matches!(u, F::Data(_)) {
            let (n, at) = self.box_.requests;
            let more = at.map_or(60.0, |t| n + t.elapsed().as_secs_f64() * 5.0);
            self.box_.requests = (more.min(60.0) - 1.0, Some(Instant::now()));
            if more < 1.0 {
                self.say(json!({"ev": "unexpected", "files": "too many requests"}));
                return Ok(false);
            }
        }
        let refuse = std::mem::take(&mut self.box_.refuse);
        let busy = self.box_.coming.is_some() || self.box_.going.is_some();
        match u {
            F::Offer(o) => {
                if busy || !refuse.is_empty() {
                    if busy {
                        self.say(json!({"ev": "unexpected", "files": "two at once"}));
                    }
                    self.misc(word(F::Answer(answer(o.id, &refuse))))?;
                    return Ok(true);
                }
                self.say(json!({"ev": "offer", "name": o.name, "size": o.size}));
                let credit = if self.box_.stalled {
                    0
                } else {
                    o.size.min(WINDOW)
                };
                self.box_.coming = Some(Coming {
                    id: o.id,
                    name: o.name.clone(),
                    size: o.size,
                    credit,
                    data: vec![],
                });
                let mut a = answer(o.id, "");
                a.credit = credit;
                self.misc(word(F::Answer(a)))?;
                self.whole()?;
            }
            F::Data(d) => {
                let Some(c) = self.box_.coming.as_mut().filter(|c| c.id == d.id) else {
                    return Ok(true);
                };
                let end = c.data.len() as u64 + d.data.len() as u64;
                let good = d.offset == c.data.len() as u64
                    && (1..=BLOCK).contains(&d.data.len())
                    && end <= c.credit.min(c.size);
                if !good {
                    self.say(json!({"ev": "unexpected", "files": "bad data"}));
                    return Ok(false);
                }
                c.data.extend_from_slice(&d.data);
                self.credit()?;
                self.whole()?;
            }
            F::Cancel(id) => {
                let coming = self.box_.coming.take().filter(|c| c.id == id);
                let going = self.box_.going.take().filter(|g| g.id == id);
                self.say(json!({"ev": "cancel", "known": coming.is_some() || going.is_some()}));
                self.misc(done(id, "cancelled", ""))?;
            }
            F::List(_) | F::Get(_) if !self.d.gives.load(Ordering::SeqCst) => {
                self.say(json!({"ev": "unexpected", "files": "nothing to fetch was announced"}));
            }
            F::List(_) => {
                let mut shelf = self.d.shelf.lock().unwrap().clone();
                for f in &mut shelf {
                    f.0 = u32::from_le_bytes(
                        sodiumoxide::randombytes::randombytes(4).try_into().unwrap(),
                    );
                }
                let entry = |(key, name, size): &(u32, String, u64)| QrdWebFileEntry {
                    key: *key,
                    name: name.clone(),
                    size: *size,
                    ..Default::default()
                };
                let l = QrdWebFileList {
                    entries: shelf.iter().map(entry).collect(),
                    skipped: 2 * u32::from(!shelf.is_empty()),
                    error: refuse,
                    ..Default::default()
                };
                *self.d.shelf.lock().unwrap() = shelf;
                self.say(json!({"ev": "list"}));
                self.misc(word(F::List(l)))?;
            }
            F::Get(g) => {
                let shelf = self.d.shelf.lock().unwrap().clone();
                let f = shelf.into_iter().find(|f| f.0 == g.key);
                self.say(json!({"ev": "get", "name": f.as_ref().map(|f| &f.1)}));
                let (f, why) = match f {
                    Some(f) if refuse.is_empty() && !busy => (f, String::new()),
                    Some(f) => (f, refuse),
                    None => (Default::default(), "changed".into()),
                };
                let mut a = answer(g.id, &why);
                if why.is_empty() {
                    (a.name, a.size) = (f.1, f.2);
                    self.box_.going = Some(Going {
                        id: g.id,
                        size: f.2,
                        at: 0,
                        credit: 0,
                    });
                }
                self.misc(word(F::Answer(a)))?;
                self.go()?;
            }
            F::Credit(c) => {
                let mut wrong = false;
                if let Some(g) = self.box_.going.as_mut().filter(|g| g.id == c.id) {
                    wrong = c.received > g.at || c.credit > g.size || c.credit < g.credit;
                    g.credit = c.credit.min(c.received + WINDOW);
                }
                if wrong {
                    self.say(json!({"ev": "unexpected", "files": format!("{c:?}")}));
                }
                self.go()?;
            }
            _ => {}
        }
        Ok(true)
    }

    /// More credit in steps of 64 KB, and none for the last of it, as from the real host.
    fn credit(&mut self) -> std::io::Result<()> {
        let stalled = self.box_.stalled;
        let Some(c) = self.box_.coming.as_mut().filter(|_| !stalled) else {
            return Ok(());
        };
        let received = c.data.len() as u64;
        let to = c.size.min(received + WINDOW);
        if to >= c.credit + 65_536 || (to == c.size && to > c.credit) {
            c.credit = to;
            let m = word(F::Credit(QrdWebFileCredit {
                id: c.id,
                received,
                credit: to,
                ..Default::default()
            }));
            self.misc(m)?;
        }
        Ok(())
    }

    /// Says so when all of a file has come.
    fn whole(&mut self) -> std::io::Result<()> {
        if let Some(c) = self.box_.coming.take_if(|c| c.data.len() as u64 == c.size) {
            let sum = hex(&sha256::hash(&c.data).0);
            self.say(json!({"ev": "file", "name": c.name, "size": c.size, "sum": sum}));
            // As if that name was taken.
            let (stem, end) = c.name.rsplit_once('.').unwrap_or((&c.name, "bin"));
            if self.box_.mute {
                return Ok(());
            }
            self.misc(done(c.id, "", &format!("{stem} (1).{end}")))?;
        }
        Ok(())
    }

    fn go(&mut self) -> std::io::Result<()> {
        while let Some(g) = self.box_.going.as_mut().filter(|_| !self.box_.stalled) {
            let n = (g.credit.min(g.size) - g.at).min(BLOCK as u64);
            let (id, at) = (g.id, g.at);
            g.at += n;
            // The page's last word is a credit as well: then all of it is there.
            if n == 0 {
                if g.at == g.size && g.credit == g.size {
                    self.box_.going = None;
                    self.say(json!({"ev": "sent"}));
                    self.misc(done(id, "", ""))?;
                }
                return Ok(());
            }
            self.misc(word(F::Data(QrdWebFileData {
                id,
                offset: at,
                data: content(at, n as usize).into(),
                ..Default::default()
            })))?;
        }
        Ok(())
    }

    /// On the session with the screen.
    fn on_file_word(&mut self, u: F) -> std::io::Result<()> {
        match u {
            F::Ask(_) => {
                self.say(json!({"ev": "ask_files"}));
                let mut g = QrdWebFileGrant {
                    error: std::mem::take(&mut self.box_.refuse),
                    ..Default::default()
                };
                if g.error.is_empty() {
                    let token = sodiumoxide::randombytes::randombytes(32);
                    let mut all = self.d.tokens.lock().unwrap();
                    all.insert(token.clone(), self.ticket.account.clone());
                    g.token = token.into();
                }
                self.misc(word(F::Grant(g)))?;
            }
            F::OpenFolder(f) => {
                self.say(json!({"ev": "folder", "which": f.which.value()}));
            }
            _ => {}
        }
        Ok(())
    }

    fn send(&mut self, m: &Message) -> std::io::Result<()> {
        let mut c = self.crypto.enc(&m.write_to_bytes().unwrap());
        if std::mem::take(&mut self.tamper) {
            c[5] ^= 1;
        }
        put(&mut self.s, &c)
    }

    fn misc(&mut self, u: Mi) -> std::io::Result<()> {
        let mut m = Message::new();
        m.set_misc(Misc {
            union: Some(u),
            ..Default::default()
        });
        self.send(&m)
    }

    fn say(&self, v: Value) {
        say(&self.d.id, v);
    }

    fn login_error(&mut self, e: &str) -> std::io::Result<()> {
        let mut r = LoginResponse::new();
        r.set_error(e.into());
        let mut m = Message::new();
        m.set_login_response(r);
        self.send(&m)
    }

    fn let_in(&mut self) -> std::io::Result<()> {
        self.active = true;
        let mut r = LoginResponse::new();
        r.set_peer_info(PeerInfo {
            hostname: "test-host".into(),
            platform: "Windows".into(),
            version: "1.9.0".into(),
            displays: displays(2),
            platform_additions: if self.d.kind == Kind::Older {
                String::new()
            } else {
                let mut files = json!({"v": 1, "on": true});
                if self.d.gives.load(Ordering::SeqCst) {
                    files["fetch"] = true.into();
                }
                json!({"qrd_web_lock": 1, "qrd_web_files": files}).to_string()
            },
            ..Default::default()
        });
        let mut m = Message::new();
        m.set_login_response(r);
        self.send(&m)?;
        // An arrow in green, once.
        let mut rgba = vec![0u8; 24 * 24 * 4];
        for i in 0..24 * 24 {
            if i % 24 <= i / 24 {
                rgba[i * 4..i * 4 + 4].copy_from_slice(&[0, 200, 0, 255]);
            }
        }
        let mut m = Message::new();
        m.set_cursor_data(CursorData {
            id: 42,
            width: 24,
            height: 24,
            colors: zstd::encode_all(&rgba[..], 3)?.into(),
            ..Default::default()
        });
        self.send(&m)
    }

    fn run(&mut self, rx: mpsc::Receiver<Event>) -> std::io::Result<()> {
        let refusal = match self.d.kind {
            Kind::WebOff => "Browser control is turned off on this device",
            Kind::WebIdList => "This device only accepts listed device IDs, and a browser has none",
            _ => "",
        };
        if !refusal.is_empty() {
            // Closes at once, like the real one.
            return self.login_error(refusal);
        }
        let mut m = Message::new();
        m.set_hash(Hash {
            salt: SALT.into(),
            challenge: self.challenge.clone(),
            ..Default::default()
        });
        self.send(&m)?;
        let mut asked = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(5)) {
                Ok(Event::Frame(f)) => {
                    let mut b = BytesMut::from(&f[..]);
                    self.crypto.dec(&mut b).expect("the page's frame opens");
                    if let Some(u) = Message::parse_from_bytes(&b).unwrap().union {
                        if !self.on(u)? {
                            return Ok(());
                        }
                    }
                }
                Ok(Event::Command(c, arg)) => self.command(&c, &arg)?,
                Ok(Event::End) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if self.accept_at.is_some_and(|t| Instant::now() > t) {
                self.accept_at = None;
                self.let_in()?;
            }
            if self.active && asked.elapsed() > Duration::from_secs(1) {
                asked = Instant::now();
                let mut m = Message::new();
                m.set_test_delay(TestDelay {
                    time: now_secs(),
                    ..Default::default()
                });
                self.send(&m)?;
            }
            // One frame at a time: the next goes out after the answer to the last, or after three
            // seconds without one, like the real host (`wait_inflight`).
            let due = self
                .waiting
                .map_or(true, |t| t.elapsed() > Duration::from_secs(3));
            if let (true, Some(i), true) = (self.active, self.shown, due) {
                if Instant::now() >= self.next {
                    self.next = Instant::now() + self.gap;
                    let clip = &self.clips[i];
                    let mut data = clip[self.at].clone();
                    if self.at == 0 {
                        data.resize(data.len() + std::mem::take(&mut self.heavy), 0);
                    }
                    let m = video(&self.codec, i, self.at == 0, data);
                    self.at = (self.at + 1) % clip.len();
                    self.waiting = Some(Instant::now());
                    self.sent += 1;
                    self.send(&m)?;
                }
            }
        }
    }

    fn on(&mut self, u: M) -> std::io::Result<bool> {
        let takes = if self.files {
            takes_on_files(&u)
        } else {
            takes(&u, self.active, self.signed)
        };
        if !takes {
            self.say(json!({"ev": "unexpected", "msg": format!("{u:?}")}));
            return Ok(true);
        }
        let input = matches!(u, M::KeyEvent(_) | M::MouseEvent(_) | M::Clipboard(_));
        if self.no_keyboard && input {
            self.say(json!({"ev": "unexpected", "watching": format!("{u:?}")}));
        }
        match u {
            M::LoginRequest(l) if l.has_qrd_web_files() => return self.on_files_login(&l),
            M::LoginRequest(l) => {
                self.inboxes = None;
                if !l.option.as_ref().map_or(true, only_listed) {
                    self.say(json!({"ev": "unexpected", "msg": format!("{:?}", l.option)}));
                }
                let sig = verify_login(
                    &self.ticket,
                    &self.challenge,
                    &self.transcript,
                    &l.qrd_web_sig,
                );
                self.say(json!({
                    "ev": "login", "sig": sig.is_ok(), "name": l.my_name, "caps": l.qrd_caps,
                    "view": l.option.qrd_view_size, "quality": l.option.image_quality.value(),
                    "fps": l.option.custom_fps, "keep": l.option.qrd_keep_resolution.value(),
                    "no_keyboard": l.option.disable_keyboard.value(),
                    "pointer": l.option.show_remote_cursor.value(),
                }));
                self.no_keyboard = l.option.disable_keyboard == BoolOption::Yes.into();
                if sig.is_err() {
                    return Ok(false);
                }
                self.signed = true;
                match self.d.kind {
                    Kind::Password => {
                        let h = sha256::hash(format!("{PASSWORD}{SALT}").as_bytes()).0;
                        let want = sha256::hash(&[&h[..], self.challenge.as_bytes()].concat()).0;
                        if l.password.is_empty() {
                            self.login_error("Empty Password")?;
                        } else if l.password[..] != want {
                            self.login_error("Wrong Password")?;
                        } else {
                            self.passed = true;
                            self.login_error("2FA Required")?;
                        }
                    }
                    Kind::Accept => {
                        self.accept_at = Some(Instant::now() + Duration::from_secs(1));
                        self.login_error("No Password Access")?;
                    }
                    Kind::NoLogin | Kind::WebRefused | Kind::WebKind => {
                        self.login_error(match self.d.kind {
                            Kind::WebRefused => "Browser login refused",
                            Kind::WebKind => "A browser can only control the screen",
                            _ => "Not <b>today</b>",
                        })?;
                        // The reason has to be read before the connection goes.
                        std::thread::sleep(Duration::from_millis(300));
                        return Ok(false);
                    }
                    _ => self.let_in()?,
                }
            }
            M::Auth2fa(a) if self.passed => {
                if a.code == "123456" {
                    self.let_in()?;
                } else {
                    self.login_error("Wrong 2FA Code")?;
                }
            }
            M::TestDelay(t) if t.from_client => {
                let mut m = Message::new();
                m.set_test_delay(t);
                self.send(&m)?;
            }
            M::TestDelay(_) => {}
            M::KeyEvent(k) => {
                let what = match k.union {
                    Some(key_event::Union::Chr(c)) => json!(c),
                    Some(key_event::Union::ControlKey(c)) => json!(format!("{:?}", c.unwrap())),
                    Some(key_event::Union::Seq(s)) => json!({ "text": s }),
                    _ => Value::Null,
                };
                self.say(json!({"ev": "key", "key": what, "down": k.down}));
            }
            M::MouseEvent(e) => {
                self.say(json!({"ev": "mouse", "mask": e.mask, "x": e.x, "y": e.y}))
            }
            M::Clipboard(c) => {
                let b = if c.compress {
                    zstd::decode_all(&c.content[..])?
                } else {
                    c.content.to_vec()
                };
                let t = String::from_utf8(b).expect("text");
                let start: String = t.chars().take(40).collect();
                self.say(json!({"ev": "clipboard", "text": start, "len": t.len()}));
            }
            M::Misc(m) => match m.union {
                Some(Mi::VideoReceived(_)) => {
                    self.waiting = None;
                    self.acks += 1;
                }
                Some(Mi::RefreshVideoDisplay(i)) => {
                    self.at = 0;
                    self.say(json!({"ev": "refresh", "display": i}));
                }
                Some(Mi::SwitchDisplay(s)) => {
                    self.say(json!({"ev": "switch", "display": s.display}))
                }
                Some(Mi::CaptureDisplays(c)) => {
                    self.shown = c.set.first().map(|i| *i as usize);
                    self.at = 0;
                    self.say(json!({"ev": "capture", "set": c.set}));
                }
                Some(Mi::Option(o)) => {
                    if o.custom_fps > 0 {
                        self.gap = Duration::from_millis(1000 / o.custom_fps as u64);
                    }
                    match o.disable_keyboard.enum_value() {
                        Ok(BoolOption::Yes) => self.no_keyboard = true,
                        Ok(BoolOption::No) => self.no_keyboard = false,
                        _ => {}
                    }
                    self.say(json!({
                        "ev": "option", "fps": o.custom_fps, "view": o.qrd_view_size,
                        "quality": o.image_quality.value(),
                        "no_clipboard": o.disable_clipboard.value(),
                        "no_keyboard": o.disable_keyboard.value(),
                        "pointer": o.show_remote_cursor.value(),
                        "keep": o.qrd_keep_resolution.value(),
                    }));
                }
                Some(Mi::QrdHeld(h)) => {
                    self.say(json!({"ev": "held", "keys": h.keys.len(), "buttons": h.buttons}))
                }
                Some(Mi::QrdWebFile(f)) => match f.union {
                    Some(u) if self.files => return self.on_file(u),
                    Some(u) => self.on_file_word(u)?,
                    None => {}
                },
                Some(Mi::QrdWebLock(_)) => {
                    use qrd_web_lock::State;
                    self.say(json!({"ev": "lock", "taken": !self.no_keyboard}));
                    let state = match self.lock.as_str() {
                        _ if self.no_keyboard => State::DENIED,
                        "locked" => State::LOCKED,
                        "open" => State::NOT_LOCKED,
                        "unknown" => State::UNKNOWN,
                        _ => return Ok(true),
                    };
                    self.misc(Mi::QrdWebLock(QrdWebLock {
                        state: state.into(),
                        ..Default::default()
                    }))?;
                }
                Some(Mi::CloseReason(r)) => {
                    self.say(json!({"ev": "close", "reason": r}));
                    return Ok(false);
                }
                other => self.say(json!({"ev": "unexpected", "misc": format!("{other:?}")})),
            },
            other => self.say(json!({"ev": "unexpected", "msg": format!("{other:?}")})),
        }
        Ok(true)
    }

    fn command(&mut self, c: &str, arg: &str) -> std::io::Result<()> {
        match c {
            "stats" => self.say(json!({"ev": "stats", "sent": self.sent, "acks": self.acks})),
            "codec" => {
                self.codec = arg.to_owned();
                self.clips = load(&self.d.dir, arg);
                self.at = 0;
            }
            // One message that would take up a gigabyte once parsed.
            "flood" if arg == "displays" => {
                let c = self.crypto.enc(&many_displays(8_000_000));
                put(&mut self.s, &c)?;
            }
            "flood" => {
                let mut f = VideoFrame::new();
                f.set_vp9s(EncodedVideoFrames {
                    frames: vec![EncodedVideoFrame::new(); 8_000_000],
                    ..Default::default()
                });
                let mut m = Message::new();
                m.set_video_frame(f);
                self.send(&m)?;
            }
            "fps" => self.gap = Duration::from_micros(1_000_000 / arg.parse::<u64>().unwrap()),
            // A large next key frame. Only for `vp8`, whose decoders pass over what follows.
            "heavy" => self.heavy = arg.parse().unwrap(),
            // Leaves out a frame in the middle.
            "skip" => self.at = 7,
            "junk" => {
                let m = video(&self.codec, self.shown.unwrap_or(0), false, vec![0xff; 500]);
                self.send(&m)?;
            }
            "clipboard" | "bigclip" => {
                let t = if c == "bigclip" {
                    "剪贴板 ".repeat(90_000)
                } else {
                    arg.to_owned()
                };
                let mut m = Message::new();
                m.set_multi_clipboards(MultiClipboards {
                    clipboards: vec![Clipboard {
                        compress: true,
                        content: zstd::encode_all(t.as_bytes(), 3)?.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                });
                self.send(&m)?;
            }
            "input" => self.misc(Mi::PermissionInfo(PermissionInfo {
                permission: permission_info::Permission::Keyboard.into(),
                enabled: arg == "on",
                ..Default::default()
            }))?,
            // How the next requests to lock are answered.
            "lock" => self.lock = arg.to_owned(),
            // For the next request about files, on either connection.
            "refuse" => self.box_.refuse = arg.to_owned(),
            "allowed" => self.misc(word(F::Allowed(arg == "on")))?,
            // The file on its way ends here with this code.
            "file_end" => {
                let id = self.box_.coming.take().map(|c| c.id);
                if let Some(id) = id.or(self.box_.going.take().map(|g| g.id)) {
                    self.misc(done(id, arg, ""))?;
                }
            }
            "mute" => self.box_.mute = arg == "on",
            "stall" => {
                self.box_.stalled = arg == "on";
                self.credit()?;
                self.go()?;
            }
            // Counts from the next login on.
            "gives" => self.d.gives.store(arg == "on", Ordering::SeqCst),
            // `<size> <name>`: another file to fetch.
            "put" => {
                let (size, name) = arg.split_once(' ').unwrap();
                let f = (0, name.to_owned(), size.parse().unwrap());
                self.d.shelf.lock().unwrap().push(f);
            }
            "take_away" => self.d.shelf.lock().unwrap().retain(|f| f.1 != arg),
            "pointer" => {
                let (x, y) = arg.split_once(' ').unwrap();
                let mut m = Message::new();
                m.set_cursor_position(CursorPosition {
                    x: x.parse().unwrap(),
                    y: y.parse().unwrap(),
                    ..Default::default()
                });
                self.send(&m)?;
            }
            "uac" => self.misc(Mi::Uac(arg == "on"))?,
            "elevated" => self.misc(Mi::ForegroundWindowElevated(arg == "on"))?,
            "helped" => self.misc(Mi::PortableServiceRunning(arg == "on"))?,
            "say" => {
                let mut m = Message::new();
                m.set_message_box(MessageBox {
                    title: "Note".into(),
                    text: arg.into(),
                    ..Default::default()
                });
                self.send(&m)?;
            }
            "displays" => {
                let mut m = Message::new();
                m.set_peer_info(PeerInfo {
                    displays: displays(arg.parse().unwrap()),
                    ..Default::default()
                });
                self.send(&m)?;
            }
            "tamper" => self.tamper = true,
            "switch_user" => self.misc(Mi::QrdSessionSwitch(QrdSessionSwitch::new()))?,
            "close" => self.misc(Mi::CloseReason(arg.to_owned()))?,
            "cut" => self.s.shutdown(std::net::Shutdown::Both)?,
            _ => panic!("no command {c}"),
        }
        Ok(())
    }
}

fn main() {
    sodiumoxide::init().unwrap();
    let a: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = a[0].parse().unwrap();
    let server_pk: [u8; 32] = B64.decode(&a[1]).unwrap().try_into().unwrap();
    let inbox = Inbox::default();
    for spec in &a[3..] {
        let (id, kind) = spec.split_once('=').unwrap();
        let kind = match kind {
            "open" => Kind::Open,
            "password" => Kind::Password,
            "accept" => Kind::Accept,
            "no_login" => Kind::NoLogin,
            "web_off" => Kind::WebOff,
            "web_id_list" => Kind::WebIdList,
            "web_refused" => Kind::WebRefused,
            "web_kind" => Kind::WebKind,
            "huge" => Kind::Huge,
            "refuse" => Kind::Refuse,
            "silent" => Kind::Silent,
            "older" => Kind::Older,
            "old" => Kind::Old,
            "off" => Kind::Off,
            "no_v2" => Kind::NoV2,
            "wrong_key" => Kind::WrongKey,
            "offline" => Kind::Offline,
            "bad_relay" => Kind::BadRelay,
            k => panic!("no kind {k}"),
        };
        let (pk, sk) = sign::gen_keypair();
        let d = Device {
            id: id.to_owned(),
            kind,
            port,
            server_pk,
            key: a[1].clone(),
            sk,
            pk,
            dir: PathBuf::from(&a[2]),
            inbox: inbox.clone(),
            tokens: Tokens::default(),
            shelf: Shelf::default(),
            gives: Default::default(),
            seen: Arc::default(),
        };
        let udp = d.register();
        if kind != Kind::Offline {
            std::thread::spawn(move || d.run(udp));
        }
    }
    println!("{}", json!({"ev": "ready"}));
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut p = line.splitn(3, ' ');
        let (id, c, arg) = (p.next(), p.next(), p.next().unwrap_or(""));
        let (Some(id), Some(c)) = (id, c) else {
            continue;
        };
        if (id, c) == ("*", "beats") {
            QUIET.store(arg == "off", Ordering::Relaxed);
            continue;
        }
        if let Some(tx) = inbox.lock().unwrap().get(id) {
            let _ = tx.send(Event::Command(c.to_owned(), arg.to_owned()));
        }
    }
    // The input ended: so did the test.
    std::process::exit(0);
}
