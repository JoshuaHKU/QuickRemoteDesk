//! The session against a simulated device that does its half of the encryption.

use qrd_e2e::{controlled, sign_detached, PageKey};
use qrd_proto::{
    message::{message::Union as M, misc::Union as Mi, option_message::BoolOption, *},
    protobuf::Message as _,
};
use qrd_web_core::*;
use rand_core::{OsRng, RngCore};
use ruzstd::encoding::{compress_to_vec, CompressionLevel};

const ID: &str = "100200300";
const SERVER: [u8; 32] = [3; 32];
const DEVICE: [u8; 32] = [4; 32];

fn public(seed: [u8; 32]) -> [u8; 32] {
    PageKey::from_seed(seed).public()
}

fn signed(seed: &[u8; 32], id: &str, pk: [u8; 32], enc: u32) -> Vec<u8> {
    let m = IdPk {
        id: id.to_owned(),
        pk: pk.to_vec().into(),
        qrd_enc: enc,
        ..Default::default()
    };
    let b = m.write_to_bytes().unwrap();
    [&sign_detached(seed, &b)[..], &b].concat()
}

fn msg(u: M) -> Message {
    Message {
        union: Some(u),
        ..Default::default()
    }
}

fn misc(u: Mi) -> Message {
    msg(M::Misc(Misc {
        union: Some(u),
        ..Default::default()
    }))
}

fn config() -> Config {
    Config {
        server_pk: public(SERVER),
        target: ID.to_owned(),
        signed_device: signed(&SERVER, ID, public(DEVICE), 0),
        nonce: [9; 16],
        name: "Test browser".to_owned(),
        local: Local::Other,
        codecs: Codecs {
            vp9: true,
            h264: true,
            ..Default::default()
        },
        quality: Quality::Balanced,
        fps: FPS_FULL,
        keep_resolution: false,
        view_only: false,
        touch: None,
        view: (1600, 900),
        kept: None,
        display: 0,
        swap: false,
        clipboard: true,
        files: None,
    }
}

/// Both ends, joined by function calls.
struct Rig {
    s: Session<OsRng>,
    host: Option<qrd_e2e::Session>,
    now: u64,
    /// What the device received, and what the page has to do.
    got: Vec<M>,
    acts: Vec<Action>,
}

fn display(x: i32, w: i32, h: i32) -> DisplayInfo {
    DisplayInfo {
        x,
        width: w,
        height: h,
        name: format!("D{x}"),
        online: true,
        ..Default::default()
    }
}

impl Rig {
    fn new(cfg: Config) -> Self {
        let mut r = Self {
            s: Session::new(1000, cfg, PageKey::from_seed([5; 32]), OsRng),
            host: None,
            now: 1000,
            got: vec![],
            acts: vec![],
        };
        r.pump();
        r
    }

    fn pump(&mut self) {
        for a in self.s.take() {
            match (a, self.host.as_mut()) {
                (Action::Send(b), Some(h)) => {
                    let p = h.open(&b).expect("the device opens it").unwrap();
                    self.got
                        .extend(Message::parse_from_bytes(&p).unwrap().union);
                }
                (a, _) => self.acts.push(a),
            }
        }
    }

    fn send(&mut self, m: Message) {
        let b = self
            .host
            .as_mut()
            .unwrap()
            .seal(&m.write_to_bytes().unwrap());
        self.s.on_frame(self.now, &b);
        self.pump();
    }

    fn handshake(&mut self, id: &str, by: &[u8; 32], enc: u32) {
        let mut sk = [0u8; 32];
        OsRng.fill_bytes(&mut sk);
        let pk = crypto_public(sk);
        let id = signed(by, id, pk, enc);
        let m = msg(M::SignedId(SignedId {
            id: id.clone().into(),
            ..Default::default()
        }));
        self.s.on_frame(self.now, &m.write_to_bytes().unwrap());
        let acts = self.s.take();
        if let [Action::Send(b)] = &acts[..] {
            let m = Message::parse_from_bytes(b).unwrap();
            self.host = Some(controlled(&sk, &id, m.public_key()).unwrap());
        } else {
            self.acts.extend(acts);
        }
    }

    fn hash(&mut self) {
        self.send(msg(M::Hash(Hash {
            salt: "salt".into(),
            challenge: "challenge".into(),
            ..Default::default()
        })));
    }

    fn active_on(platform: &str, cfg: Config) -> Self {
        let mut r = Self::new(cfg);
        r.handshake(ID, &DEVICE, 2);
        r.hash();
        r.send(peer(
            platform,
            vec![display(0, 1920, 1080), display(1920, 1280, 720)],
        ));
        assert!(r.s.is_active());
        r.clear();
        r
    }

    fn active() -> Self {
        Self::active_on("Windows", config())
    }

    /// Does something to the session and sorts out what comes of it.
    fn on(&mut self, f: impl FnOnce(&mut Session<OsRng>, u64)) -> &mut Self {
        f(&mut self.s, self.now);
        self.pump();
        self
    }

    fn done(&mut self) {}

    fn options(&self) -> Vec<&OptionMessage> {
        fn of(m: &Mi) -> Option<&OptionMessage> {
            match m {
                Mi::Option(o) => Some(o),
                _ => None,
            }
        }
        self.miscs().into_iter().filter_map(of).collect()
    }

    /// Neither a key nor a button is left down at the device.
    fn nothing_held(&self) {
        let mut down = std::collections::BTreeSet::new();
        for (k, on) in self.keys() {
            if on {
                down.insert(k);
            } else {
                down.remove(&k);
            }
        }
        assert!(down.is_empty(), "keys {down:?}");
        let last = |b: i32| self.mice().iter().rev().find(|m| m.0 >> 3 == b).copied();
        for b in [1, 2, 4] {
            assert!(last(b).is_none_or(|m| m.0 & 7 == 2), "button {b}");
        }
    }

    /// Everything that is input for the device.
    fn inputs(&self) -> usize {
        let is = |m: &&M| {
            matches!(
                m,
                M::KeyEvent(_) | M::MouseEvent(_) | M::Clipboard(_) | M::MultiClipboards(_)
            )
        };
        self.got.iter().filter(is).count()
    }

    fn clear(&mut self) {
        self.got.clear();
        self.acts.clear();
    }

    fn tick(&mut self, ms: u64) {
        self.now += ms;
        self.s.on_tick(self.now);
        self.pump();
    }

    fn closed(&self) -> Option<&'static str> {
        self.acts.iter().find_map(|a| match a {
            Action::Close { code, .. } => Some(*code),
            _ => None,
        })
    }

    fn miscs(&self) -> Vec<&Mi> {
        self.got
            .iter()
            .filter_map(|m| match m {
                M::Misc(m) => m.union.as_ref(),
                _ => None,
            })
            .collect()
    }

    fn acks(&self) -> usize {
        let ack = |m: &&&Mi| matches!(m, Mi::VideoReceived(true));
        self.miscs().iter().filter(ack).count()
    }

    fn key_asks(&self) -> usize {
        let ask = |m: &&&Mi| matches!(m, Mi::RefreshVideoDisplay(_));
        self.miscs().iter().filter(ask).count()
    }

    fn keys(&self) -> Vec<(u32, bool)> {
        self.got
            .iter()
            .filter_map(|m| match m {
                M::KeyEvent(k) => Some((k.chr(), k.down)),
                _ => None,
            })
            .collect()
    }

    fn mice(&self) -> Vec<(i32, i32, i32)> {
        self.got
            .iter()
            .filter_map(|m| match m {
                M::MouseEvent(e) => Some((e.mask, e.x, e.y)),
                _ => None,
            })
            .collect()
    }

    fn vp9(&mut self, display: i32, key: bool) {
        let mut f = VideoFrame {
            display,
            ..Default::default()
        };
        f.set_vp9s(EncodedVideoFrames {
            frames: vec![EncodedVideoFrame {
                data: vec![1, 2, 3].into(),
                key,
                ..Default::default()
            }],
            ..Default::default()
        });
        self.send(msg(M::VideoFrame(f)));
    }

    fn decoded(&mut self, queue: u32) {
        self.s.on_decoder(self.now, queue, true);
        self.pump();
    }

    fn decodes(&self) -> usize {
        let d = |a: &&Action| matches!(a, Action::Decode { .. });
        self.acts.iter().filter(d).count()
    }
}

fn crypto_public(sk: [u8; 32]) -> [u8; 32] {
    crypto_box::SecretKey::from_bytes(sk)
        .public_key()
        .to_bytes()
}

fn peer(platform: &str, displays: Vec<DisplayInfo>) -> Message {
    let mut r = LoginResponse::new();
    r.set_peer_info(PeerInfo {
        platform: platform.into(),
        hostname: "host".into(),
        displays,
        ..Default::default()
    });
    msg(M::LoginResponse(r))
}

fn error(e: &str) -> Message {
    let mut r = LoginResponse::new();
    r.set_error(e.into());
    msg(M::LoginResponse(r))
}

#[test]
fn a_server_key_for_someone_else_ends_it_before_anything_is_sent() {
    for signed_device in [
        signed(&[8; 32], ID, public(DEVICE), 0),
        signed(&SERVER, "999", public(DEVICE), 0),
        vec![],
    ] {
        let r = Rig::new(Config {
            signed_device,
            ..config()
        });
        assert!(r.closed().is_some());
        assert_eq!(r.acts.len(), 1);
    }
}

#[test]
fn the_device_has_to_prove_itself() {
    for (id, by, enc, code) in [
        (ID, &[8; 32], 2, "bad_identity"),
        ("999", &DEVICE, 2, "bad_identity"),
        (ID, &DEVICE, 1, "old_version"),
        (ID, &DEVICE, 0, "old_version"),
    ] {
        let mut r = Rig::new(config());
        r.handshake(id, by, enc);
        assert_eq!(r.closed(), Some(code));
        assert!(r.host.is_none(), "nothing was sent");
    }
    // A device that skips the encryption gets nothing either.
    let mut r = Rig::new(config());
    let m = msg(M::Hash(Hash::new())).write_to_bytes().unwrap();
    r.s.on_frame(r.now, &m);
    r.pump();
    assert_eq!(r.closed(), Some("protocol"));
}

#[test]
fn login_is_signed_for_this_handshake() {
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    let Some(M::LoginRequest(l)) = r.got.first().cloned() else {
        panic!("no login");
    };
    let t = *r.host.as_ref().unwrap().transcript();
    let sig = PageKey::from_seed([5; 32]).sign_login(ID, "challenge", &t, &[9; 16]);
    assert_eq!(l.qrd_web_sig[..], sig.unwrap());
    assert!(l.password.is_empty());
    assert!(l.video_ack_required);
    assert_eq!(l.qrd_caps, 2);
    assert_eq!(l.option.qrd_view_size, 1600 << 16 | 900);
    // A second challenge is not signed.
    r.clear();
    r.hash();
    assert!(r.got.is_empty());
}

#[test]
fn password_and_second_factor() {
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    r.clear();
    r.send(error("Empty Password"));
    assert_eq!(r.acts, [Action::Ask(Ask::Password { again: false })]);
    r.s.password(r.now, "wrong");
    r.pump();
    r.send(error("Wrong Password"));
    r.clear();
    r.s.password(r.now, "secret");
    r.pump();
    let M::LoginRequest(l) = &r.got[0] else {
        panic!()
    };
    let proof = qrd_e2e::password_proof("secret", "salt", "challenge");
    assert_eq!(l.password[..], proof);
    assert!(!l.qrd_web_sig.is_empty());
    r.send(error("2FA Required"));
    r.s.two_factor(r.now, " 123456 ");
    r.pump();
    assert!(matches!(r.got.last(), Some(M::Auth2fa(a)) if a.code == "123456"));
    r.send(error("No Password Access"));
    assert_eq!(r.acts.last(), Some(&Action::Ask(Ask::Accept)));
    r.send(peer("Linux", vec![display(0, 100, 100)]));
    assert!(r.s.is_active());
    // Any other error ends it, in the device's words without control characters.
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    r.send(error("No\u{7} way"));
    let Some(Action::Close { code, text }) = r.acts.last() else {
        panic!()
    };
    assert_eq!((*code, text.as_str()), ("login_failed", "No way"));
}

/// The texts of client/src/qrd_web_host.rs and `QRD_CLOSE_STOPPED_LOCALLY`, at each point where the device may send them.
#[test]
fn refusals_of_browsers_have_their_own_codes() {
    for (text, want) in [
        ("Browser login refused", "web_refused"),
        ("Browser control is turned off on this device", "web_off"),
        (
            "This device only accepts listed device IDs, and a browser has none",
            "web_id_list",
        ),
        ("A browser can only control the screen", "web_kind"),
        (
            "Sharing was stopped manually on the remote device",
            "stopped",
        ),
        ("The main window is not open", "login_failed"),
    ] {
        // Before the challenge: nothing was sent, not even the login.
        let mut r = Rig::new(config());
        r.handshake(ID, &DEVICE, 2);
        r.send(error(text));
        assert_eq!(r.closed(), Some(want), "{text}");
        assert!(r.got.is_empty());
        let mut r = Rig::new(config());
        r.handshake(ID, &DEVICE, 2);
        r.hash();
        r.send(error(text));
        assert_eq!(r.closed(), Some(want), "{text}");
        assert_eq!(retry_after(want, 0, true), None);
    }
    // During the session.
    for (text, want) in [
        ("Browser control is turned off on this device", "web_off"),
        (
            "Sharing was stopped manually on the remote device",
            "stopped",
        ),
    ] {
        let mut r = Rig::active();
        r.send(misc(Mi::CloseReason(text.into())));
        let want = Action::Close {
            code: want,
            text: String::new(),
        };
        assert_eq!(r.acts.last(), Some(&want));
    }
    // Its other words are shown only once it has let us in, and cannot turn a line around.
    let note = msg(M::MessageBox(MessageBox {
        text: "a\u{202e}b\u{2066}c".into(),
        ..Default::default()
    }));
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.send(note.clone());
    r.hash();
    r.send(note.clone());
    assert!(r.acts.is_empty());
    let mut r = Rig::active();
    r.send(note);
    assert_eq!(r.acts, [Action::Say("abc".into())]);
    // Before the challenge nobody gets in and nobody is asked for a password.
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.send(peer("Linux", vec![display(0, 100, 100)]));
    assert_eq!(r.closed(), Some("protocol"));
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.send(error("Empty Password"));
    assert_eq!(r.closed(), Some("login_failed"));
}

#[test]
fn changed_repeated_or_swapped_frames_end_the_session() {
    let seal = |r: &mut Rig| {
        let m = misc(Mi::VideoReceived(true)).write_to_bytes().unwrap();
        r.host.as_mut().unwrap().seal(&m)
    };
    for case in 0..5 {
        let mut r = Rig::active();
        let (mut a, b) = (seal(&mut r), seal(&mut r));
        match case {
            0 => {
                a[3] ^= 1;
                r.s.on_frame(r.now, &a);
            }
            1 => {
                r.s.on_frame(r.now, &a);
                assert!(r.s.is_active());
                r.s.on_frame(r.now, &a);
            }
            2 => r.s.on_frame(r.now, &b),
            3 => r.s.on_frame(r.now, &a[..a.len() - 1]),
            _ => {
                // The page's own frame sent back to it.
                r.s.key(
                    r.now,
                    Key {
                        code: "KeyA",
                        down: true,
                        ..Default::default()
                    },
                );
                let Some(Action::Send(own)) = r.s.take().pop() else {
                    panic!()
                };
                r.s.on_frame(r.now, &own);
            }
        }
        r.pump();
        assert_eq!(r.closed(), Some("tampered"), "case {case}");
        // Nothing works after that.
        r.clear();
        r.s.on_frame(r.now, &b);
        r.tick(5000);
        r.s.leave();
        r.pump();
        assert!(r.acts.is_empty() && r.got.is_empty());
    }
}

#[test]
fn heartbeat_and_timeouts() {
    let mut r = Rig::active();
    // Well under the relay's 30 s, with the page's timer or with frames alone.
    r.tick(3000);
    let Some(M::TestDelay(t)) = r.got.iter().find(|m| matches!(m, M::TestDelay(_))) else {
        panic!("no ping")
    };
    let mut m = Message::new();
    m.set_test_delay(t.clone());
    r.now += 40;
    r.send(m);
    assert!(r.acts.contains(&Action::Rtt(40)));
    r.clear();
    r.now += 3100;
    r.send(misc(Mi::VideoReceived(true)));
    assert!(r.got.iter().any(|m| matches!(m, M::TestDelay(_))));
    // The device's own goes back unchanged.
    r.clear();
    let theirs = TestDelay {
        time: 77,
        last_delay: 5,
        target_bitrate: 6,
        ..Default::default()
    };
    r.send(msg(M::TestDelay(theirs.clone())));
    assert_eq!(r.got, [M::TestDelay(theirs)]);
    r.tick(29_999);
    assert_eq!(r.closed(), None);
    r.tick(1);
    assert_eq!(r.closed(), Some("timeout"));

    let mut r = Rig::new(config());
    r.tick(20_000);
    assert_eq!(r.closed(), Some("timeout"));
    // A person takes longer to type a password; only the device has to stay there.
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    r.send(error("Empty Password"));
    for _ in 0..10 {
        r.now += 9000;
        let mut m = Message::new();
        m.set_test_delay(TestDelay::new());
        r.send(m);
    }
    assert_eq!(r.closed(), None);
}

#[test]
fn frames_wait_for_a_key_frame_and_each_is_acknowledged() {
    let mut r = Rig::active();
    r.now += 2000;
    r.vp9(0, false);
    assert_eq!((r.decodes(), r.key_asks(), r.acks()), (0, 1, 1));
    r.vp9(0, false);
    assert_eq!(r.key_asks(), 1, "not more than every two seconds");
    r.vp9(0, true);
    assert!(r.acts.contains(&Action::Configure("vp09.00.40.08".into())));
    r.vp9(0, false);
    assert_eq!((r.decodes(), r.acks()), (2, 4));
    // Of another display: answered, not decoded.
    r.vp9(1, true);
    assert_eq!((r.decodes(), r.acks()), (2, 5));
}

fn rates(r: &Rig) -> Vec<i32> {
    let rate = |m: &&Mi| match m {
        Mi::Option(o) if o.custom_fps > 0 => Some(o.custom_fps),
        _ => None,
    };
    r.miscs().iter().filter_map(rate).collect()
}

/// Pictures that take `each` ms while the next one is waiting already.
fn decode_slowly(r: &mut Rig, n: u32, each: u64) {
    for _ in 0..n {
        r.now += each;
        r.vp9(0, false);
        r.decoded(1);
    }
}

#[test]
fn a_slow_decoder_slows_the_device_down() {
    let mut r = Rig::active();
    r.now += 5000;
    r.vp9(0, true);
    r.vp9(0, false);
    assert_eq!(r.acks(), 2);
    r.vp9(0, false);
    assert_eq!(r.acks(), 2, "held back");
    r.decoded(1);
    assert_eq!(r.acks(), 3);
    // 30 a second allow 33 ms for each.
    decode_slowly(&mut r, 20, 30);
    assert!(rates(&r).is_empty());
    decode_slowly(&mut r, 4, 50);
    assert!(rates(&r).is_empty());
    decode_slowly(&mut r, 1, 50);
    assert_eq!(rates(&r), [15]);
    // Now it has 66 ms; a while later it is offered more, which is too much again.
    decode_slowly(&mut r, 95, 50);
    assert_eq!(rates(&r), [15]);
    decode_slowly(&mut r, 20, 50);
    assert_eq!(rates(&r), [15, 22, 11]);
    // The next try comes later than the first.
    for _ in 0..9 {
        r.now += 1000;
        r.decoded(0);
        r.tick(0);
        r.send(misc(Mi::VideoReceived(true)));
    }
    assert_eq!(rates(&r), [15, 22, 11]);
    // Nothing comes out at all.
    let mut r = Rig::active();
    r.vp9(0, true);
    r.vp9(0, false);
    r.vp9(0, false);
    r.tick(299);
    assert!(rates(&r).is_empty());
    r.tick(1);
    assert_eq!(rates(&r), [15]);
    // Hopelessly behind: everything goes, then a new start.
    let mut r = Rig::active();
    r.vp9(0, true);
    for _ in 0..40 {
        r.vp9(0, false);
    }
    assert!(r.acts.contains(&Action::ResetDecoder));
    assert_eq!((r.key_asks(), r.acks()), (1, 41));
}

/// A network that stops now and then delivers what is on the way at once.
#[test]
fn a_stalling_network_is_no_slow_decoder() {
    let mut r = Rig::active();
    r.vp9(0, true);
    r.decoded(0);
    for _ in 0..200 {
        r.now += 400;
        for _ in 0..3 {
            r.vp9(0, false);
        }
        for left in [2, 1, 0] {
            r.now += 8;
            r.decoded(left);
        }
        r.tick(0);
    }
    assert!(rates(&r).is_empty());
}

/// The device sends at the lowest rate any viewer asks for (doc 63 §3.13).
#[test]
fn a_hidden_page_leaves_no_low_rate_behind() {
    let mut r = Rig::active();
    r.vp9(0, true);
    r.decoded(1);
    decode_slowly(&mut r, 5, 50);
    assert_eq!(rates(&r), [15]);
    r.clear();
    r.s.set_hidden(r.now, true);
    r.pump();
    assert!(matches!(r.miscs()[0], Mi::Option(o) if o.custom_fps == 30));
    assert!(matches!(r.miscs()[1], Mi::CaptureDisplays(c) if c.set.is_empty()));
    assert_eq!(r.miscs().len(), 2);
    // The display being shown is unplugged meanwhile: still no picture.
    let mut r = Rig::active();
    r.s.switch_display(r.now, 1);
    r.s.set_hidden(r.now, true);
    r.pump();
    r.clear();
    r.send(msg(M::PeerInfo(PeerInfo {
        displays: vec![display(0, 1920, 1080)],
        ..Default::default()
    })));
    assert_eq!(r.s.current_display(), 0);
    let sets: Vec<_> = r
        .miscs()
        .iter()
        .filter_map(|m| match m {
            Mi::CaptureDisplays(c) => Some(c.set.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sets, [Vec::<i32>::new()]);
    assert_eq!(r.key_asks(), 0);
}

/// Refused by size or by the number of fields, before any of it is parsed.
#[test]
fn oversized_messages_end_the_session() {
    let displays = |n| {
        msg(M::PeerInfo(PeerInfo {
            displays: vec![DisplayInfo::new(); n],
            ..Default::default()
        }))
    };
    // In place of the device's key, in the clear.
    let mut r = Rig::new(config());
    let b = displays(3000).write_to_bytes().unwrap();
    r.s.on_frame(r.now, &b);
    r.pump();
    assert_eq!(r.closed(), Some("protocol"));
    // Before the login is done.
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.send(msg(M::Hash(Hash {
        salt: "s".repeat(300_000),
        ..Default::default()
    })));
    assert_eq!(r.closed(), Some("protocol"));
    assert!(r.got.is_empty());
    let mut r = Rig::active();
    r.send(displays(200_000));
    assert_eq!(r.closed(), Some("protocol"));
    // Many frames in one message: only so many go to the decoder at once.
    let video = |n| {
        let mut f = VideoFrame::new();
        let one = |key| EncodedVideoFrame {
            data: vec![1].into(),
            key,
            ..Default::default()
        };
        let mut frames = vec![one(false); n];
        frames[0] = one(true);
        f.set_vp9s(EncodedVideoFrames {
            frames,
            ..Default::default()
        });
        msg(M::VideoFrame(f))
    };
    let mut r = Rig::active();
    r.send(video(1000));
    assert_eq!((r.closed(), r.decodes()), (None, 30));
    r.send(video(200_000));
    assert_eq!(r.closed(), Some("protocol"));
}

#[test]
fn a_codec_that_fails_is_given_up() {
    let mut r = Rig::active();
    for i in 0..3 {
        r.now += 2500;
        r.vp9(0, true);
        r.s.on_decoder_error(r.now);
        r.pump();
        assert_eq!(r.key_asks(), i + 1);
    }
    let offer = r.miscs().into_iter().find_map(|m| match m {
        Mi::Option(o) => o.supported_decoding.as_ref().cloned(),
        _ => None,
    });
    let offer = offer.expect("a new offer");
    assert_eq!((offer.ability_vp9, offer.ability_h264), (0, 1));
    let none = Rig::new(Config {
        codecs: Codecs::default(),
        ..config()
    });
    assert_eq!(none.closed(), Some("no_decoder"));
}

#[test]
fn displays_switch_hide_and_change() {
    let mut r = Rig::active();
    r.vp9(0, true);
    r.clear();
    r.s.switch_display(r.now, 1);
    r.pump();
    assert!(matches!(r.miscs()[0], Mi::SwitchDisplay(d) if d.display == 1));
    assert!(matches!(r.miscs()[1], Mi::CaptureDisplays(c) if c.set == [1]));
    assert!(r.acts.contains(&Action::ResetDecoder));
    r.s.mouse_move(0.5, 0.5);
    r.pump();
    assert_eq!(r.mice(), [(0, 1920 + 640, 360)]);
    r.clear();
    r.s.switch_display(r.now, 7);
    r.s.set_hidden(r.now, true);
    r.pump();
    assert_eq!(r.miscs().len(), 1);
    assert!(matches!(r.miscs()[0], Mi::CaptureDisplays(c) if c.set.is_empty()));
    r.tick(5000);
    assert_eq!(r.key_asks(), 0, "a hidden page asks for no picture");
    r.clear();
    r.s.set_hidden(r.now, false);
    r.pump();
    assert!(matches!(r.miscs()[0], Mi::CaptureDisplays(c) if c.set == [1]));
    assert_eq!(r.key_asks(), 1);
    // The second display is unplugged.
    r.clear();
    r.send(msg(M::PeerInfo(PeerInfo {
        displays: vec![display(0, 1920, 1080)],
        ..Default::default()
    })));
    assert_eq!(r.s.current_display(), 0);
    assert!(r
        .miscs()
        .iter()
        .any(|m| matches!(m, Mi::CaptureDisplays(c) if c.set == [0])));
    // All of them.
    r.send(msg(M::PeerInfo(PeerInfo::new())));
    assert!(r.acts.contains(&Action::Notice("no_display")));
    r.s.mouse_move(0.1, 0.1);
    // After a reconnect the display looked at before comes back.
    let mut r = Rig::new(Config {
        display: 1,
        ..config()
    });
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    r.send(peer("Windows", vec![display(0, 9, 9), display(9, 9, 9)]));
    assert!(r
        .miscs()
        .iter()
        .any(|m| matches!(m, Mi::SwitchDisplay(d) if d.display == 1)));
}

fn key(r: &mut Rig, code: &str, down: bool) {
    let k = Key {
        code,
        down,
        ..Default::default()
    };
    r.s.key(r.now, k);
    r.pump();
}

#[test]
fn keys_are_held_reported_and_let_go() {
    let mut r = Rig::active();
    key(&mut r, "ShiftLeft", true);
    key(&mut r, "KeyA", true);
    r.s.button(r.now, 0, true);
    r.pump();
    assert_eq!(r.keys(), [(0x2a, true), (0x1e, true)]);
    let M::MouseEvent(e) = r.got.last().unwrap() else {
        panic!()
    };
    assert_eq!(e.mask, 1 << 3 | 1);
    assert_eq!(e.modifiers, [ControlKey::Shift.into()]);
    r.clear();
    r.tick(1000);
    let held = |r: &Rig| {
        r.miscs().iter().find_map(|m| match m {
            Mi::QrdHeld(h) => Some((h.keys.len(), h.buttons)),
            _ => None,
        })
    };
    assert_eq!(held(&r), Some((2, 1)));
    r.clear();
    r.s.release();
    r.pump();
    assert_eq!(r.keys(), [(0x1e, false), (0x2a, false)]);
    assert_eq!(r.mice(), [(1 << 3 | 2, 0, 0)]);
    r.tick(1000);
    assert_eq!(held(&r), Some((0, 0)), "one empty report");
    r.clear();
    r.tick(1000);
    assert_eq!(held(&r), None);
    // A key that was not pressed here does not come up there.
    key(&mut r, "KeyB", false);
    assert!(r.keys().is_empty());
}

#[test]
fn keys_of_a_mac_browser() {
    let mut r = Rig::active_on(
        "Mac OS",
        Config {
            local: Local::Mac,
            ..config()
        },
    );
    key(&mut r, "MetaLeft", true);
    key(&mut r, "KeyC", true); // no keyup will come
    assert_eq!(r.keys(), [(0x37, true), (8, true), (8, false)]);
    key(&mut r, "MetaLeft", false);
    r.clear();
    key(&mut r, "CapsLock", true);
    key(&mut r, "CapsLock", false);
    assert_eq!(r.keys().len(), 4);

    // Cmd for Ctrl, towards Windows.
    let mut r = Rig::active_on(
        "Windows",
        Config {
            local: Local::Mac,
            swap: true,
            ..config()
        },
    );
    key(&mut r, "MetaLeft", true);
    r.s.paste(r.now, "text", "KeyV");
    r.pump();
    assert!(matches!(&r.got[1], M::Clipboard(c) if c.content[..] == *b"text"));
    assert_eq!(r.keys(), [(0x1d, true), (0x2f, true), (0x2f, false)]);
}

#[test]
fn altgr_of_windows_is_not_ctrl() {
    let mut r = Rig::active_on(
        "Linux",
        Config {
            local: Local::Windows,
            ..config()
        },
    );
    key(&mut r, "ControlLeft", true);
    let k = Key {
        code: "AltRight",
        down: true,
        altgr: true,
        ..Default::default()
    };
    r.s.key(r.now, k);
    r.pump();
    assert_eq!(r.keys(), [(37, true), (37, false), (108, true)]);
}

#[test]
fn special_keys_and_text() {
    let mut r = Rig::active();
    r.s.ctrl_alt_del(r.now);
    r.s.lock_screen();
    r.s.text("你好");
    r.pump();
    let k: Vec<_> = r
        .got
        .iter()
        .map(|m| match m {
            M::KeyEvent(k) => k.union.clone().unwrap(),
            _ => panic!(),
        })
        .collect();
    assert_eq!(
        k[0],
        key_event::Union::ControlKey(ControlKey::CtrlAltDel.into())
    );
    assert_eq!(
        k[1],
        key_event::Union::ControlKey(ControlKey::LockScreen.into())
    );
    assert_eq!(k[2], key_event::Union::Seq("你好".into()));
    let mut r = Rig::active_on("Linux", config());
    r.s.ctrl_alt_del(r.now);
    r.pump();
    assert_eq!(r.keys().len(), 6);
    r.clear();
    r.s.switch_window(r.now);
    r.pump();
    assert_eq!(r.keys(), [(64, true), (23, true), (23, false), (64, false)]);
}

#[test]
fn the_mouse_stays_on_the_display() {
    let mut r = Rig::active_on("Mac OS", config());
    for (x, y) in [(0., 0.), (1., 1.), (9., -9.), (f64::NAN, 0.5), (0.0, 0.5)] {
        r.s.mouse_move(x, y);
    }
    r.pump();
    assert_eq!(
        r.mice(),
        [(0, 0, 0), (0, 1919, 1079), (0, 1919, 0), (0, 0, 540)]
    );
    // The host moved the cursor: the same place is news again.
    r.clear();
    r.send(msg(M::CursorPosition(CursorPosition::new())));
    r.s.mouse_move(0., 0.5);
    r.pump();
    assert_eq!(r.mice().len(), 1);
    // Wayland counts in points.
    let mut d = display(0, 3000, 2000);
    d.scale = 2.0;
    r.clear();
    let mut r = Rig::new(config());
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    r.send(peer("Linux", vec![d]));
    r.s.mouse_move(1., 1.);
    r.pump();
    assert_eq!(r.mice(), [(0, 1499, 999)]);
}

#[test]
fn wheel_counts_notches() {
    let mut r = Rig::active();
    r.s.wheel(r.now, 0., 4.); // a trackpad begins gently
    r.s.wheel(r.now + 10, 0., 20.);
    r.s.wheel(r.now + 20, 0., 21.);
    r.s.wheel(r.now + 500, -120., 0.);
    r.s.wheel(r.now + 510, f64::INFINITY, 0.);
    r.pump();
    assert_eq!(r.mice(), [(3, 0, -1), (3, 0, -1), (3, 1, 0)]);
}

#[test]
fn permissions_are_heeded() {
    let mut r = Rig::active();
    key(&mut r, "KeyA", true);
    r.clear();
    let off = |p: permission_info::Permission| {
        misc(Mi::PermissionInfo(PermissionInfo {
            permission: p.into(),
            enabled: false,
            ..Default::default()
        }))
    };
    r.send(off(permission_info::Permission::Clipboard));
    r.s.paste(r.now, "secret", "KeyV");
    r.pump();
    assert!(!r.got.iter().any(|m| matches!(m, M::Clipboard(_))));
    assert!(r.acts.contains(&Action::Notice("clipboard_not_allowed")));
    r.clear();
    r.send(off(permission_info::Permission::Keyboard));
    assert_eq!(r.keys(), [(0x1e, false)], "let go of what was held");
    r.clear();
    key(&mut r, "KeyA", true);
    r.s.mouse_move(0.5, 0.5);
    r.s.text("x");
    r.pump();
    assert!(r.got.is_empty());
}

/// Windows, not installed: windows with higher rights take neither its input nor, for the
/// confirmation, its capture.
#[test]
fn windows_out_of_reach_are_told() {
    let mut r = Rig::active();
    let mut says = |m: Mi| {
        r.acts.clear();
        r.send(misc(m));
        let told = |a: &Action| match a {
            Action::Blocked(c) => Some(*c),
            _ => None,
        };
        r.acts.iter().filter_map(told).collect::<Vec<_>>()
    };
    let input = |enabled| {
        Mi::PermissionInfo(PermissionInfo {
            permission: permission_info::Permission::Keyboard.into(),
            enabled,
            ..Default::default()
        })
    };
    use Mi::{ForegroundWindowElevated as Elevated, PortableServiceRunning as Helped, Uac};
    assert!(says(Helped(false)).is_empty(), "said at the start");
    assert_eq!(says(Elevated(true)), ["elevated"]);
    assert_eq!(says(Uac(true)), ["uac"]);
    assert!(says(Uac(true)).is_empty());
    assert_eq!(says(Uac(false)), ["elevated"]);
    assert_eq!(says(Elevated(false)), [""]);
    // Given the rights at the device, or not allowed input at all: nothing to say.
    assert_eq!(says(Uac(true)), ["uac"]);
    assert_eq!(says(Helped(true)), [""]);
    assert!(says(Uac(false)).is_empty());
    assert!(says(Helped(false)).is_empty());
    assert_eq!(says(Elevated(true)), ["elevated"]);
    assert_eq!(says(input(false)), [""]);
    assert_eq!(says(input(true)), ["elevated"]);
}

#[test]
fn clipboard_and_cursor_from_the_device() {
    let mut r = Rig::active();
    let clip = |t: &str| Clipboard {
        content: compress_to_vec(t.as_bytes(), CompressionLevel::Fastest).into(),
        compress: true,
        ..Default::default()
    };
    r.send(msg(M::MultiClipboards(MultiClipboards {
        clipboards: vec![clip("远端")],
        ..Default::default()
    })));
    assert_eq!(r.acts, [Action::Clipboard("远端".into())]);
    // A paste brings its text every time, before the key: by now the device may hold a picture.
    for _ in 0..2 {
        r.clear();
        r.s.paste(r.now, "远端", "KeyV");
        r.pump();
        assert!(matches!(&r.got[0], M::Clipboard(_)));
        assert_eq!(r.keys(), [(0x2f, true), (0x2f, false)]);
    }
    // What comes back of it is no news; copied there again later, it is.
    r.send(msg(M::Clipboard(clip("远端"))));
    assert_eq!(r.acts, []);
    r.now += 3000;
    r.send(msg(M::Clipboard(clip("远端"))));
    assert_eq!(r.acts, [Action::Clipboard("远端".into())]);
    // Not joined: nothing either way, and the device is told.
    r.clear();
    r.s.set_clipboard(false);
    r.send(msg(M::Clipboard(clip("other"))));
    r.s.paste(r.now, "mine", "KeyV");
    r.pump();
    assert_eq!(r.acts, []);
    assert!(
        matches!(r.miscs()[..], [Mi::Option(o)] if o.disable_clipboard == BoolOption::Yes.into())
    );
    assert!(!r.got.iter().any(|m| matches!(m, M::Clipboard(_))));
    assert_eq!(r.keys().len(), 2);
    r.clear();
    let mut c = CursorData {
        id: 7,
        hotx: 99,
        width: 2,
        height: 2,
        colors: compress_to_vec(&[5u8; 16][..], CompressionLevel::Fastest).into(),
        ..Default::default()
    };
    r.send(msg(M::CursorData(c.clone())));
    r.send(msg(M::CursorId(7)));
    r.send(msg(M::CursorId(8)));
    assert_eq!(r.acts.len(), 2);
    assert_eq!(r.acts[0], r.acts[1]);
    assert!(matches!(&r.acts[1], Action::Cursor(c) if c.hot == (1, 0) && c.rgba.len() == 16));
    // The same number with a new picture is a new cursor to the page.
    r.send(msg(M::CursorData(c.clone())));
    assert_ne!(r.acts.pop().as_ref(), Some(&r.acts[0]));
    c.width = 3;
    r.send(msg(M::CursorData(c.clone())));
    c.width = 100_000;
    r.send(msg(M::CursorData(c)));
    assert_eq!(r.acts.len(), 2, "bad ones are dropped");
}

#[test]
fn options_and_the_end() {
    let mut r = Rig::active();
    r.s.set_view(r.now, (800, 600));
    r.tick(400);
    r.s.set_view(r.now, (801, 601));
    r.tick(400);
    assert!(!r.miscs().iter().any(|m| matches!(m, Mi::Option(_))));
    r.tick(100);
    assert!(r
        .miscs()
        .iter()
        .any(|m| matches!(m, Mi::Option(o) if o.qrd_view_size == 801 << 16 | 601)));
    r.clear();
    key(&mut r, "KeyA", true);
    r.clear();
    r.s.leave();
    r.pump();
    assert_eq!(r.keys(), [(0x1e, false)]);
    assert!(matches!(r.miscs()[0], Mi::CloseReason(_)));
    assert_eq!(r.closed(), Some("left"));

    let mut r = Rig::active();
    r.send(misc(Mi::QrdSessionSwitch(QrdSessionSwitch::new())));
    assert_eq!(r.closed(), Some("switching"));
    // Another process of the device takes over: the page comes back by itself.
    let mut r = Rig::active();
    r.send(misc(Mi::CloseReason("qrd-host-restarting".into())));
    assert_eq!(r.closed(), Some("switching"));
    assert!(retry_after("switching", 0, true).is_some());
    let mut r = Rig::active();
    r.send(misc(Mi::CloseReason("bye".into())));
    assert_eq!(r.closed(), Some("host_closed"));
}

#[test]
fn retries_only_what_may_pass() {
    for c in [
        "network",
        "timeout",
        "no_link",
        "busy",
        "switching",
        "not_ready",
    ] {
        assert!(retry_after(c, 0, false).is_some());
        assert_eq!(retry_after(c, 6, true), None);
    }
    for c in [
        "refused",
        "not_allowed",
        "old_version",
        "expired",
        "bad_identity",
        "tampered",
        "left",
        "offline",
    ] {
        assert_eq!(retry_after(c, 0, false), None, "{c}");
    }
}

/// Doc 70 §6: what is said while nothing arrives or no picture comes, and what is done about it.
impl Rig {
    fn status(&self) -> Option<Status> {
        self.acts.iter().rev().find_map(|a| match a {
            Action::Status(s) => Some(*s),
            _ => None,
        })
    }

    /// The page's timer, for so long.
    fn pass(&mut self, ms: u64) {
        assert_eq!(ms % 250, 0);
        for _ in 0..ms / 250 {
            self.tick(250);
        }
    }

    /// The device answers, as it does every few seconds with nothing else to send.
    fn answer(&mut self) {
        self.send(msg(M::TestDelay(TestDelay::new())));
    }

    /// Time passes on a connection that works, with no new picture.
    fn pass_quietly(&mut self, secs: u64) {
        for _ in 0..secs {
            self.pass(1000);
            self.answer();
        }
    }

    fn resets(&self) -> usize {
        let r = |a: &&Action| **a == Action::ResetDecoder;
        self.acts.iter().filter(r).count()
    }

    fn offers(&self) -> Vec<SupportedDecoding> {
        let o = |m: &&Mi| match m {
            Mi::Option(o) => o.supported_decoding.as_ref().cloned(),
            _ => None,
        };
        self.miscs().iter().filter_map(o).collect()
    }

    /// Logged in, and the first picture is there.
    fn watching() -> Self {
        let mut r = Self::active();
        r.vp9(0, true);
        r.decoded(0);
        r.clear();
        r
    }
}

#[test]
fn silence_is_told_and_later_pauses_input() {
    let mut r = Rig::watching();
    key(&mut r, "ShiftLeft", true);
    r.pass(6750);
    r.tick(249);
    assert_eq!(r.status(), None);
    r.tick(1);
    assert_eq!(r.status(), Some(Status::Slow(7)));
    // Input still goes out, and what is held stays down.
    r.clear();
    key(&mut r, "KeyA", true);
    r.s.mouse_move(0.5, 0.5);
    r.s.button(r.now, 0, true);
    r.pump();
    assert_eq!(r.keys(), [(0x1e, true)]);
    assert_eq!(r.mice().len(), 2);
    r.pass(7750);
    r.tick(249);
    assert_eq!(r.status(), Some(Status::Slow(14)));
    r.clear();
    r.tick(1);
    assert_eq!(r.status(), Some(Status::Stalled(15)));
    // Everything comes up, then nothing more goes out, whatever way it comes in.
    assert_eq!(r.keys(), [(0x1e, false), (0x2a, false)]);
    assert_eq!(r.mice(), [(1 << 3 | 2, 0, 0)]);
    r.clear();
    key(&mut r, "KeyB", true);
    r.s.mouse_move(0.1, 0.1);
    r.s.button(r.now, 0, true);
    r.s.wheel(r.now, 0., 100.);
    r.s.text("x");
    r.s.paste(r.now, "secret", "KeyV");
    r.s.ctrl_alt_del(r.now);
    r.s.lock_screen();
    r.s.switch_window(r.now);
    r.pump();
    assert!(r.got.is_empty(), "{:?}", r.got);
    // The next message ends it.
    r.answer();
    assert_eq!(r.status(), Some(Status::Fine));
    r.clear();
    key(&mut r, "KeyB", true);
    assert_eq!(r.keys(), [(0x30, true)]);
    // The end after 30 s is as before.
    let mut r = Rig::watching();
    r.pass(29_750);
    assert_eq!(r.closed(), None);
    r.pass(250);
    assert_eq!(r.closed(), Some("timeout"));
}

/// On a slow network one large picture takes that long, and the answers to the probes wait behind
/// it. That is no break.
#[test]
fn a_picture_that_takes_ten_seconds_to_arrive_stops_nothing() {
    let mut r = Rig::watching();
    let since = r.now;
    r.s.switch_display(r.now, 1);
    r.pump();
    r.clear();
    while r.now < since + 10_000 {
        r.tick(250);
        key(&mut r, "KeyA", true);
        key(&mut r, "KeyA", false);
        assert!(!matches!(r.status(), Some(Status::Stalled(_))));
    }
    assert_eq!(r.keys().len(), 80, "all of the input went out");
    assert_eq!(r.key_asks(), 0, "one request is enough");
    assert_eq!(r.status(), Some(Status::Slow(10)));
    // Here it is. The time it took is not held against the decoder.
    r.vp9(1, true);
    assert_eq!((r.decodes(), r.resets(), r.closed()), (1, 0, None));
    assert!(!matches!(r.status(), Some(Status::Slow(_))));
    r.now += 100;
    r.decoded(0);
    assert_eq!(r.status(), Some(Status::Fine));
    let asked = r.key_asks();
    r.pass_quietly(20);
    assert_eq!((r.resets(), r.key_asks()), (0, asked));
    assert_eq!(r.status(), Some(Status::Fine));
}

#[test]
fn neither_a_hidden_page_nor_sleep_is_a_break() {
    // In the background nothing is said, however slowly the timers run.
    let mut r = Rig::watching();
    r.s.set_hidden(r.now, true);
    r.pump();
    r.clear();
    for _ in 0..12 {
        r.pass(1000);
    }
    assert_eq!(r.status(), None);
    // Shown again: counted from here.
    r.s.set_hidden(r.now, false);
    r.pass(1750);
    assert_eq!(r.status(), None);
    r.pass(250);
    assert_eq!(r.status(), Some(Status::Picture));
    r.vp9(0, true);
    r.decoded(0);
    r.pass(6750);
    assert_eq!(r.status(), Some(Status::Fine));
    r.pass(250);
    assert_eq!(r.status(), Some(Status::Slow(7)));
    // Hidden during a break: it is not left standing.
    r.pass(8000);
    assert_eq!(r.status(), Some(Status::Stalled(15)));
    r.s.set_hidden(r.now, true);
    r.pump();
    assert_eq!(r.status(), Some(Status::Fine));
    // But the pause stays, until something is received.
    r.pass(2000);
    r.s.set_hidden(r.now, false);
    r.pump();
    r.clear();
    key(&mut r, "KeyA", true);
    r.pass(250);
    assert!(r.keys().is_empty());
    assert!(!matches!(r.status(), Some(Status::Fine | Status::Slow(_))));
    r.answer();
    key(&mut r, "KeyA", true);
    assert_eq!(r.keys(), [(0x1e, true)]);
    // Nor does the page standing still end it, whatever comes first afterwards.
    for decoder_first in [true, false] {
        let mut r = Rig::watching();
        r.pass(16_000);
        r.clear();
        r.now += 5000;
        if decoder_first {
            r.s.on_decoder(r.now, 0, false);
        }
        r.tick(0);
        assert_eq!(r.status(), Some(Status::Stalled(21)));
        key(&mut r, "KeyA", true);
        assert!(r.keys().is_empty());
        r.answer();
        assert_eq!(r.status(), Some(Status::Fine));
        key(&mut r, "KeyA", true);
        assert_eq!(r.keys(), [(0x1e, true)]);
    }

    // The page did not run for a while, with frames in the decoder.
    let mut r = Rig::watching();
    r.vp9(0, false);
    r.pass(1000);
    r.clear();
    r.tick(20_000);
    assert_eq!((r.status(), r.resets(), r.closed()), (None, 0, None));
    r.pass(2250);
    assert_eq!(r.resets(), 0);
    r.pass(250);
    assert_eq!(r.resets(), 1);
    // An hour: the connection is over, as before, but nothing is blamed on the way.
    let mut r = Rig::watching();
    r.vp9(0, false);
    r.clear();
    r.tick(3_600_000);
    assert_eq!((r.status(), r.resets()), (None, 0));
    assert_eq!(r.closed(), Some("timeout"));
    // Or the decoder speaks up first.
    let mut r = Rig::watching();
    key(&mut r, "KeyA", true);
    r.vp9(0, false);
    r.clear();
    r.now += 20_000;
    r.s.on_decoder(r.now, 1, false);
    r.tick(0);
    assert_eq!((r.status(), r.resets()), (None, 0));
    assert!(r.keys().is_empty(), "nothing is let go of");
    // Or its first message comes before the timer.
    let mut r = Rig::watching();
    for _ in 0..12 {
        r.vp9(0, false);
        r.s.on_decoder(r.now, 0, false);
    }
    r.clear();
    r.now += 3_600_000;
    r.answer();
    assert_eq!((r.status(), r.resets(), r.closed()), (None, 0, None));
}

#[test]
fn a_still_picture_is_fine() {
    let mut r = Rig::watching();
    r.pass_quietly(60);
    assert_eq!((r.status(), r.resets(), r.key_asks()), (None, 0, 0));
    // The same with a last frame that the decoder keeps to itself.
    r.vp9(0, false);
    r.s.on_decoder(r.now, 0, false);
    r.pass_quietly(60);
    assert_eq!((r.status(), r.resets(), r.key_asks()), (None, 0, 0));
}

#[test]
fn a_picture_that_does_not_come_is_told() {
    let mut r = Rig::active();
    r.pass(1750);
    assert_eq!(r.status(), None);
    r.pass(250);
    assert_eq!(r.status(), Some(Status::Picture));
    r.answer();
    r.pass(5750);
    assert_eq!(r.status(), Some(Status::Picture));
    r.pass(250);
    assert_eq!(r.status(), Some(Status::PictureLong));
    r.pass_quietly(30);
    assert_eq!(r.resets(), 0, "no frame, so no fault of the decoder");
    r.vp9(0, true);
    r.decoded(0);
    assert_eq!(r.status(), Some(Status::Fine));
    // Without a display there is nothing to wait for.
    let mut r = Rig::watching();
    r.send(msg(M::PeerInfo(PeerInfo::new())));
    r.pass_quietly(20);
    assert_eq!(r.status(), None);
}

/// One frame that gives no picture: tried once more, and only once.
#[test]
fn a_first_frame_without_a_picture_is_asked_for_once_more() {
    let mut r = Rig::active();
    r.pass(1000);
    r.vp9(0, true);
    r.s.on_decoder(r.now, 0, false);
    r.pass_quietly(6);
    r.pass(750);
    assert_eq!((r.resets(), r.key_asks()), (0, 0));
    r.pass(250);
    assert_eq!((r.resets(), r.key_asks()), (1, 1));
    assert_eq!(r.status(), Some(Status::Decoder));
    r.vp9(0, true);
    r.s.on_decoder(r.now, 0, false);
    r.pass_quietly(7);
    r.pass(750);
    assert_eq!(r.status(), Some(Status::Decoder));
    // That was no help either: it is not called recovering for ever.
    r.pass(250);
    assert_eq!(r.status(), Some(Status::PictureLong));
    r.answer();
    r.pass_quietly(60);
    assert_eq!((r.resets(), r.key_asks()), (1, 1));
    assert_eq!(r.status(), Some(Status::PictureLong));
    assert!(r.offers().is_empty());
    // Another display is another wait.
    r.s.switch_display(r.now, 1);
    r.pump();
    r.clear();
    r.vp9(1, true);
    r.s.on_decoder(r.now, 0, false);
    r.pass_quietly(9);
    assert_eq!(r.resets(), 1);
    // A frame that took nine seconds to arrive gets its time all the same.
    let mut r = Rig::active();
    r.pass(9000);
    r.vp9(0, true);
    r.s.on_decoder(r.now, 0, false);
    r.pass(2250);
    assert_eq!(r.resets(), 0);
    r.pass(250);
    assert_eq!(r.resets(), 1);
}

/// Frames until the decoder is replaced, 30 a second. `held`: they stay in its queue.
fn until_reset(r: &mut Rig, held: bool) -> u64 {
    let from = r.now;
    r.clear();
    r.vp9(0, true);
    while r.resets() == 0 {
        assert!(r.now < from + 60_000, "never replaced");
        r.tick(50);
        if !held {
            r.vp9(0, false);
            r.s.on_decoder(r.now, 0, false);
            r.pump();
        } else {
            r.answer();
        }
    }
    r.now - from
}

#[test]
fn a_stuck_decoder_is_replaced_and_in_the_end_the_codec() {
    for held in [true, false] {
        let mut r = Rig::watching();
        // Each time with more patience.
        for want in [2500, 5000] {
            assert_eq!(until_reset(&mut r, held), want, "held: {held}");
            assert_eq!(r.key_asks(), 1, "asked at once");
            // Said once; it stands until a picture comes.
            let said = (want == 2500).then_some(Status::Decoder);
            assert_eq!(r.status(), said);
            assert!(r.offers().is_empty());
        }
        assert_eq!(until_reset(&mut r, held), 10_000);
        let o = r.offers();
        assert_eq!((o[0].ability_vp9, o[0].ability_h264), (0, 1));
        // Nothing else to decode with: said so, and not tried again.
        let mut r = Rig::active_on(
            "Windows",
            Config {
                codecs: Codecs {
                    vp9: true,
                    ..Default::default()
                },
                ..config()
            },
        );
        for _ in 0..3 {
            until_reset(&mut r, held);
        }
        assert_eq!(r.closed(), Some("no_decoder"));
        assert_eq!(retry_after("no_decoder", 0, true), None);
        // Pictures for ten seconds, and all is forgotten.
        let mut r = Rig::watching();
        until_reset(&mut r, held);
        until_reset(&mut r, held);
        play(&mut r, 10_000);
        for want in [2500, 5000] {
            assert_eq!(until_reset(&mut r, held), want);
            assert!(r.offers().is_empty());
        }
        // Another display takes away neither the patience nor the count.
        r.s.switch_display(r.now, 1);
        r.s.switch_display(r.now, 0);
        r.pump();
        assert_eq!(until_reset(&mut r, held), 10_000);
        assert_eq!(r.offers().len(), 1);
    }
}

/// Pictures as they should be, 20 a second.
fn play(r: &mut Rig, ms: u64) {
    r.vp9(0, true);
    r.decoded(0);
    assert_eq!(r.status(), Some(Status::Fine));
    for _ in 0..ms / 50 {
        r.tick(50);
        r.vp9(0, false);
        r.decoded(0);
    }
}

/// It manages every key frame and stops at what follows, so each new one gives a picture.
#[test]
fn a_decoder_that_only_does_key_frames_is_given_up() {
    let mut r = Rig::watching();
    let from = r.now;
    while r.offers().is_empty() {
        assert!(r.now < from + 30_000, "replaced for ever: {}", r.resets());
        r.vp9(0, true);
        r.decoded(0);
        let n = r.resets();
        while r.resets() == n {
            r.tick(50);
            r.vp9(0, false);
            r.s.on_decoder(r.now, 0, false);
            r.pump();
        }
    }
    assert_eq!((r.resets(), r.key_asks()), (3, 3));
}

#[test]
fn a_decoder_that_stops_now_and_then_keeps_its_codec() {
    let mut r = Rig::watching();
    for held in [true, false, true, false, true, false] {
        assert_eq!(until_reset(&mut r, held), 2500);
        assert!(r.offers().is_empty());
        r.clear();
        play(&mut r, 12_000);
        assert_eq!(r.resets(), 0);
    }
}

/// The device answers, but the picture does not come: the request may have come to nothing.
#[test]
fn a_key_frame_is_asked_for_again_while_the_device_answers() {
    let mut r = Rig::watching();
    r.s.switch_display(r.now, 1);
    r.pump();
    assert_eq!(r.key_asks(), 1);
    r.clear();
    let mut asked = vec![];
    for i in 1..=40 {
        r.tick(250);
        if i % 2 == 0 {
            r.answer();
        }
        if r.key_asks() > asked.len() {
            asked.push(i * 250);
        }
    }
    assert_eq!(asked, [2000, 4000, 6000, 8000, 10_000]);
}

#[test]
fn a_decoder_that_is_only_slow_is_left_alone() {
    // It collects three frames before the first picture, and more come only every 3 s.
    let mut r = Rig::active();
    r.vp9(0, true);
    r.s.on_decoder(r.now, 0, false);
    for _ in 0..2 {
        r.pass_quietly(3);
        r.vp9(0, false);
        r.s.on_decoder(r.now, 0, false);
    }
    r.decoded(0);
    assert_eq!(r.resets(), 0);
    for _ in 0..20 {
        r.pass_quietly(3);
        r.vp9(0, false);
        r.decoded(0);
    }
    assert_eq!(r.resets(), 0);
    // A picture every two seconds, with a full queue.
    r.vp9(0, false);
    r.vp9(0, false);
    for _ in 0..20 {
        r.pass_quietly(2);
        r.vp9(0, false);
        r.decoded(2);
    }
    assert_eq!(r.resets(), 0);
    // Frames leave the queue before any picture comes.
    let mut r = Rig::active();
    r.vp9(0, true);
    for _ in 0..6 {
        r.vp9(0, false);
    }
    for left in (0..6).rev() {
        r.pass_quietly(1);
        r.s.on_decoder(r.now, left, false);
    }
    assert_eq!(r.resets(), 0);
}

// ------------------------------------------------------------------ fingers, soft keyboard

fn phone_on(platform: &str) -> Rig {
    let mut r = Rig::active_on(
        platform,
        Config {
            touch: Some(Mode::Pad),
            view: (1170, 2532),
            ..config()
        },
    );
    r.on(|s, _| s.set_area(390., 844., 0.)).clear();
    r
}

fn touch(r: &mut Rig, ms: u64, phase: Phase, p: &[Point]) {
    r.now += ms;
    r.on(|s, now| s.touch(now, phase, p));
}

fn tap(r: &mut Rig, x: f64, y: f64) {
    touch(r, 100, Phase::Start, &[(1, x, y)]);
    touch(r, 50, Phase::End, &[]);
}

#[test]
fn fingers_become_the_mouse_of_the_device() {
    let mut r = phone_on("Windows");
    // The pointer is in the middle; it goes there before the click.
    tap(&mut r, 10., 10.);
    assert_eq!(r.mice(), [(0, 960, 540), (9, 0, 0), (10, 0, 0)]);
    r.clear();
    // A slow finger: as many pixels of the screen, five times as many of the display.
    touch(&mut r, 100, Phase::Start, &[(1, 100., 100.)]);
    for i in 0..=10 {
        touch(&mut r, 50, Phase::Move, &[(1, 111. + f64::from(i), 100.)]);
    }
    touch(&mut r, 50, Phase::End, &[]);
    let (_, x, y) = *r.mice().last().unwrap();
    assert!((x - 960 - 49).abs() <= 1 && y == 540, "{x} {y}");
    assert!(r
        .acts
        .iter()
        .any(|a| matches!(a, Action::Pointer { x, .. } if (*x - 205.).abs() < 0.1)));
    r.nothing_held();
    // Pinching sends nothing and shows more.
    r.clear();
    touch(
        &mut r,
        10,
        Phase::Start,
        &[(1, 100., 400.), (2, 200., 400.)],
    );
    for d in [30., 60., 100.] {
        touch(
            &mut r,
            20,
            Phase::Move,
            &[(1, 100. - d, 400.), (2, 200. + d, 400.)],
        );
    }
    touch(&mut r, 20, Phase::End, &[]);
    assert_eq!(r.inputs(), 0);
    let scale = |r: &Rig| {
        r.acts.iter().rev().find_map(|a| match a {
            Action::View { scale, .. } => Some(*scale),
            _ => None,
        })
    };
    assert!((scale(&r).unwrap() - 300. / 160.).abs() < 1e-6);
    r.on(|s, now| s.fit(now));
    assert_eq!(scale(&r), Some(1.));
    // Direct: where the finger is, on the picture's own place in the area.
    r.on(|s, _| s.set_touch(Some(Mode::Direct))).clear();
    let top = (844. - 390. * 9. / 16.) / 2.;
    tap(&mut r, 39., top + 390. * 9. / 16. / 2.);
    let (_, x, y) = r.mice()[0];
    assert!((x - 192).abs() <= 1 && (y - 540).abs() <= 1, "{x} {y}");
    r.nothing_held();
}

#[test]
fn a_drag_ends_whatever_happens() {
    let begin = || {
        let mut r = phone_on("Windows");
        r.on(|s, _| s.set_hold(true));
        assert!(r.mice().is_empty());
        touch(&mut r, 10, Phase::Start, &[(1, 100., 100.)]);
        touch(&mut r, 10, Phase::Move, &[(1, 130., 100.)]);
        assert_eq!(r.mice().last(), Some(&(9, 0, 0)));
        r
    };
    type End = fn(&mut Rig);
    let ends: [(&str, End); 7] = [
        ("blur", |r| {
            r.on(|s, _| s.release());
        }),
        ("hidden", |r| {
            r.on(|s, now| s.set_hidden(now, true));
        }),
        ("display", |r| {
            r.on(|s, now| s.switch_display(now, 1));
        }),
        ("permission", |r| r.send(keyboard(false))),
        ("only looking", |r| {
            r.on(|s, _| s.set_view_only(true));
        }),
        ("a key", |r| {
            r.on(|s, now| s.soft_key(now, "Escape", false));
        }),
        ("silence", |r| {
            for _ in 0..80 {
                r.tick(200);
            }
        }),
    ];
    for (what, end) in ends {
        let mut r = begin();
        end(&mut r);
        r.nothing_held();
        assert!(r.acts.contains(&Action::HoldOff), "{what}");
        // The finger is still there.
        let n = r.mice().len();
        touch(&mut r, 10, Phase::Move, &[(1, 300., 100.)]);
        touch(&mut r, 10, Phase::End, &[]);
        assert_eq!(r.mice().len(), n, "{what}");
    }
}

fn keyboard(enabled: bool) -> Message {
    misc(Mi::PermissionInfo(PermissionInfo {
        permission: permission_info::Permission::Keyboard.into(),
        enabled,
        ..Default::default()
    }))
}

#[test]
fn the_devices_pointer_is_followed_but_not_against_a_finger() {
    let mut r = phone_on("Linux");
    let there = |x, y| {
        msg(M::CursorPosition(CursorPosition {
            x,
            y,
            ..Default::default()
        }))
    };
    let shown = |r: &Rig| {
        r.acts.iter().rev().find_map(|a| match a {
            Action::Pointer { x, .. } => Some(x.round()),
            _ => None,
        })
    };
    r.send(there(480, 540));
    assert_eq!(shown(&r), Some(98.));
    // On another display.
    r.clear();
    r.send(there(2000, 10));
    assert_eq!(shown(&r), None);
    touch(&mut r, 10, Phase::Start, &[(1, 100., 100.)]);
    touch(&mut r, 10, Phase::Move, &[(1, 130., 100.)]);
    r.clear();
    r.send(there(0, 0));
    assert_eq!(shown(&r), None);
    touch(&mut r, 10, Phase::End, &[]);
    // The device is asked for it while fingers are used, and only then.
    r.clear();
    r.on(|s, _| s.set_touch(Some(Mode::Direct)));
    assert!(r.options().is_empty());
    r.on(|s, _| s.set_touch(None));
    r.on(|s, _| s.set_touch(Some(Mode::Pad)));
    let asked: Vec<_> = r
        .options()
        .iter()
        .map(|o| o.show_remote_cursor.unwrap())
        .collect();
    assert_eq!(asked, [BoolOption::No, BoolOption::Yes]);
}

#[test]
fn a_magnified_picture_asks_for_more_once() {
    let mut r = Rig::active_on(
        "Mac OS",
        Config {
            touch: Some(Mode::Pad),
            view: (1170, 2532),
            ..config()
        },
    );
    r.send(login_displays(5120, 2880));
    r.on(|s, _| s.set_area(390., 844., 0.)).clear();
    touch(
        &mut r,
        10,
        Phase::Start,
        &[(1, 180., 400.), (2, 200., 400.)],
    );
    for d in [30., 31., 45., 60.] {
        touch(
            &mut r,
            20,
            Phase::Move,
            &[(1, 180. - d, 400.), (2, 200. + d, 400.)],
        );
    }
    touch(&mut r, 20, Phase::End, &[]);
    for _ in 0..40 {
        r.tick(250);
        r.send(misc(Mi::VideoReceived(true)));
    }
    let sizes: Vec<_> = r
        .options()
        .iter()
        .map(|o| o.qrd_view_size >> 16)
        .filter(|w| *w > 0)
        .collect();
    assert_eq!(sizes, [2340]);
}

/// The first display with another size.
fn login_displays(w: i32, h: i32) -> Message {
    msg(M::PeerInfo(PeerInfo {
        displays: vec![display(0, w, h)],
        ..Default::default()
    }))
}

#[test]
fn the_soft_keyboard_writes_and_shortcuts_go_at_once() {
    let mut r = phone_on("Windows");
    r.on(|s, now| s.soft_open(now, true));
    let Some(Action::Field(empty)) = r.acts.last().cloned() else {
        panic!()
    };
    r.on(|s, now| s.soft_input(now, &(empty.clone() + "ni"), true));
    assert_eq!(r.inputs(), 0);
    r.on(|s, now| s.soft_input(now, &(empty.clone() + "你"), false));
    assert!(matches!(&r.got[..], [M::KeyEvent(k)] if k.seq() == "你"));
    r.clear();
    // Ctrl for one key: pressed with it, never by itself.
    r.on(|s, now| s.soft_modifier(now, 0));
    assert_eq!(r.inputs(), 0);
    r.tick(1000);
    r.on(|s, now| s.soft_input(now, &(empty.clone() + "c"), false));
    assert_eq!(
        r.keys(),
        [(0x1d, true), (0x2e, true), (0x2e, false), (0x1d, false)]
    );
    // And with a click.
    r.clear();
    r.on(|s, now| s.soft_modifier(now, 3));
    tap(&mut r, 5., 5.);
    assert_eq!(r.keys(), [(0x2a, true), (0x2a, false)]);
    r.nothing_held();
    let off = Action::Modifiers([Sticky::Off; 4]);
    assert_eq!(
        r.acts.iter().filter(|a| **a == off).count(),
        1,
        "{:?}",
        r.acts
    );
    // Only the keys of the row.
    r.clear();
    r.on(|s, now| s.soft_key(now, "KeyA", false));
    assert_eq!(r.inputs(), 0);
}

/// In the order the device gets it: text, `t` for Tab, `b` for Backspace, `c` for a click.
fn order(r: &Rig) -> String {
    let one = |m: &M| match m {
        M::KeyEvent(k) if k.has_seq() => k.seq().to_owned(),
        M::KeyEvent(k) if k.down && k.chr() == 0x0f => "<t>".into(),
        M::KeyEvent(k) if k.down && k.chr() == 0x0e => "<b>".into(),
        M::KeyEvent(k) if k.down && k.chr() == 0xe04b => "<l>".into(),
        M::MouseEvent(e) if e.mask == 1 << 3 | 1 => "<c>".into(),
        _ => String::new(),
    };
    r.got.iter().map(one).collect()
}

#[test]
fn what_is_composed_goes_before_a_key_or_a_click() {
    type End = fn(&mut Rig);
    let ends: [(&str, End, &str); 7] = [
        (
            "Tab",
            |r| r.on(|s, now| s.soft_key(now, "Tab", false)).done(),
            "word<t>",
        ),
        (
            "Backspace",
            |r| r.on(|s, now| s.soft_key(now, "Backspace", false)).done(),
            "word<b>",
        ),
        (
            "an arrow",
            |r| r.on(|s, now| s.soft_key(now, "ArrowLeft", false)).done(),
            "word<l>",
        ),
        ("a click", |r| tap(r, 5., 5.), "word<c>"),
        (
            "a mouse",
            |r| r.on(|s, now| s.button(now, 0, true)).done(),
            "word<c>",
        ),
        (
            "the keyboard goes",
            |r| r.on(|s, now| s.soft_open(now, false)).done(),
            "word",
        ),
        (
            "the page goes",
            |r| r.on(|s, now| s.set_hidden(now, true)).done(),
            "word",
        ),
    ];
    for (name, end, want) in ends {
        for converts in [false, true] {
            let mut r = phone_on("Windows");
            if converts {
                r.on(|s, _| s.soft_converts());
            }
            r.on(|s, now| s.soft_open(now, true));
            let Some(Action::Field(empty)) = r.acts.last().cloned() else {
                panic!()
            };
            r.clear();
            r.on(|s, _| s.soft_compose());
            r.on(|s, now| s.soft_input(now, &(empty.clone() + "word"), true));
            end(&mut r);
            // Not chosen: a key of the row does nothing and says why, the rest drops it.
            let key = want.contains(['t', 'b', 'l']) && name != "a click" && want.len() == 7;
            let want = match converts {
                true if key => "",
                true => want.strip_prefix("word").unwrap(),
                false => want,
            };
            assert_eq!(order(&r), want, "{name} {converts}");
            let said = |c| r.acts.contains(&Action::Notice(c));
            assert_eq!(said("choose_first"), converts && key, "{name}");
            assert_eq!(said("word_dropped"), converts && !key, "{name}");
            // Whatever the browser says about it in the end, nothing goes twice.
            if !(converts && key) {
                r.on(|s, now| s.soft_composed(now, &(empty.clone() + "word")));
                r.on(|s, now| s.soft_input(now, &(empty.clone() + "word"), false));
                assert_eq!(order(&r), want, "{name} {converts}, late");
            }
        }
    }
}

#[test]
fn what_was_learned_about_the_input_method_stays() {
    let ni = |r: &mut Rig, end: Option<&str>| {
        r.on(|s, now| s.soft_open(now, true));
        r.clear();
        r.on(|s, _| s.soft_compose());
        r.on(|s, now| s.soft_input(now, "ni", true));
        match end {
            Some(w) => r.on(|s, now| s.soft_composed(now, w)),
            None => r.on(|s, now| s.soft_key(now, "Tab", false)),
        };
    };
    let mut r = phone_on("Windows");
    assert!(!r.s.soft_learned());
    ni(&mut r, Some("你"));
    assert!(r.s.soft_learned());
    let mut next = phone_on("Windows");
    let learned = r.s.soft_learned();
    next.on(|s, _| s.soft_learn(learned));
    ni(&mut next, None);
    assert_eq!(order(&next), "");
    // It can be learned anew.
    ni(&mut next, Some("ni"));
    assert!(!next.s.soft_learned());
}

#[test]
fn dragging_and_watching_only_end_a_composition_first() {
    let compose = |r: &mut Rig| {
        r.on(|s, now| s.soft_open(now, true));
        r.clear();
        r.on(|s, _| s.soft_compose());
        r.on(|s, now| s.soft_input(now, "word", true));
    };
    let mut r = phone_on("Windows");
    compose(&mut r);
    touch(&mut r, 0, Phase::Start, &[(1, 50., 50.)]);
    r.now += 460;
    r.on(|s, now| s.on_quick_tick(now));
    touch(&mut r, 10, Phase::Move, &[(1, 90., 50.)]);
    assert_eq!(order(&r), "word<c>");
    let mut r = phone_on("Windows");
    compose(&mut r);
    r.on(|s, _| s.set_view_only(true));
    r.on(|s, now| s.soft_composed(now, "word"));
    assert_eq!(order(&r), "word");
}

#[test]
fn a_new_connection_looks_at_the_same_place() {
    let login = |kept| {
        let mut r = phone_on("Windows");
        if let Some(k) = kept {
            r = Rig::active_on(
                "Windows",
                Config {
                    touch: Some(Mode::Pad),
                    view: (1170, 2532),
                    kept: Some(k),
                    ..config()
                },
            );
            r.on(|s, _| s.set_area(390., 844., 0.));
        }
        r
    };
    let mut r = login(None);
    touch(&mut r, 0, Phase::Start, &[(1, 100., 400.), (2, 200., 400.)]);
    touch(&mut r, 20, Phase::Move, &[(1, 70., 400.), (2, 230., 400.)]);
    touch(&mut r, 20, Phase::Move, &[(1, 20., 400.), (2, 380., 400.)]);
    let k = r.s.view_state().unwrap();
    assert!(k.view[0] > 2., "{k:?}");
    let again = login(Some(k)).s.view_state().unwrap();
    assert_eq!(again.display, k.display);
    assert!(
        again
            .view
            .iter()
            .zip(k.view)
            .all(|(a, b)| (a - b).abs() < 0.01),
        "{again:?} {k:?}"
    );
    // Another display or another size: from the start.
    for (i, w) in [(1, 0), (0, 1)] {
        let mut other = k;
        other.display.0 += i;
        other.display.1 += w;
        assert_eq!(login(Some(other)).s.view_state().unwrap().view[0], 1.);
    }
}

// ------------------------------------------------------------------ is it still there

#[test]
fn a_page_that_comes_back_finds_out_soon() {
    let away = || {
        let mut r = Rig::watching();
        r.on(|s, now| s.set_hidden(now, true));
        r.now += 8000;
        r
    };
    let closed = |r: &Rig| {
        r.acts.iter().any(|a| {
            matches!(
                a,
                Action::Close {
                    code: "timeout",
                    ..
                }
            )
        })
    };
    // Asked first, before the picture that comes back.
    let mut r = away();
    r.clear();
    r.on(|s, now| s.set_hidden(now, false));
    assert!(matches!(r.got[0], M::TestDelay(_)));
    // What had been waiting in the browser is no sign of life.
    r.answer();
    r.pass(4750);
    assert!(!closed(&r));
    r.pass(500);
    assert!(closed(&r));
    // An answer, or anything later on: it stays, for as long as before.
    for echo in [true, false] {
        let mut r = away();
        r.on(|s, now| s.set_hidden(now, false));
        let at = r.now;
        if echo {
            r.now += 300;
            r.send(msg(M::TestDelay(TestDelay {
                time: at as i64,
                from_client: true,
                ..Default::default()
            })));
        } else {
            r.pass(3000);
            r.answer();
        }
        r.pass(20_000);
        assert!(!closed(&r));
    }
    // Away for a moment only: what was on its way before may take longer.
    for (ms, wait) in [(300, 10_000), (4900, 10_000), (5000, 5000)] {
        let mut r = Rig::watching();
        r.on(|s, now| s.set_hidden(now, true));
        r.now += ms;
        r.on(|s, now| s.set_hidden(now, false));
        r.pass(wait - 250);
        assert!(!closed(&r), "{ms}");
        r.pass(500);
        assert!(closed(&r), "{ms}");
    }
    // The network is back while a large picture may be on its way: longer.
    let mut r = Rig::watching();
    r.on(|s, now| s.check(now, CHECK_BUSY));
    r.pass(9750);
    assert!(!closed(&r));
    // Hidden again, nobody waits.
    r.on(|s, now| s.set_hidden(now, true));
    r.pass(3000);
    assert!(!closed(&r));
    let mut r = Rig::watching();
    r.on(|s, now| s.check(now, CHECK_BUSY));
    r.pass(10_250);
    assert!(closed(&r));
}

// ------------------------------------------------------------------ only looking, settings

#[test]
fn only_looking_sends_nothing() {
    let mut r = phone_on("Windows");
    r.on(|s, now| s.key(now, down("KeyA")));
    r.on(|s, _| s.set_view_only(true));
    r.nothing_held();
    let said: Vec<_> = r
        .options()
        .iter()
        .map(|o| o.disable_keyboard.unwrap())
        .collect();
    assert_eq!(said, [BoolOption::Yes]);
    r.clear();
    let everything = |r: &mut Rig| {
        r.on(|s, now| s.key(now, down("KeyB")));
        r.on(|s, now| s.chord(now, &["KeyB"]));
        r.on(|s, _| s.text("text"));
        r.on(|s, now| s.paste(now, "text", "KeyV"));
        r.on(|s, now| s.paste_text(now, "text"));
        r.on(|s, now| s.type_text(now, "text"));
        r.on(|s, now| s.ctrl_alt_del(now));
        r.on(|s, _| s.lock_screen());
        r.on(|s, now| s.switch_window(now));
        r.on(|s, _| s.mouse_move(0.1, 0.1));
        r.on(|s, now| s.button(now, 0, true));
        r.on(|s, now| s.button(now, 0, false));
        r.on(|s, now| s.wheel(now, 0., 100.));
        r.on(|s, now| s.soft_key(now, "Enter", false));
        r.on(|s, now| s.soft_input(now, "typed", false));
        r.on(|s, _| s.set_hold(true));
        r.on(|s, _| s.set_right(true));
        tap(r, 50., 400.);
        touch(r, 10, Phase::Start, &[(1, 100., 100.)]);
        for _ in 0..12 {
            r.now += 50;
            r.on(|s, now| s.on_quick_tick(now));
        }
        touch(r, 10, Phase::Move, &[(1, 180., 100.)]);
        touch(r, 10, Phase::Move, &[(1, 190., 100.)]);
        touch(r, 10, Phase::End, &[]);
        r.on(|s, _| s.release());
    };
    everything(&mut r);
    r.tick(1000);
    assert_eq!(r.inputs(), 0, "{:?}", r.got);
    // What is copied there stays there.
    r.clear();
    r.send(msg(M::Clipboard(Clipboard {
        content: "news".into(),
        ..Default::default()
    })));
    assert!(!r.acts.iter().any(|a| matches!(a, Action::Clipboard(_))));
    r.on(|s, _| s.set_view_only(false));
    assert_eq!(r.options()[0].disable_keyboard, BoolOption::No.into());
    everything(&mut r);
    assert!(r.inputs() > 20);
    r.nothing_held();
    // Taken away by the device: the same, except for what the page itself would say.
    r.send(keyboard(false));
    r.clear();
    everything(&mut r);
    assert_eq!(r.inputs(), 0);
}

fn down(code: &str) -> Key<'_> {
    Key {
        code,
        down: true,
        ..Default::default()
    }
}

#[test]
fn a_reconnect_keeps_what_was_chosen() {
    let login = |cfg| {
        let mut r = Rig::new(cfg);
        r.handshake(ID, &DEVICE, 2);
        r.hash();
        match &r.got[0] {
            M::LoginRequest(l) => l.option.clone().unwrap(),
            _ => panic!(),
        }
    };
    let o = login(Config {
        view_only: true,
        fps: FPS_HIGH,
        keep_resolution: true,
        touch: Some(Mode::Direct),
        ..config()
    });
    for b in [
        o.disable_keyboard,
        o.qrd_keep_resolution,
        o.show_remote_cursor,
    ] {
        assert_eq!(b, BoolOption::Yes.into());
    }
    assert_eq!(o.custom_fps, 60);
    // Otherwise as before: nothing said about them.
    let o = login(config());
    for b in [
        o.disable_keyboard,
        o.qrd_keep_resolution,
        o.show_remote_cursor,
    ] {
        assert_eq!(b, BoolOption::NotSet.into());
    }
    assert_eq!(o.custom_fps, 30);
    // From the login on nothing gets out.
    let mut r = Rig::active_on(
        "Linux",
        Config {
            view_only: true,
            ..config()
        },
    );
    r.on(|s, now| s.key(now, down("KeyA")));
    assert_eq!(r.inputs(), 0);
}

#[test]
fn sixty_frames_go_down_and_up_again() {
    let mut r = Rig::active_on(
        "Windows",
        Config {
            fps: FPS_HIGH,
            ..config()
        },
    );
    r.vp9(0, true);
    decode_slowly(&mut r, 8, 30);
    assert_eq!(rates(&r), [30]);
    // Calm again: in steps, up to 60 and not further.
    for _ in 0..80 {
        r.vp9(0, false);
        r.decoded(0);
        r.tick(250);
    }
    assert_eq!(rates(&r), [30, 45, 60]);
    r.clear();
    r.on(|s, now| s.set_fps(now, FPS_FULL));
    r.on(|s, now| s.set_fps(now, FPS_FULL));
    assert_eq!(rates(&r), [30]);
    r.on(|s, _| s.set_keep_resolution(true));
    assert_eq!(
        r.options().last().unwrap().qrd_keep_resolution,
        BoolOption::Yes.into()
    );
}

#[test]
fn the_details_count() {
    let mut r = Rig::active();
    let before = r.s.stats();
    r.vp9(0, true);
    r.decoded(0);
    r.vp9(0, false);
    r.decoded(3);
    let s = r.s.stats();
    assert_eq!((s.codec, s.queue, s.restarts), ("VP9", 3, 0));
    assert_eq!(s.pictures - before.pictures, 2);
    assert!(s.bytes > before.bytes && s.bytes - before.bytes < 400);
    assert_eq!(s.platform, "Windows");
    r.on(|s, now| s.on_decoder_error(now));
    assert_eq!(r.s.stats().restarts, 1);
}

// ------------------------------------------------------------------ lock and disconnect

fn locker(additions: &str, view_only: bool) -> Rig {
    let mut r = Rig::new(Config {
        view_only,
        ..config()
    });
    r.handshake(ID, &DEVICE, 2);
    r.hash();
    let mut l = LoginResponse::new();
    l.set_peer_info(PeerInfo {
        platform: "Windows".into(),
        displays: vec![display(0, 1920, 1080)],
        platform_additions: additions.into(),
        ..Default::default()
    });
    r.send(msg(M::LoginResponse(l)));
    r.clear();
    r
}

fn answer(state: qrd_web_lock::State) -> Message {
    misc(Mi::QrdWebLock(QrdWebLock {
        state: state.into(),
        ..Default::default()
    }))
}

fn locks(r: &Rig) -> Vec<&'static str> {
    let of = |a: &Action| match a {
        Action::Lock(c) => Some(*c),
        _ => None,
    };
    r.acts.iter().filter_map(of).collect()
}

const CAN_LOCK: &str = r#"{"qrd_web_lock":1}"#;

#[test]
fn locked_only_when_the_device_says_so() {
    use qrd_web_lock::State::*;
    for (state, want) in [
        (LOCKED, "done"),
        (NOT_LOCKED, "failed"),
        (UNKNOWN, "unsure"),
        (DENIED, "unsure"),
        (ASK, "unsure"),
    ] {
        let mut r = locker(CAN_LOCK, false);
        r.on(|s, now| s.key(now, down("ShiftLeft")));
        r.on(|s, now| s.lock_and_leave(now));
        r.nothing_held();
        assert!(matches!(r.miscs()[..], [Mi::QrdWebLock(l)] if l.state == ASK.into()));
        assert!(r.s.is_locking());
        // Nothing else goes out meanwhile.
        r.clear();
        r.on(|s, now| s.key(now, down("KeyA")));
        assert_eq!(r.inputs(), 0);
        r.send(answer(state));
        assert_eq!(locks(&r), [want]);
        assert!(!r.s.is_locking());
        // One answer is enough.
        r.send(answer(LOCKED));
        assert_eq!(locks(&r), [want]);
    }
    // Not asked: means nothing.
    let mut r = locker(CAN_LOCK, false);
    r.send(answer(LOCKED));
    assert!(locks(&r).is_empty());
}

#[test]
fn no_answer_about_the_lock() {
    let mut r = locker(CAN_LOCK, false);
    r.on(|s, now| s.lock_and_leave(now));
    for _ in 0..23 {
        r.tick(250);
    }
    assert!(locks(&r).is_empty());
    r.tick(250);
    assert_eq!(locks(&r), ["unsure"]);
    // Another try; a second request comes no sooner than the device takes one.
    r.clear();
    r.on(|s, now| s.lock_and_leave(now));
    assert_eq!(r.miscs().len(), 1);
    r.send(answer(qrd_web_lock::State::NOT_LOCKED));
    r.clear();
    r.on(|s, now| s.lock_and_leave(now));
    assert!(r.miscs().is_empty() && r.s.is_locking());
    let asks = |r: &Rig| {
        let is = |m: &&&Mi| matches!(m, Mi::QrdWebLock(_));
        r.miscs().iter().filter(is).count()
    };
    for _ in 0..20 {
        r.tick(250);
    }
    assert_eq!(asks(&r), 0);
    r.tick(250);
    assert_eq!(asks(&r), 1);
    // The connection ends in the middle: the page can still see that it was under way.
    r.send(misc(Mi::CloseReason("bye".into())));
    assert!(r.s.is_locking() && locks(&r).is_empty());
}

#[test]
fn a_device_that_cannot_tell_gets_the_key() {
    for additions in ["", "{}", "not json", r#"{"qrd_web_lock":"1"}"#] {
        let mut r = locker(additions, false);
        r.on(|s, now| s.lock_and_leave(now));
        assert!(
            matches!(&r.got[..], [M::KeyEvent(k)] if k.control_key() == ControlKey::LockScreen)
        );
        for _ in 0..3 {
            r.tick(250);
        }
        assert!(locks(&r).is_empty());
        r.tick(250);
        assert_eq!(locks(&r), ["sent"], "never done");
    }
    // What it says later does not count.
    let mut r = locker("", false);
    r.send(msg(M::PeerInfo(PeerInfo {
        displays: vec![display(0, 1920, 1080)],
        platform_additions: CAN_LOCK.into(),
        ..Default::default()
    })));
    r.clear();
    r.on(|s, now| s.lock_and_leave(now));
    assert!(matches!(&r.got[..], [M::KeyEvent(_)]));
}

#[test]
fn locking_while_only_looking() {
    for additions in [CAN_LOCK, ""] {
        let mut r = locker(additions, true);
        r.on(|s, now| s.lock_and_leave(now));
        // First the device has to take input again, then the request.
        assert_eq!(r.got.len(), 2);
        assert_eq!(r.options()[0].disable_keyboard, BoolOption::No.into());
        r.clear();
        r.on(|s, _| s.text("x"));
        assert_eq!(r.inputs(), 0);
        if !additions.is_empty() {
            r.send(answer(qrd_web_lock::State::NOT_LOCKED));
            assert_eq!(r.options()[0].disable_keyboard, BoolOption::Yes.into());
            r.on(|s, _| s.text("x"));
            assert_eq!(r.inputs(), 0);
        }
    }
    // The device allows no input at all.
    let mut r = locker(CAN_LOCK, false);
    r.send(keyboard(false));
    r.clear();
    r.on(|s, now| s.lock_and_leave(now));
    assert_eq!(locks(&r), ["denied"]);
    assert!(r.got.is_empty());
}

// ------------------------------------------------------------------ pasting and typing

#[test]
fn pasting_without_a_shortcut() {
    // Position of the modifier and of V.
    for (platform, with, v) in [
        ("Windows", 0x1d, 0x2f),
        ("Mac OS", 0x37, 0x09),
        ("Linux", 0x25, 0x37),
    ] {
        for swap in [false, true] {
            let mut r = Rig::active_on(platform, Config { swap, ..config() });
            r.on(|s, now| s.paste_text(now, "words"));
            assert!(matches!(&r.got[0], M::Clipboard(c) if c.content[..] == b"words"[..]));
            let want = [(with, true), (v, true), (v, false), (with, false)];
            assert_eq!(r.keys(), want, "{platform}");
        }
    }
    // Too long: nothing at all, or something else would be pasted.
    let mut r = Rig::active();
    r.on(|s, now| s.paste_text(now, &"x".repeat(2 << 20)));
    assert!(r.got.is_empty());
    assert_eq!(r.acts, [Action::Notice("clipboard_too_big")]);
}

#[test]
fn typing_in_pieces_until_something_ends_it() {
    let begin = || {
        let mut r = Rig::active();
        r.on(|s, now| s.type_text(now, &format!("a\n\t{}", "字".repeat(100))));
        r
    };
    let run = |r: &mut Rig, n| {
        for _ in 0..n {
            r.now += 50;
            r.on(|s, now| s.on_quick_tick(now));
        }
    };
    let mut r = begin();
    run(&mut r, 10);
    let texts: String = r
        .got
        .iter()
        .filter_map(|m| match m {
            M::KeyEvent(k) => Some(k.seq().to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(texts, format!("a{}", "字".repeat(100)));
    let keys: Vec<_> = r.keys().into_iter().filter(|k| k.0 != 0).collect();
    assert_eq!(
        keys,
        [(0x1c, true), (0x1c, false), (0xf, true), (0xf, false)]
    );
    let over = |r: &Rig| match r.acts.last() {
        Some(Action::Typing { sent, all, over }) => (*sent, *all, *over),
        a => panic!("{a:?}"),
    };
    assert_eq!(over(&r), (103, 103, true));
    let ends: [fn(&mut Rig); 6] = [
        |r| {
            r.on(|s, _| s.stop_typing());
        },
        |r| {
            r.on(|s, now| s.set_hidden(now, true));
            r.on(|s, now| s.set_hidden(now, false));
        },
        |r| {
            r.on(|s, now| s.switch_display(now, 1));
        },
        |r| {
            r.send(keyboard(false));
            r.send(keyboard(true));
        },
        |r| {
            r.on(|s, _| s.set_view_only(true));
            r.on(|s, _| s.set_view_only(false));
        },
        |r| {
            for _ in 0..80 {
                r.now += 200;
                // As if the timer of the typing were held back.
                r.on(|s, now| s.on_tick(now));
                if r.acts.contains(&Action::Status(Status::Stalled(15))) {
                    break;
                }
            }
        },
    ];
    for (i, end) in ends.into_iter().enumerate() {
        let mut r = begin();
        end(&mut r);
        if i < 5 {
            assert!(r.acts.contains(&Action::Typing {
                sent: 50,
                all: 103,
                over: true
            }));
            r.clear();
            run(&mut r, 20);
            assert_eq!(r.inputs(), 0, "way {i} to end it");
        }
        r.nothing_held();
    }
    // Refused: nobody is told that it began.
    let mut r = Rig::active();
    r.on(|s, now| s.type_text(now, &"x".repeat(TYPING_LONGEST + 1)));
    assert!(r.got.is_empty() && r.acts.is_empty());
}

// ------------------------------------------------------------------ files

use qrd_proto::message::qrd_web_file::Union as F;

const CAN_FILES: &str = r#"{"qrd_web_files":{"v":1,"on":true}}"#;
const CAN_FETCH: &str = r#"{"qrd_web_files":{"v":1,"on":true,"fetch":true}}"#;
const BLOCK: u64 = 60 * 1024;

fn file(u: F) -> Message {
    misc(Mi::QrdWebFile(QrdWebFile {
        union: Some(u),
        ..Default::default()
    }))
}

fn said(id: u32, error: &str, credit: u64) -> Message {
    file(F::Answer(QrdWebFileAnswer {
        id,
        error: error.into(),
        credit,
        ..Default::default()
    }))
}

fn found(id: u32, name: &str, size: u64) -> Message {
    file(F::Answer(QrdWebFileAnswer {
        id,
        name: name.into(),
        size,
        ..Default::default()
    }))
}

fn finished(id: u32, error: &str, saved_as: &str) -> Message {
    file(F::Done(QrdWebFileDone {
        id,
        error: error.into(),
        saved_as: saved_as.into(),
        ..Default::default()
    }))
}

fn block(id: u32, offset: u64, n: usize) -> Message {
    file(F::Data(QrdWebFileData {
        id,
        offset,
        data: vec![7; n].into(),
        ..Default::default()
    }))
}

fn echo_of(n: i64) -> Message {
    msg(M::TestDelay(TestDelay {
        time: n,
        from_client: true,
        ..Default::default()
    }))
}

fn no_displays() -> Message {
    peer("Windows", vec![])
}

impl Rig {
    /// A file connection up to the answer to its login.
    fn file_login() -> Self {
        let mut r = Self::new(Config {
            files: Some(vec![1; 32]),
            codecs: Codecs::default(),
            ..config()
        });
        r.handshake(ID, &DEVICE, 2);
        r.hash();
        r
    }

    fn files() -> Self {
        let mut r = Self::file_login();
        r.send(no_displays());
        assert_eq!(r.events(), [&FileEvent::Ready]);
        r.clear();
        r
    }

    fn events(&self) -> Vec<&FileEvent> {
        fn of(a: &Action) -> Option<&FileEvent> {
            match a {
                Action::File(e) => Some(e),
                _ => None,
            }
        }
        self.acts.iter().filter_map(of).collect()
    }

    fn file_words(&self) -> Vec<&F> {
        fn of(m: &Mi) -> Option<&F> {
            match m {
                Mi::QrdWebFile(f) => f.union.as_ref(),
                _ => None,
            }
        }
        self.miscs().into_iter().filter_map(of).collect()
    }

    fn quick(&mut self, ms: u64, buffered: u64, window: u64) -> &mut Self {
        self.now += ms;
        self.on(|s, now| s.on_files_tick(now, buffered, window))
    }

    /// The error of a file that is over.
    fn ended(&self) -> Option<&'static str> {
        self.events().into_iter().find_map(|e| match e {
            FileEvent::Over { error, .. } => Some(*error),
            _ => None,
        })
    }

    fn wants(&self) -> Vec<(u64, u64)> {
        let of = |e| match e {
            &FileEvent::Read { offset, len } => Some((offset, len)),
            _ => None,
        };
        self.events().into_iter().filter_map(of).collect()
    }

    fn grants(&self) -> Vec<(Vec<u8>, &'static str)> {
        let of = |a: &Action| match a {
            Action::Grant { token, error } => Some((token.clone(), *error)),
            _ => None,
        };
        self.acts.iter().filter_map(of).collect()
    }
}

#[test]
fn why_the_device_ended_the_files() {
    for (said, code) in [
        ("off", "off"),
        ("view_only", "view_only"),
        ("locked", "locked"),
        ("the session with the screen has ended", "no_session"),
        ("another file connection has taken over", "busy"),
        ("Closed manually by web console", "console"),
        (
            "Sharing was stopped manually on the remote device",
            "stopped",
        ),
        ("Browser control is turned off on this device", "web_off"),
        ("Closed manually by the peer", "host_closed"),
        ("qrd-host-restarting", "host_closed"),
        ("failed", "host_closed"),
        ("", "host_closed"),
    ] {
        let mut r = Rig::files();
        r.send(misc(misc::Union::CloseReason(said.into())));
        assert_eq!(r.closed(), Some(code), "{said}");
    }
}

#[test]
fn files_only_where_the_device_said_so_at_the_login() {
    let allowed = |r: &Rig| {
        let is = |a: &Action| match a {
            Action::FilesAllowed(on) => Some(*on),
            _ => None,
        };
        r.acts.iter().rev().find_map(is)
    };
    for no in [
        "",
        "{}",
        "nonsense",
        CAN_LOCK,
        r#"{"qrd_web_files":true}"#,
        r#"{"qrd_web_files":{"v":1,"on":false}}"#,
        r#"{"qrd_web_files":{"v":2,"on":true}}"#,
        r#"{"qrd_web_files":{"v":1,"fetch":true}}"#,
    ] {
        let mut r = locker(no, false);
        // Later words do not make up for it, and none of ours goes out.
        r.send(file(F::Allowed(true)));
        assert_eq!(allowed(&r), None, "{no}");
        r.on(|s, now| s.ask_files(now));
        r.on(|s, _| s.open_folder(true));
        assert!(r.got.is_empty() && !r.s.may_files(), "{no}");
        assert_eq!(r.grants(), [(vec![], "off")]);
    }
    let mut r = locker(CAN_FILES, false);
    // It takes files, and says nothing about giving any.
    assert!(r.s.may_files() && !r.s.may_fetch());
    r.on(|s, _| s.open_folder(true));
    assert!(r.got.is_empty());
    r.on(|s, _| s.open_folder(false));
    assert!(
        matches!(r.file_words()[..], [F::OpenFolder(f)] if f.which == qrd_web_folder::Which::RECEIVED.into())
    );
    let mut r = locker(CAN_FETCH, false);
    assert!(r.s.may_files() && r.s.may_fetch());
    r.on(|s, _| s.open_folder(true));
    assert!(
        matches!(r.file_words()[..], [F::OpenFolder(f)] if f.which == qrd_web_folder::Which::TO_BROWSER.into())
    );
    r.send(file(F::Allowed(false)));
    assert_eq!((allowed(&r), r.s.may_files()), (Some(false), false));
    assert!(!r.s.may_fetch());
    r.send(file(F::Allowed(true)));
    assert!(r.s.may_files());
    // Without the right to operate it there are no files either.
    r.clear();
    r.send(misc(Mi::PermissionInfo(PermissionInfo {
        permission: permission_info::Permission::Keyboard.into(),
        enabled: false,
        ..Default::default()
    })));
    r.on(|s, now| s.ask_files(now));
    assert_eq!(r.grants(), [(vec![], "view_only")]);
    let mut r = locker(CAN_FILES, true);
    r.on(|s, now| s.ask_files(now));
    r.on(|s, _| s.open_folder(false));
    assert_eq!(r.grants(), [(vec![], "view_only")]);
    assert!(r.got.is_empty());
}

#[test]
fn a_token_is_asked_for() {
    let grant = |token: &[u8], error: &str| {
        file(F::Grant(QrdWebFileGrant {
            token: token.to_vec().into(),
            error: error.into(),
            ..Default::default()
        }))
    };
    for (answer, want) in [
        (grant(&[4; 32], ""), (vec![4; 32], "")),
        (grant(&[4; 32], "locked"), (vec![], "locked")),
        (grant(&[], "<b>no</b>"), (vec![], "failed")),
        (grant(&[], ""), (vec![], "failed")),
        (grant(&[4; 300], ""), (vec![], "failed")),
    ] {
        let mut r = locker(CAN_FILES, false);
        r.send(grant(&[9; 32], ""));
        assert!(r.grants().is_empty(), "not asked for");
        r.on(|s, now| s.ask_files(now));
        assert!(matches!(r.file_words()[..], [F::Ask(true)]));
        r.send(answer);
        r.send(grant(&[9; 32], ""));
        assert_eq!(r.grants(), [want]);
    }
    let mut r = locker(CAN_FILES, false);
    r.on(|s, now| s.ask_files(now));
    for _ in 0..32 {
        r.send(echo_of(0));
        r.tick(250);
    }
    assert_eq!(r.grants(), [(vec![], "lost")]);
}

#[test]
fn a_file_connection_logs_in_with_the_token_alone() {
    let mut r = Rig::file_login();
    let Some(M::LoginRequest(l)) = r.got.pop() else {
        panic!("no login")
    };
    assert_eq!(l.qrd_web_files().token[..], [1; 32]);
    assert!(!l.qrd_web_sig.is_empty() && l.password.is_empty());
    assert!(l.option.is_none() && l.qrd_caps == 0 && !l.video_ack_required);
    r.send(no_displays());
    // Nothing of a session with a screen gets out of it, or in.
    r.clear();
    r.on(|s, now| {
        s.key(now, down("KeyA"));
        s.text("a");
        s.mouse_move(0.5, 0.5);
        s.button(now, 0, true);
        s.paste_text(now, "text");
        s.set_quality(Quality::Best);
        s.set_view_only(true);
        s.lock_and_leave(now);
        s.ask_files(now);
        s.open_folder(true);
        s.password(now, "x");
        s.two_factor(now, "x");
        s.set_hidden(now, true);
    });
    assert!(r.got.is_empty(), "{:?}", r.got);
    r.clear();
    r.send(file(F::Grant(Default::default())));
    r.send(file(F::Allowed(true)));
    r.send(misc(Mi::Uac(true)));
    r.send(misc(Mi::QrdWebLock(QrdWebLock::new())));
    r.send(msg(M::Clipboard(Clipboard::new())));
    r.send(msg(M::MessageBox(MessageBox::new())));
    assert_eq!(r.acts, []);
    r.send(misc(Mi::CloseReason("nothing to do".into())));
    assert_eq!(r.closed(), Some("host_closed"));
}

#[test]
fn a_file_connection_never_asks_or_shows() {
    for e in [
        "Empty Password",
        "Wrong Password",
        "2FA Required",
        "No Password Access",
        "Browser login refused",
        "whatever",
    ] {
        let mut r = Rig::file_login();
        r.send(error(e));
        assert_eq!(r.closed(), Some("files_refused"), "{e}");
        assert_eq!(r.acts.len(), 1);
    }
    // An older device takes it for an ordinary session.
    let mut r = Rig::file_login();
    r.send(peer("Windows", vec![display(0, 1920, 1080)]));
    assert_eq!(r.closed(), Some("protocol"));
    let mut r = Rig::files();
    r.vp9(0, true);
    assert_eq!(r.closed(), Some("protocol"));
}

#[test]
fn a_file_goes_there_in_order_and_within_bounds() {
    let mut r = Rig::files();
    let size = 5 * BLOCK + 10;
    r.on(|s, now| s.upload(now, "照片 1.jpg", size));
    assert!(
        matches!(r.file_words()[..], [F::Offer(o)] if (o.id, &*o.name, o.size) == (1, "照片 1.jpg", size))
    );
    // A second one has to wait, and nothing goes out before the answer.
    r.on(|s, now| s.upload(now, "b", 1));
    r.quick(50, 0, 1 << 20);
    assert_eq!((r.file_words().len(), r.wants().len()), (1, 0));
    r.send(said(9, "", 1 << 20));
    assert!(r.wants().is_empty(), "about another file");
    // It allows two blocks and a bit.
    r.send(said(1, "", 2 * BLOCK + 5));
    assert_eq!(r.wants(), [(0, BLOCK)]);
    r.quick(50, 0, 1 << 20);
    assert_eq!(r.wants().len(), 1, "one at a time");
    let mut at = 0;
    for (offset, len) in [(0, BLOCK), (BLOCK, BLOCK), (2 * BLOCK, 5)] {
        r.clear();
        r.on(|s, now| s.file_data(now, vec![1; len as usize]));
        assert!(
            matches!(r.file_words()[..], [F::Data(d)] if (d.id, d.offset, d.data.len() as u64) == (1, offset, len))
        );
        at += len;
        assert!(matches!(r.got.last(), Some(M::TestDelay(t)) if t.time as u64 == at));
        r.quick(50, 0, 1 << 20);
    }
    assert!(r.wants().is_empty(), "no further than allowed");
    r.on(|s, now| s.file_data(now, vec![1; 10]));
    assert_eq!(r.file_words().len(), 1, "not asked for");
    // More credit; now it is the window that counts, then the socket.
    r.quick(50, 0, 2 * BLOCK);
    r.send(file(F::Credit(QrdWebFileCredit {
        id: 1,
        received: at,
        credit: 1 << 30,
        ..Default::default()
    })));
    r.clear();
    r.quick(50, 0, 2 * BLOCK);
    assert!(r.wants().is_empty());
    r.send(echo_of(BLOCK as i64));
    assert!(r.wants().is_empty(), "still two blocks and a bit");
    r.quick(50, 300_000, 4 * BLOCK);
    assert!(r.wants().is_empty(), "the socket is full");
    r.quick(50, 0, 4 * BLOCK);
    assert_eq!(r.wants(), [(at, BLOCK)]);
    while at < size {
        let (offset, len) = *r.wants().last().unwrap();
        assert_eq!(offset, at);
        r.clear();
        r.on(|s, now| s.file_data(now, vec![1; len as usize]));
        at += len;
        r.send(echo_of(at as i64));
    }
    assert_eq!((at, r.ended()), (size, None), "until the device has it");
    r.send(finished(1, "", "照片 1 (1).jpg"));
    let want = FileEvent::Over {
        error: "",
        name: "照片 1 (1).jpg".into(),
    };
    assert_eq!(r.events().last(), Some(&&want));
    // An empty one.
    r.clear();
    r.on(|s, now| s.upload(now, "empty", 0));
    r.send(said(2, "", 0));
    r.quick(50, 0, 1 << 20);
    assert!(r.wants().is_empty());
    r.send(finished(2, "", "empty"));
    assert_eq!(r.ended(), Some(""));
}

#[test]
fn a_file_that_does_not_get_there() {
    let begin = || {
        let mut r = Rig::files();
        r.on(|s, now| s.upload(now, "a", 100_000));
        r.send(said(1, "", 100_000));
        r.clear();
        r
    };
    let gone = |r: &Rig| matches!(r.file_words()[..], [F::Cancel(1)]);
    // Refused at once, for reasons with a word and without one.
    for (code, want) in [("no_space", "no_space"), ("<i>", "failed")] {
        let mut r = Rig::files();
        r.on(|s, now| s.upload(now, "a", 1));
        r.send(said(1, code, 0));
        assert_eq!(r.ended(), Some(want));
        // The next one goes on as if nothing had been.
        r.on(|s, now| s.upload(now, "b", 1));
        assert!(matches!(r.file_words()[..], [F::Offer(_), F::Offer(o)] if o.id == 2));
    }
    // Too large: not even offered.
    let mut r = Rig::files();
    r.on(|s, now| s.upload(now, "a", UPLOAD_MAX + 1));
    assert_eq!((r.ended(), r.got.len()), (Some("too_big"), 0));
    // It became shorter, or could not be read.
    let mut r = begin();
    r.on(|s, now| s.file_data(now, vec![0; 5]));
    assert!(gone(&r) && r.ended() == Some("changed"));
    // The device ends it: with the screen locked, or early without a reason.
    for (code, want) in [("locked", "locked"), ("", "failed")] {
        let mut r = begin();
        r.send(finished(1, code, "a"));
        assert_eq!(r.ended(), Some(want));
        // What the page had read by then goes nowhere.
        r.clear();
        r.on(|s, now| s.file_data(now, vec![0; BLOCK as usize]));
        assert!(r.got.is_empty());
    }
    // The user ends it; late words about it do not touch the next one.
    let mut r = begin();
    r.on(|s, now| s.cancel_file(now));
    assert!(gone(&r) && r.ended() == Some("cancelled"));
    r.on(|s, now| s.upload(now, "b", 1));
    r.clear();
    r.send(finished(1, "cancelled", ""));
    r.send(said(1, "", 1));
    assert_eq!(r.acts, []);
    r.on(|s, now| s.cancel_file(now));
    r.clear();
    r.on(|s, now| s.cancel_file(now));
    assert!(r.got.is_empty() && r.acts.is_empty());
}

#[test]
fn requests_for_files_are_not_too_many() {
    let mut r = Rig::files();
    let mut offers = 0;
    for i in 0..400u32 {
        r.on(|s, now| s.upload(now, "a", 0));
        r.quick(50, 0, 1 << 20);
        let id = r.file_words().iter().rev().find_map(|f| match f {
            F::Offer(o) => Some(o.id),
            _ => None,
        });
        if let Some(id) = id {
            offers += 1;
            assert!(
                offers <= 60 + i * 50 / 200,
                "the device would hang up: {offers} at {i}"
            );
            r.send(said(id, "", 0));
            r.send(finished(id, "", "a"));
        }
        r.clear();
    }
    assert!(offers > 120, "{offers}");
}

#[test]
fn a_file_is_fetched() {
    let mut r = Rig::files();
    r.on(|s, now| s.list_files(now));
    assert!(matches!(r.file_words()[..], [F::List(_)]));
    let entry = |key, name: &str| QrdWebFileEntry {
        key,
        name: name.into(),
        size: 5,
        ..Default::default()
    };
    r.clear();
    let mut all = vec![entry(7, "../../\u{202e}a\nb.txt"), entry(8, "C:\\x\\y.exe")];
    all.resize(300, entry(9, "z"));
    r.send(file(F::List(QrdWebFileList {
        entries: all,
        skipped: 3,
        error: "?".into(),
        ..Default::default()
    })));
    let [FileEvent::List {
        entries,
        skipped: 3,
        error: "failed",
    }] = r.events()[..]
    else {
        panic!("{:?}", r.acts)
    };
    assert_eq!(entries.len(), 200);
    assert_eq!(
        (entries[0].key, &*entries[0].name, &*entries[1].name),
        (7, "ab.txt", "y.exe")
    );
    r.clear();
    let size = 3 * BLOCK;
    r.quick(50, 0, 2 * BLOCK);
    r.on(|s, now| s.fetch(now, 7));
    assert!(matches!(r.file_words()[..], [F::Get(g)] if (g.id, g.key) == (1, 7)));
    r.clear();
    r.send(found(1, "x/ab.txt", size));
    let begin = FileEvent::Begin {
        name: "ab.txt".into(),
        size,
    };
    assert_eq!(r.events(), [&begin]);
    let allowed = |r: &Rig| match r.file_words()[..] {
        [F::Credit(c)] => (c.received, c.credit),
        _ => panic!("{:?}", r.got),
    };
    assert_eq!(allowed(&r), (0, 2 * BLOCK));
    r.clear();
    r.send(block(1, 0, BLOCK as usize));
    assert!(r.file_words().is_empty(), "not so soon");
    r.quick(250, 0, 2 * BLOCK);
    assert_eq!(allowed(&r), (BLOCK, size));
    r.send(block(1, BLOCK, BLOCK as usize));
    r.clear();
    r.send(block(1, 2 * BLOCK, BLOCK as usize));
    assert_eq!(allowed(&r), (size, size), "all of it is here");
    assert_eq!(r.ended(), None);
    r.send(finished(1, "", ""));
    assert_eq!(r.ended(), Some(""));
    // Without a last word it is over as well. An empty file.
    r.clear();
    r.on(|s, now| s.fetch(now, 8));
    r.send(found(2, "empty", 0));
    r.quick(2900, 0, BLOCK);
    assert_eq!(r.ended(), None);
    r.quick(100, 0, BLOCK);
    assert_eq!(r.ended(), Some(""));
}

#[test]
fn what_comes_has_to_fit() {
    let begin = |size| {
        let mut r = Rig::files();
        r.quick(50, 0, 2 * BLOCK);
        r.on(|s, now| s.fetch(now, 7));
        r.send(found(1, "a", size));
        r.clear();
        r
    };
    let refused = |mut r: Rig, m: Message, want| {
        r.send(m);
        assert!(matches!(r.file_words()[..], [F::Cancel(1)]));
        assert_eq!(r.ended(), Some(want));
        assert!(!r.events().iter().any(|e| matches!(e, FileEvent::Data(_))));
        r.send(block(1, 0, 5));
        assert_eq!(r.events().len(), 1);
    };
    let n = BLOCK as usize;
    refused(begin(5 * BLOCK), block(1, 5, 100), "failed");
    refused(begin(5 * BLOCK), block(1, 0, 0), "failed");
    refused(begin(5 * BLOCK), block(1, 0, n + 1), "failed");
    refused(begin(100), block(1, 0, 101), "failed");
    // Twice the same, and further than allowed.
    let mut r = begin(5 * BLOCK);
    r.send(block(1, 0, n));
    r.clear();
    refused(r, block(1, 0, n), "failed");
    let mut r = begin(5 * BLOCK);
    r.send(block(1, 0, n));
    r.send(block(1, BLOCK, n));
    r.clear();
    refused(r, block(1, 2 * BLOCK, n), "failed");
    // Before it was announced.
    let mut r = Rig::files();
    r.on(|s, now| s.fetch(now, 7));
    r.clear();
    refused(r, block(1, 0, 5), "failed");
    // Too large for a phone.
    let mut r = Rig::files();
    r.on(|s, now| s.fetch(now, 7));
    r.clear();
    refused(r, found(1, "a", FETCH_MAX + 1), "too_big");
    // Ends early.
    let mut r = begin(100);
    r.send(block(1, 0, 50));
    r.send(finished(1, "", ""));
    assert_eq!(r.ended(), Some("failed"));
}

#[test]
fn a_file_connection_stays_awake_and_ends_when_it_is_dead() {
    let mut r = Rig::files();
    for _ in 0..13 {
        r.tick(250);
    }
    assert!(matches!(r.got[..], [M::TestDelay(_)]), "{:?}", r.got);
    while r.closed().is_none() {
        r.tick(250);
    }
    assert_eq!(r.closed(), Some("timeout"));
    // With files on their way the other session measures more often.
    let pings = |on| {
        let mut r = Rig::active();
        r.s.set_moving(on);
        for _ in 0..24 {
            r.tick(250);
        }
        let is = |m: &&M| matches!(m, M::TestDelay(_));
        r.got.iter().filter(is).count()
    };
    assert_eq!((pings(false), pings(true)), (2, 6));
}
