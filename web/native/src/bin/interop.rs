//! `qrd-e2e` (pure Rust) against the product's own `hbb_common::tcp::Encrypt` and libsodium, both
//! ways, and the maker of ../vectors/e2e-v2.json (doc 63 §3.13). `interop --write` writes the file,
//! without it the file is compared. The key table is compared with the native client's as well.

use hbb_common::{
    bytes::BytesMut,
    message_proto::{IdPk as HIdPk, PublicKey as HPublicKey},
    protobuf::Message as _,
    qrd_web_ticket::{login_text, sign_ticket, verify_login, WebTicket},
    tcp::Encrypt,
};
use qrd_e2e as e2e;
use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};
use serde_json::{json, Value};
use sodiumoxide::crypto::{box_, hash::sha256, secretbox, sign};

const N: usize = 1000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn bytes(r: &mut StdRng, n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    r.fill_bytes(&mut v);
    v
}
fn a32(r: &mut StdRng) -> [u8; 32] {
    bytes(r, 32).try_into().unwrap()
}
/// The product's receive side. `None` = refused.
fn hopen(e: &mut Encrypt, c: &[u8]) -> Option<Vec<u8>> {
    let mut b = BytesMut::from(c);
    e.dec(&mut b).ok().map(|_| b.to_vec())
}
/// The pure Rust receive side in the same terms (a keep-alive gives an empty frame).
fn popen(e: &mut e2e::Session, c: &[u8]) -> Option<Vec<u8>> {
    e.open(c).ok().map(Option::unwrap_or_default)
}

/// Frame sizes: keep the short ones frequent, some around 64 KiB blocks, a few of 1 MiB.
fn size(r: &mut StdRng, i: usize) -> usize {
    match i % 10 {
        0 => 0,
        1..=4 => r.gen_range(1..80),
        5..=8 => r.gen_range(80..70_000),
        _ if i % 200 == 9 => 1 << 20,
        _ => r.gen_range(1000..4096),
    }
}

struct Pair {
    pure: e2e::Session,
    sodium: Encrypt,
}
/// Both checks in a row, as the page makes them.
fn controller(
    r: &mut StdRng,
    server: &[u8; 32],
    id: &str,
    relay: &[u8],
    sid: &[u8],
) -> Result<(qrd_proto::message::PublicKey, e2e::Session), e2e::Error> {
    let device = e2e::device_key(server, id, relay)?;
    e2e::controller(r, &device, id, sid)
}
fn sign_combined(seed: &[u8; 32], m: &[u8]) -> Vec<u8> {
    [&e2e::sign_detached(seed, m)[..], m].concat()
}
/// Same handshake bytes to both implementations.
fn pair(k: [u8; 32], t: &[&[u8]], pure_is_controller: bool) -> Pair {
    Pair {
        pure: e2e::Session::new(&k, t, pure_is_controller),
        sodium: Encrypt::new_v2(secretbox::Key(k), t, !pure_is_controller).unwrap(),
    }
}

/// What the device sends (client/src/server.rs) and what the ID server signs.
fn device(
    id: &str,
    enc: u32,
    ssk: &sign::SecretKey,
    r: &mut StdRng,
) -> (Vec<u8>, Vec<u8>, box_::SecretKey) {
    let (dpk, dsk) = sign::keypair_from_seed(&sign::Seed(a32(r)));
    let sk = box_::SecretKey(a32(r));
    let relay = HIdPk {
        id: id.into(),
        pk: dpk.0.to_vec().into(),
        ..Default::default()
    };
    let sid = HIdPk {
        id: id.into(),
        pk: sk.public_key().0.to_vec().into(),
        qrd_enc: enc,
        ..Default::default()
    };
    (
        sign::sign(&relay.write_to_bytes().unwrap(), ssk),
        sign::sign(&sid.write_to_bytes().unwrap(), &dsk),
        sk,
    )
}
/// client/src/common.rs `qrd_accept_session_key`.
fn accept(signed_id: &[u8], m: &HPublicKey, sk: &box_::SecretKey) -> Option<Encrypt> {
    let k = Encrypt::decode(&m.symmetric_value, &m.asymmetric_value, sk).ok()?;
    (m.qrd_enc >= 2).then(|| {
        Encrypt::new_v2(
            k,
            &[signed_id, &m.asymmetric_value, &m.symmetric_value],
            false,
        )
        .unwrap()
    })
}

fn main() {
    sodiumoxide::init().unwrap();
    let seed: u64 = rand::random();
    println!("random seed {seed}");
    let r = &mut StdRng::seed_from_u64(seed);

    // 1. Frames, each way, both roles, new keys every 10 frames.
    let (mut p2s, mut s2p, mut vol) = (0, 0, 0usize);
    while p2s < N {
        let (k, t1, t2, t3) = (a32(r), bytes(r, 120), bytes(r, 32), bytes(r, 48));
        let mut p = pair(k, &[&t1, &t2, &t3], r.gen());
        for i in p2s..p2s + 10 {
            let n = size(r, i);
            let m = bytes(r, n);
            vol += 2 * n;
            let c = p.pure.seal(&m);
            assert_eq!(c.len(), n + 16);
            assert_eq!(hopen(&mut p.sodium, &c).unwrap(), m);
            let c = p.sodium.enc(&m);
            assert_eq!(popen(&mut p.pure, &c).unwrap(), m);
            s2p += 1;
        }
        p2s += 10;
    }
    println!(
        "frames: pure->libsodium {p2s}, libsodium->pure {s2p}, {} MiB: all equal",
        vol >> 20
    );

    // 2. Whole handshakes both ways.
    let (spk, ssk) = sign::keypair_from_seed(&sign::Seed(a32(r)));
    for i in 0..N {
        let id = format!("{}", 100_000_000 + i);
        let (relay, sid, sk) = device(&id, 2, &ssk, r);
        let (m, mut c) = controller(r, &spk.0, &id, &relay, &sid).unwrap();
        // Over the wire: our generated type, their parser.
        let wire = qrd_proto::protobuf::Message::write_to_bytes(&m).unwrap();
        let hm = HPublicKey::parse_from_bytes(&wire).unwrap();
        let mut s = accept(&sid, &hm, &sk).unwrap();
        assert_eq!(hopen(&mut s, &c.seal(b"up")).unwrap(), b"up");
        assert_eq!(popen(&mut c, &s.enc(b"down")).unwrap(), b"down");
        // libsodium controller, pure Rust device.
        let (epk, esk) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let sym = box_::seal(&key.0, &box_::Nonce([0; 24]), &sk.public_key(), &esk);
        let mut c = Encrypt::new_v2(key, &[&sid, &epk.0, &sym], true).unwrap();
        let m = qrd_proto::message::PublicKey {
            asymmetric_value: epk.0.to_vec().into(),
            symmetric_value: sym.into(),
            qrd_enc: 2,
            ..Default::default()
        };
        let mut s = e2e::controlled(&sk.0, &sid, &m).unwrap();
        assert_eq!(popen(&mut s, &c.enc(b"up")).unwrap(), b"up");
        assert_eq!(hopen(&mut c, &s.seal(b"down")).unwrap(), b"down");
    }
    println!("handshakes: pure controller {N}, libsodium controller {N}: all open");

    // 3. Handshakes that must fail.
    let (relay, sid, _) = device("123456789", 2, &ssk, r);
    let (_, sid1, _) = device("123456789", 0, &ssk, r);
    let (relay_b, _, _) = device("987654321", 2, &ssk, r);
    let other_key = a32(r);
    let bad = [
        (
            "empty relay pk",
            controller(r, &spk.0, "123456789", &[], &sid).err(),
        ),
        (
            "other server key",
            controller(r, &other_key, "123456789", &relay, &sid).err(),
        ),
        (
            "other device id",
            controller(r, &spk.0, "123456780", &relay, &sid).err(),
        ),
        (
            "other device's relay pk",
            controller(r, &spk.0, "987654321", &relay_b, &sid).err(),
        ),
        (
            "signed_id by another device",
            controller(r, &spk.0, "123456789", &relay, &sid1).err(),
        ),
    ];
    for (what, e) in &bad {
        println!("handshake refused, {what}: {:?}", e.expect(what));
    }
    for i in 0..sid.len() {
        let mut b = sid.clone();
        b[i] ^= 1 << (i % 8);
        assert!(
            controller(r, &spk.0, "123456789", &relay, &b).is_err(),
            "byte {i}"
        );
    }
    // A device that offers only v1.
    let (dpk, dsk) = sign::keypair_from_seed(&sign::Seed(a32(r)));
    let relay = sign::sign(
        &HIdPk {
            id: "5".into(),
            pk: dpk.0.to_vec().into(),
            ..Default::default()
        }
        .write_to_bytes()
        .unwrap(),
        &ssk,
    );
    let old = sign::sign(
        &HIdPk {
            id: "5".into(),
            pk: a32(r).to_vec().into(),
            ..Default::default()
        }
        .write_to_bytes()
        .unwrap(),
        &dsk,
    );
    assert_eq!(
        controller(r, &spk.0, "5", &relay, &old).err(),
        Some(e2e::Error::OldVersion)
    );
    println!(
        "handshake refused: every byte of signed_id flipped ({}); v1-only device: OldVersion",
        sid.len()
    );

    // 4. Frames that must fail, and that both ends agree about it.
    let mk = |role: bool| pair([7; 32], &[b"signed id", &[1; 32], &[2; 48]], role);
    let mut agree = 0;
    // `feed`: frames for the receiver, given 6 good ones; expected results.
    let cases: Vec<(&str, Box<dyn Fn(&[Vec<u8>]) -> Vec<Vec<u8>>>, Vec<bool>)> = vec![
        ("in order", Box::new(|g| g.to_vec()), vec![true; 6]),
        (
            "empty frames between",
            Box::new(|g| vec![vec![], g[0].clone(), vec![], vec![], g[1].clone()]),
            vec![true; 5],
        ),
        (
            "replay",
            Box::new(|g| vec![g[0].clone(), g[0].clone()]),
            vec![true, false],
        ),
        (
            "swapped",
            Box::new(|g| vec![g[1].clone(), g[0].clone()]),
            vec![false],
        ),
        (
            "one missing",
            Box::new(|g| vec![g[0].clone(), g[2].clone()]),
            vec![true, false],
        ),
        (
            "truncated",
            Box::new(|g| vec![g[0][..g[0].len() - 1].to_vec()]),
            vec![false],
        ),
        (
            "one byte more",
            Box::new(|g| vec![[&g[0][..], &[0]].concat()]),
            vec![false],
        ),
        (
            "two frames joined",
            Box::new(|g| vec![[&g[0][..], &g[1][..]].concat()]),
            vec![false],
        ),
    ];
    for role in [true, false] {
        for (what, f, want) in &cases {
            for pure_receives in [true, false] {
                let mut p = mk(role);
                let good: Vec<_> = (0..6u8)
                    .map(|i| {
                        if pure_receives {
                            p.sodium.enc(&[i; 33])
                        } else {
                            p.pure.seal(&[i; 33])
                        }
                    })
                    .collect();
                let feed = f(&good);
                for (i, w) in want.iter().enumerate() {
                    let ok = if pure_receives {
                        popen(&mut p.pure, &feed[i]).is_some()
                    } else {
                        hopen(&mut p.sodium, &feed[i]).is_some()
                    };
                    assert_eq!(ok, *w, "{what} frame {i} pure_receives={pure_receives}");
                    agree += 1;
                }
            }
        }
        // Not zeros: one zero byte is a tunnel's sign of life for the desktop (`Sign::Byte`).
        for n in 1..16 {
            assert!(popen(&mut mk(role).pure, &vec![9; n]).is_none());
            assert!(hopen(&mut mk(role).sodium, &vec![9; n]).is_none());
            agree += 2;
        }
        // Own frame sent back.
        let mut p = mk(role);
        let c = p.pure.seal(b"x");
        assert!(popen(&mut p.pure, &c).is_none());
        // Every single-bit change of a 33+16 byte frame, both receivers.
        for bit in 0..49 * 8 {
            let mut p = mk(role);
            let mut c = p.sodium.enc(&[9; 33]);
            c[bit / 8] ^= 1 << (bit % 8);
            assert!(popen(&mut p.pure, &c).is_none());
            let mut c = p.pure.seal(&[9; 33]);
            c[bit / 8] ^= 1 << (bit % 8);
            assert!(hopen(&mut p.sodium, &c).is_none());
            agree += 2;
        }
        // After a bad frame nothing is accepted any more, not even the next good frame.
        let mut p = mk(role);
        let g: Vec<_> = (0..3).map(|_| p.sodium.enc(b"y")).collect();
        assert!(
            popen(&mut p.pure, &g[1]).is_none()
                && popen(&mut p.pure, &g[1]).is_none()
                && popen(&mut p.pure, &[]).is_none()
        );
    }
    println!("bad frames: {agree} checks, both implementations agree");

    // 5. Signatures and hashes; weak public keys.
    for i in 0..N {
        let s = a32(r);
        let (pk, sk) = sign::keypair_from_seed(&sign::Seed(s));
        let m = bytes(r, i % 300);
        let sig = sign::sign_detached(&m, &sk).to_bytes();
        assert_eq!(e2e::sign_detached(&s, &m), sig);
        assert!(e2e::verify_combined(&sign::sign(&m, &sk), &pk.0).is_ok());
        assert!(sign::verify(&sign_combined(&s, &m), &pk).is_ok());
        let mut b = sign::sign(&m, &sk);
        let at = r.gen_range(0..b.len());
        b[at] ^= 0x10;
        assert!(e2e::verify_combined(&b, &pk.0).is_err() && sign::verify(&b, &pk).is_err());
        let salt = String::from_utf8_lossy(&m).into_owned();
        let want = sha256::hash(
            &[
                &sha256::hash(format!("pw{salt}").as_bytes()).0[..],
                b"abcdef",
            ]
            .concat(),
        );
        assert_eq!(e2e::password_proof("pw", &salt, "abcdef"), want.0);
    }
    let mut weak = 0;
    for first in [0u8, 1] {
        let mut pk = [0u8; 32];
        pk[0] = first;
        // R = identity, S = 0: accepted by a check without the small-order test.
        let mut signed = vec![0u8; 64];
        signed[0] = 1;
        signed.extend_from_slice(b"m");
        assert!(e2e::verify_combined(&signed, &pk).is_err());
        assert!(sign::verify(&signed, &sign::PublicKey(pk)).is_err());
        weak += 1;
    }
    println!("signatures {N}, password proofs {N}: equal; weak keys refused by both ({weak})");

    let v = vectors();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/e2e-v2.json");
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    if std::env::args().any(|a| a == "--write") {
        std::fs::write(path, &text).unwrap();
        println!("wrote {path}");
    } else {
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            text,
            "the vector file is out of date"
        );
        println!("vector file matches");
    }
    keys();
    println!("ALL OK");
}

/// Everything from fixed seeds, made with libsodium and the product's `Encrypt`; test keys only.
fn vectors() -> Value {
    let id = "123456789";
    let (server_seed, device_seed, page_seed) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
    let (spk, ssk) = sign::keypair_from_seed(&sign::Seed(server_seed));
    let (dpk, dsk) = sign::keypair_from_seed(&sign::Seed(device_seed));
    let (ppk, psk) = sign::keypair_from_seed(&sign::Seed(page_seed));
    let dev = box_::SecretKey([0x44; 32]);
    let eph = box_::SecretKey([0x55; 32]);
    let k = [0x66u8; 32];
    let relay = sign::sign(
        &HIdPk {
            id: id.into(),
            pk: dpk.0.to_vec().into(),
            ..Default::default()
        }
        .write_to_bytes()
        .unwrap(),
        &ssk,
    );
    let sid = sign::sign(
        &HIdPk {
            id: id.into(),
            pk: dev.public_key().0.to_vec().into(),
            qrd_enc: 2,
            ..Default::default()
        }
        .write_to_bytes()
        .unwrap(),
        &dsk,
    );
    let sid_v1 = sign::sign(
        &HIdPk {
            id: id.into(),
            pk: dev.public_key().0.to_vec().into(),
            ..Default::default()
        }
        .write_to_bytes()
        .unwrap(),
        &dsk,
    );
    let sym = box_::seal(&k, &box_::Nonce([0; 24]), &dev.public_key(), &eph);
    let asym = eph.public_key().0;
    let t: [&[u8]; 3] = [&sid, &asym, &sym];
    let mut st = sodiumoxide::crypto::generichash::State::new(Some(32), None).unwrap();
    t.iter().for_each(|p| st.update(p).unwrap());
    let fp: [u8; 32] = st.finalize().unwrap().as_ref().try_into().unwrap();
    // The pure side must give the same bytes for the same inputs.
    let (m, ps) = e2e::controller_with(&k, &eph.0, &dev.public_key().0, &sid).unwrap();
    assert_eq!(
        (&m.asymmetric_value[..], &m.symmetric_value[..]),
        (&asym[..], &sym[..])
    );
    assert_eq!(ps.transcript(), &fp);
    let mut c = Encrypt::new_v2(secretbox::Key(k), &t, true).unwrap();
    let mut s = Encrypt::new_v2(secretbox::Key(k), &t, false).unwrap();
    let plains: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        b"hi".to_vec(),
        (0..=255).collect(),
        vec![0xAB; 1000],
        (0..70_000u32).map(|i| (i % 251) as u8).collect(),
    ];
    // Long frames as SHA-256 of the ciphertext, to keep the file readable.
    let frames = |e: &mut Encrypt| -> Vec<Value> {
        plains.iter().enumerate().map(|(i, p)| {
            let ct = e.enc(p);
            let mut o = json!({"counter": i + 1, "plain_len": p.len(), "sha256": hex(&sha256::hash(&ct).0)});
            if p.len() <= 1000 { o["plain"] = json!(hex(p)); o["frame"] = json!(hex(&ct)); }
            else { o["plain_rule"] = json!("byte i = i mod 251"); }
            o
        }).collect()
    };
    let (up, down) = (frames(&mut c), frames(&mut s));
    let fresh = |ctl| Encrypt::new_v2(secretbox::Key(k), &t, ctl).unwrap();
    let mut s2 = fresh(false);
    let (d1, d2, d3) = (s2.enc(b"one"), s2.enc(b"two"), s2.enc(b"three"));
    let flip = |v: &[u8], i: usize| {
        let mut v = v.to_vec();
        v[i] ^= 1;
        v
    };
    let own = fresh(true).enc(b"one");
    let refuse = json!([
        {"why": "tampered tag", "frames": [hex(&flip(&d1, 0))], "ok": [false]},
        {"why": "tampered body", "frames": [hex(&flip(&d1, 18))], "ok": [false]},
        {"why": "replayed", "frames": [hex(&d1), hex(&d1)], "ok": [true, false]},
        {"why": "out of order", "frames": [hex(&d2), hex(&d1)], "ok": [false, false]},
        {"why": "one missing", "frames": [hex(&d1), hex(&d3)], "ok": [true, false]},
        {"why": "own direction", "frames": [hex(&own)], "ok": [false]},
        {"why": "1 byte", "frames": ["00"], "ok": [false]},
        {"why": "15 bytes", "frames": ["000000000000000000000000000000"], "ok": [false]},
        {"why": "keep-alives are not counted", "frames": ["", hex(&d1), "", hex(&d2)], "ok": [true, true, true, true]},
    ]);
    // The ticket by the product's own code; the page only signs for it.
    let tk = WebTicket {
        target: id.into(),
        session: "s0-session".into(),
        account: "测试用户".into(),
        page_pk: ppk.0,
        nonce: [0x77; 16],
        ip: "203.0.113.7".parse().unwrap(),
        exp: 1_800_000_120,
    };
    let ticket = sign_ticket(&ssk, &tk).unwrap();
    let page = e2e::PageKey::from_seed(page_seed);
    let sig = page.sign_login(id, "abcdef", &fp, &tk.nonce).unwrap();
    verify_login(&tk, "abcdef", &fp, &sig).unwrap();
    assert!(verify_login(&tk, "abcdeg", &fp, &sig).is_err());
    assert_eq!(
        sig,
        sign::sign_detached(
            login_text(id, "abcdef", &fp, &tk.nonce).unwrap().as_bytes(),
            &psk
        )
        .to_bytes()
    );
    let cursor: Vec<u8> = (0..32 * 32 * 4u32).map(|i| (i / 64 % 256) as u8).collect();
    json!({
        "about": "QRDesk session encryption v2 (doc 44) and web ticket (design 63 §3.6). Made with libsodium from fixed test keys by web/native. All values hex unless noted.",
        "handshake": {
            "id": id, "server_seed": hex(&server_seed), "server_pk": hex(&spk.0), "device_seed": hex(&device_seed), "device_pk": hex(&dpk.0),
            "device_box_sk": hex(&dev.0), "device_box_pk": hex(&dev.public_key().0),
            "relay_pk": hex(&relay), "signed_id": hex(&sid), "signed_id_v1_only": hex(&sid_v1),
            "controller_eph_sk": hex(&eph.0), "session_key": hex(&k), "asymmetric_value": hex(&asym), "symmetric_value": hex(&sym), "transcript": hex(&fp),
        },
        "c2s": up, "s2c": down, "controller_receives": refuse,
        "password": {"password": "Pa55-测试", "salt": "salt01", "challenge": "abcdef", "proof": hex(&e2e::password_proof("Pa55-测试", "salt01", "abcdef"))},
        "ticket": {"target": tk.target, "session": tk.session, "account": tk.account, "page_seed": hex(&page_seed), "page_pk": hex(&ppk.0), "nonce": hex(&tk.nonce),
            "ip": tk.ip.to_string(), "exp": tk.exp, "body": tk.body(), "wire": hex(&ticket), "challenge": "abcdef", "login_text": e2e::login_text(id, "abcdef", &fp, &tk.nonce).unwrap(), "login_sig": hex(&sig)},
        "cursor_zstd": {"width": 32, "height": 32, "zstd": hex(&zstd::encode_all(&cursor[..], 3).unwrap()), "rgba_sha256": hex(&sha256::hash(&cursor).0)},
    })
}

/// The page's key table against the tables the native client uses for the same purpose.
fn keys() {
    use qrd_keymap::{position, Platform};
    use rdev::{linux_keycode_from_key, macos_keycode_from_key, win_scancode_from_key, Key};
    let same = [
        ("AltLeft", Key::Alt),
        ("AltRight", Key::AltGr),
        ("Backspace", Key::Backspace),
        ("CapsLock", Key::CapsLock),
        ("ControlLeft", Key::ControlLeft),
        ("ControlRight", Key::ControlRight),
        ("Delete", Key::Delete),
        ("ArrowDown", Key::DownArrow),
        ("ArrowUp", Key::UpArrow),
        ("ArrowLeft", Key::LeftArrow),
        ("ArrowRight", Key::RightArrow),
        ("End", Key::End),
        ("Home", Key::Home),
        ("Escape", Key::Escape),
        ("F1", Key::F1),
        ("F5", Key::F5),
        ("F10", Key::F10),
        ("F11", Key::F11),
        ("F12", Key::F12),
        ("MetaLeft", Key::MetaLeft),
        ("MetaRight", Key::MetaRight),
        ("PageDown", Key::PageDown),
        ("PageUp", Key::PageUp),
        ("Enter", Key::Return),
        ("ShiftLeft", Key::ShiftLeft),
        ("ShiftRight", Key::ShiftRight),
        ("Space", Key::Space),
        ("Tab", Key::Tab),
        ("Insert", Key::Insert),
        ("NumLock", Key::NumLock),
        ("Backquote", Key::BackQuote),
        ("Digit1", Key::Num1),
        ("Digit2", Key::Num2),
        ("Digit3", Key::Num3),
        ("Digit4", Key::Num4),
        ("Digit5", Key::Num5),
        ("Digit6", Key::Num6),
        ("Digit7", Key::Num7),
        ("Digit8", Key::Num8),
        ("Digit9", Key::Num9),
        ("Digit0", Key::Num0),
        ("Minus", Key::Minus),
        ("Equal", Key::Equal),
        ("KeyA", Key::KeyA),
        ("KeyB", Key::KeyB),
        ("KeyC", Key::KeyC),
        ("KeyD", Key::KeyD),
        ("KeyE", Key::KeyE),
        ("KeyF", Key::KeyF),
        ("KeyG", Key::KeyG),
        ("KeyH", Key::KeyH),
        ("KeyI", Key::KeyI),
        ("KeyJ", Key::KeyJ),
        ("KeyK", Key::KeyK),
        ("KeyL", Key::KeyL),
        ("KeyM", Key::KeyM),
        ("KeyN", Key::KeyN),
        ("KeyO", Key::KeyO),
        ("KeyP", Key::KeyP),
        ("KeyQ", Key::KeyQ),
        ("KeyR", Key::KeyR),
        ("KeyS", Key::KeyS),
        ("KeyT", Key::KeyT),
        ("KeyU", Key::KeyU),
        ("KeyV", Key::KeyV),
        ("KeyW", Key::KeyW),
        ("KeyX", Key::KeyX),
        ("KeyY", Key::KeyY),
        ("KeyZ", Key::KeyZ),
        ("BracketLeft", Key::LeftBracket),
        ("BracketRight", Key::RightBracket),
        ("Semicolon", Key::SemiColon),
        ("Quote", Key::Quote),
        ("Backslash", Key::BackSlash),
        ("IntlBackslash", Key::IntlBackslash),
        ("Comma", Key::Comma),
        ("Period", Key::Dot),
        ("Slash", Key::Slash),
        ("NumpadEnter", Key::KpReturn),
        ("NumpadSubtract", Key::KpMinus),
        ("NumpadAdd", Key::KpPlus),
        ("NumpadMultiply", Key::KpMultiply),
        ("NumpadDivide", Key::KpDivide),
        ("NumpadDecimal", Key::KpDecimal),
        ("Numpad0", Key::Kp0),
        ("Numpad1", Key::Kp1),
        ("Numpad2", Key::Kp2),
        ("Numpad3", Key::Kp3),
        ("Numpad4", Key::Kp4),
        ("Numpad5", Key::Kp5),
        ("Numpad6", Key::Kp6),
        ("Numpad7", Key::Kp7),
        ("Numpad8", Key::Kp8),
        ("Numpad9", Key::Kp9),
    ];
    for (code, key) in same {
        assert_eq!(
            position(code, Platform::Windows),
            win_scancode_from_key(key),
            "{code}, Windows"
        );
        assert_eq!(
            position(code, Platform::Mac),
            macos_keycode_from_key(key).map(u32::from),
            "{code}, Mac"
        );
        assert_eq!(
            position(code, Platform::Linux),
            linux_keycode_from_key(key),
            "{code}, Linux"
        );
    }
    println!("key table: {} keys on three systems equal", same.len());
}
