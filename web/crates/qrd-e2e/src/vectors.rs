//! Runs the fixed vectors of `web/vectors/e2e-v2.json`, natively and in the browser's form, with
//! the same code. Returns a digest of everything computed, so the two runs can be compared.

use crate::*;
use serde_json::Value;

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn a32(v: &Value) -> [u8; 32] {
    unhex(v).try_into().expect("32 bytes")
}

/// Everything computed goes into the digest.
struct Seen(Sha256);

impl Seen {
    fn same(&mut self, what: &str, got: &[u8], want: &Value) {
        assert_eq!(got, unhex(want), "{what}");
        sha2::Digest::update(&mut self.0, (got.len() as u32).to_le_bytes());
        sha2::Digest::update(&mut self.0, got);
    }
}

/// Panics on the first difference.
pub fn run(json: &str) -> String {
    let v: Value = serde_json::from_str(json).expect("json");
    let mut seen = Seen(Sha256::new());
    let h = &v["handshake"];
    let id = h["id"].as_str().expect("id");
    let signed_id = unhex(&h["signed_id"]);
    let device = device_key(&a32(&h["server_pk"]), id, &unhex(&h["relay_pk"])).expect("relay_pk");
    seen.same("device key", &device, &h["device_pk"]);
    let (theirs, enc) = id_pk(&signed_id, &device, id).expect("signed_id");
    seen.same("session key of the device", &theirs, &h["device_box_pk"]);
    assert_eq!(enc, VERSION);
    let make = || {
        controller_with(
            &a32(&h["session_key"]),
            &a32(&h["controller_eph_sk"]),
            &theirs,
            &signed_id,
        )
        .expect("handshake")
    };
    let (m, mut up) = make();
    seen.same(
        "asymmetric",
        &m.asymmetric_value[..],
        &h["asymmetric_value"],
    );
    seen.same("symmetric", &m.symmetric_value[..], &h["symmetric_value"]);
    seen.same("transcript", up.transcript(), &h["transcript"]);
    let mut down = controlled(&a32(&h["device_box_sk"]), &signed_id, &m).expect("device side");
    for (way, end) in [("c2s", &mut up), ("s2c", &mut down)] {
        for f in v[way].as_array().expect("frames") {
            let n = f["plain_len"].as_u64().expect("length") as usize;
            let plain: Vec<u8> = if f["plain"].is_string() {
                unhex(&f["plain"])
            } else {
                (0..n).map(|i| (i % 251) as u8).collect()
            };
            let c = end.seal(&plain);
            seen.same(way, &Sha256::digest(&c), &f["sha256"]);
        }
    }
    for case in v["controller_receives"].as_array().expect("cases") {
        let (_, mut s) = make();
        let frames = case["frames"].as_array().expect("frames");
        let ok = case["ok"].as_array().expect("results");
        for (f, ok) in frames.iter().zip(ok) {
            let got = s.open(&unhex(f)).is_ok();
            assert_eq!(Some(got), ok.as_bool(), "{}", case["why"]);
            sha2::Digest::update(&mut seen.0, [u8::from(got)]);
        }
    }
    let rng = &mut rand_core::OsRng;
    let old = controller(rng, &device, id, &unhex(&h["signed_id_v1_only"]));
    assert_eq!(old.err(), Some(Error::OldVersion));
    let other = controller(rng, &device, "987654321", &signed_id);
    assert_eq!(other.err(), Some(Error::WrongId));
    let p = &v["password"];
    let word = |k: &str| p[k].as_str().expect("text");
    let proof = password_proof(word("password"), word("salt"), word("challenge"));
    seen.same("password proof", &proof, &p["proof"]);
    let t = &v["ticket"];
    let key = PageKey::from_seed(a32(&t["page_seed"]));
    seen.same("page key", &key.public(), &t["page_pk"]);
    let sig = key.sign_login(
        id,
        t["challenge"].as_str().expect("challenge"),
        &a32(&h["transcript"]),
        &unhex(&t["nonce"]).try_into().expect("nonce"),
    );
    seen.same("login signature", &sig.expect("signature"), &t["login_sig"]);
    seen.0
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
