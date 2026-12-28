//! legacy 1.8: account credentials on the client.
//!
//! * Encrypted login: the login request is sealed to the server key, the answer is sealed back
//!   to a one-shot reply key. Rust-side copies of the password are zeroized. Not
//!   wipeable: the Dart string, the FFI transfer buffer, and serde_json's internal
//!   scratch while parsing escaped strings.
//! * Split signalling credential: signalling is not encrypted, so it carries only one-time proofs
//!   of the separate `rdv_token`; never that token itself, never the API bearer
//!   ([`rdv_credential`]).
//!
//! Compiled on every platform (unlike qrd_api.rs), since iOS logs in too.
//!
//! 客户端的账号凭据。
//!
//! * 加密登录：登录请求用服务器公钥封装，应答再封装给一次性的应答密钥，因此能改动 HTTPS 内容的
//!   人既读不到密码，也伪造不出登录成功。Rust 一侧的密码副本都会抹掉；Dart 字符串、FFI 传输缓冲
//!   和 serde_json 解析时的内部缓冲无法抹除。
//! * 独立的信令凭据：信令不加密，所以只携带由单独的 `rdv_token` 算出的一次性证明，绝不携带这个令牌
//!   本身，也绝不携带 API 令牌（见 [`rdv_credential`]）。
//!
//! 没有配置服务器公钥时登录直接失败，绝不改用未封装的方式。
//!
//! 与 qrd_api.rs 不同，本文件在所有平台上编译，因为 iOS 也要登录。

use hbb_common::{
    bail,
    config::{Config, LocalConfig},
    log, sealed,
    sodiumoxide::crypto::box_,
    ResultType,
};
use serde_json::{json, Map, Value};
use std::time::Duration;
use zeroize::Zeroize;

/// LocalConfig key of the signalling (rendezvous) token from login.
pub const OPT_RDV_TOKEN: &str = "qrd-rdv-token";
/// LocalConfig key of the HTTP API access token.
pub const OPT_ACCESS_TOKEN: &str = "access_token";

/// Split signalling credential, step 2: "p1" when the server takes one-time proofs (login answer
/// `rdv_proof`, or caps feature `p1` seen by qrd_api); "p2" (1.0 b35) when
/// it also takes proofs that name this device (caps feature `p2`). Only written, for older
/// versions of the program that read it: see `OPT_RDV_CAPS`.
pub const OPT_RDV_PROOF: &str = "qrd-rdv-proof";
/// The proof formats the configured server takes, from its signed caps
/// ("p1", "p1,p2", or "none"), recorded by `qrd_api` whenever caps arrive.
/// The format to send is worked out from this at send time
/// (`proof_mode_for`), not stored: `OPT_RDV_PROOF` is written at login
/// from the login answer (which only knows "p1"), so a controller that signed
/// in again kept sending p1 proofs -- which do not name it, so a server with
/// QRD_RDV_P1=N refused same-account and asked for the password -- until the
/// cached caps expired (b50 fix).
///
/// 服务器接受的证明格式，来自其签名的能力列表（"p1"、"p1,p2" 或 "none"）。发送时才据此决定用哪
/// 种格式（`proof_mode_for`），不保存结论：登录应答只知道 "p1"，若照存，重新登录后会一直
/// 发不含本设备名的 p1，同账号就会被要求输入密码。
pub const OPT_RDV_CAPS: &str = "qrd-rdv-caps";
/// ListPeers proofs name this target.
pub const LIST_TARGET: &str = "*list";

/// Split signalling credential: the credential PunchHole / RequestRelay / ListPeers carry for `target`
/// (the device asked for, or `LIST_TARGET`): a fresh one-time proof bound to
/// `target`, so a captured message is good for one use, for that device, for
/// two minutes. Call it for every message sent: a proof must not be resent.
///
/// Empty when no proof can be made: not signed in, a session without a signalling token (signing in
/// again gives one), or a server that takes no proofs. That is the same as not being signed in: the
/// target asks for its password, the device list for a sign-in. No token is ever sent instead, as
/// these messages can be read on the network.
///
/// PunchHole / RequestRelay / ListPeers 为 `target` 携带的凭据：绑定 `target` 的一次性证明，被截获也只能
/// 对那台设备用一次，两分钟内有效。每发一条消息都要重新调用，证明不能重复使用。
///
/// 做不出证明时为空：没有登录、会话没有信令令牌（重新登录即可得到），或服务端不接受证明。这等于没有登录：
/// 被控端会要密码，设备列表会要求登录。绝不改发任何令牌，因为这些消息在网络上可以被直接读到。
pub fn rdv_credential(target: &str) -> String {
    credential_for(
        &LocalConfig::get_option(OPT_RDV_TOKEN),
        &LocalConfig::get_option(OPT_RDV_CAPS),
        &Config::get_id(),
        target,
    )
}

/// `rdv_credential` without the config.
fn credential_for(rdv: &str, caps: &str, from: &str, target: &str) -> String {
    let ts = hbb_common::get_time() / 1000;
    let nonce = || hex(&hbb_common::sodiumoxide::randombytes::randombytes(16));
    match proof_mode_for(caps, from, !rdv.is_empty()) {
        "p2" => make_proof2(rdv, from, target, ts, &nonce()),
        "p1" => make_proof(rdv, target, ts, &nonce()),
        _ => String::new(),
    }
}

/// Whether this controller is signed in, so a target in the same account may let it in
/// without a password (doc 36 A.17: the password box then waits for the login's outcome). A
/// session without a signalling token has nothing to show the server, so it does not count.
///
/// 本控制端是否已登录账号。已登录时同账号的被控端可能免密放行，因此密码框先等登录结果。没有信令令牌的
/// 会话无法向服务端证明账号，不算已登录。
pub fn signed_in() -> bool {
    !LocalConfig::get_option(OPT_RDV_TOKEN).is_empty()
}

/// Whether this controller's proofs name it (p2), so a target may require
/// `same_login_sig` before it skips the password.
///
/// 本控制端的证明是否写明自己（p2）。被控端据此可以要求 `same_login_sig` 之后才免密。
pub fn proofs_name_this_device() -> bool {
    let mode = proof_mode_for(
        &LocalConfig::get_option(OPT_RDV_CAPS),
        &Config::get_id(),
        signed_in(),
    );
    mode == "p2"
}

/// The proof format to send, by what the server takes (`OPT_RDV_CAPS`): "p2", else "p1", else "".
///
/// Caps not seen yet: p2. Every server since 1.0 b35 takes it whatever its settings, while p1 gets
/// no same-account login from it (`QRD_RDV_P1=N`, the default); so the first connection after
/// signing in works without a password too. An older server refuses it, until its caps say "p1".
///
/// `from` is this device's ID. If it is empty, or one the server does not take in a proof, p2
/// cannot be made; p1 still shows the account its device list.
///
/// 按服务端接受的格式（`OPT_RDV_CAPS`）选择：先 "p2"，再 "p1"，否则为空。
///
/// 还没拿到能力列表时用 p2：1.0 b35 起的服务端在任何设置下都接受它，而 p1 默认（`QRD_RDV_P1=N`）换不来同账号
/// 免密；这样刚登录后的第一次连接也能免密。更旧的服务端会拒绝，直到它的能力列表写明 "p1"。
///
/// `from` 是本机编号。为空或服务端不接受时做不出 p2；p1 仍能让账号看到自己的设备列表。
pub(crate) fn proof_mode_for(caps: &str, from: &str, has_rdv: bool) -> &'static str {
    let has = |f: &str| caps.is_empty() || caps.split(',').any(|c| c.trim() == f);
    if !has_rdv {
        ""
    } else if has("p2") && names_a_device(from) {
        "p2"
    } else if has("p1") {
        "p1"
    } else {
        ""
    }
}

/// The IDs a proof may name: the server's rule (`valid_device_id` in its rdvproof.rs).
fn names_a_device(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The `OPT_RDV_CAPS` value for a server's caps features.
pub(crate) fn proof_caps_value(p1: bool, p2: bool) -> &'static str {
    match (p1, p2) {
        (_, true) if p1 => "p1,p2",
        (_, true) => "p2",
        (true, false) => "p1",
        _ => "none",
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `p1:<kid>:<ts>:<nonce>:<mac>` (QRDeskServer src/rdvproof.rs has the spec):
/// h = sha256(rdv), kid = hex(h[0..8]), k = sha256("QRD1K" || h),
/// mac = HMAC-SHA256(k, "QRD1P\n" target "\n" ts "\n" nonce).
///
/// `p1` 证明。只含令牌散列的前 8 字节和 HMAC，不含令牌本身。格式与服务端逐字节一致，不能单方面
/// 改动。
pub fn make_proof(rdv: &str, target: &str, ts: i64, nonce: &str) -> String {
    let (kid, mac) = proof_mac(rdv, format!("QRD1P\n{target}\n{ts}\n{nonce}").as_bytes());
    format!("p1:{kid}:{ts}:{nonce}:{mac}")
}

/// `p2:<kid>:<ts>:<nonce>:<from>:<mac>` (1.0 b35): as p1, but the mac also covers
/// `from`, this device's ID: mac = HMAC-SHA256(k, "QRD2P\n" from "\n" target
/// "\n" ts "\n" nonce).
///
/// `p2` 证明：与 p1 相同，但 MAC 还覆盖 `from`（本设备 ID），因此不能拿到别的设备上用。
pub fn make_proof2(rdv: &str, from: &str, target: &str, ts: i64, nonce: &str) -> String {
    let (kid, mac) = proof_mac(
        rdv,
        format!("QRD2P\n{from}\n{target}\n{ts}\n{nonce}").as_bytes(),
    );
    format!("p2:{kid}:{ts}:{nonce}:{from}:{mac}")
}

/// `(kid, mac)` for a proof: kid is the first 8 bytes of sha256(rdv) in hex;
/// mac is HMAC-SHA256 of `input` under sha256("QRD1K" || sha256(rdv)).
///
/// kid 是 sha256(rdv) 前 8 字节；mac 是以 sha256("QRD1K" || sha256(rdv)) 为密钥的 HMAC-SHA256。
fn proof_mac(rdv: &str, input: &[u8]) -> (String, String) {
    use hbb_common::sodiumoxide::crypto::{auth::hmacsha256, hash::sha256};
    let h = sha256::hash(rdv.as_bytes()).0;
    let mut km = b"QRD1K".to_vec();
    km.extend_from_slice(&h);
    let k = hmacsha256::Key(sha256::hash(&km).0);
    let mac = hmacsha256::authenticate(input, &k);
    km.zeroize();
    (hex(&h[..8]), hex(&mac.0))
}

/// The bytes signed for `LoginRequest.qrd_same_sig` (`QRD1L`...).
///
/// 待签名的内容。写明请求方、目标和目标的挑战，一次签名不能用于别的设备或别的会话。
fn same_login_message(from: &str, target: &str, challenge: &str) -> Vec<u8> {
    format!("QRD1L\n{from}\n{target}\n{challenge}").into_bytes()
}

/// `LoginRequest.qrd_same_sig` -- this device (`from`) signs the target's
/// login challenge with its registered key, proving it is the device the
/// server vouched for as same-account. `None` without a usable key.
///
/// `LoginRequest.qrd_same_sig`：本设备（`from`）用已登记的密钥签名目标给出的登录挑战，证明自己
/// 就是服务端认定为同账号的那台设备。没有可用密钥时为 `None`。
pub fn same_login_sig(sk: &[u8], from: &str, target: &str, challenge: &str) -> Option<Vec<u8>> {
    use hbb_common::sodiumoxide::crypto::sign;
    let sk = sign::SecretKey::from_slice(sk)?;
    Some(
        sign::sign_detached(&same_login_message(from, target, challenge), &sk)
            .to_bytes()
            .to_vec(),
    )
}

/// `same_login_sig` with this process's device key and ID: what `--server`
/// answers to `ipc::Data::QrdSameSig`.
pub fn same_login_sig_here(target: &str, challenge: &str) -> Option<Vec<u8>> {
    if challenge.is_empty() {
        return None;
    }
    let kp = Config::get_key_pair();
    same_login_sig(&kp.0, &Config::get_id(), target, challenge)
}

/// On the target: does `sig` prove the requester holds the key the server
/// registered for it?
///
/// 在被控端：`sig` 是否证明请求方持有服务端为它登记的密钥。`pk` 必须取自服务端签名的授权，绝不
/// 能取自请求方。
pub fn same_login_sig_ok(pk: &[u8], sig: &[u8], from: &str, target: &str, challenge: &str) -> bool {
    use hbb_common::sodiumoxide::crypto::sign;
    let (Some(pk), Ok(sig)) = (
        sign::PublicKey::from_slice(pk),
        sign::Signature::from_bytes(sig),
    ) else {
        return false;
    };
    !challenge.is_empty()
        && sign::verify_detached(&sig, &same_login_message(from, target, challenge), &pk)
}

/// Zeroizes every string in `v`, recursively.
fn wipe_strings(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_strings),
        Value::Object(m) => m.values_mut().for_each(wipe_strings),
        _ => {}
    }
}

/// `{"sealed": ...}` body for `/api/login`: the request fields plus `ts` and
/// `reply_pk`, sealed to the server's box key. Consumes and wipes `req_json`.
///
/// 生成 `/api/login` 的 `{"sealed": ...}` 请求体：把请求字段连同 `ts`、`reply_pk` 封装给服务器
/// 公钥。每条路径上都会抹掉 `req_json`。
pub fn seal_login_request(
    req_json: &mut String,
    server_key_b64: &str,
    ts: i64,
) -> ResultType<(String, box_::PublicKey, box_::SecretKey)> {
    // Room for the parsed fields plus ts and reply_pk, so serialising never
    // reallocates and leaves an unwiped copy behind.
    let capacity = req_json.len() * 2 + 256;
    let parsed = serde_json::from_str::<Map<String, Value>>(req_json);
    req_json.zeroize();
    let mut map = parsed?;
    let server_pk = match sealed::server_box_pk(server_key_b64) {
        Ok(pk) => pk,
        Err(e) => {
            map.values_mut().for_each(wipe_strings);
            return Err(e);
        }
    };
    let (rpk, rsk) = sealed::gen_reply_keypair();
    map.insert("ts".to_owned(), json!(ts));
    map.insert("reply_pk".to_owned(), json!(sealed::encode_pk(&rpk)));
    let mut plain = Vec::with_capacity(capacity);
    let written = serde_json::to_writer(&mut plain, &map);
    map.values_mut().for_each(wipe_strings);
    if let Err(e) = written {
        plain.zeroize();
        return Err(e.into());
    }
    let sealed_b64 = sealed::seal_to(&plain, &server_pk);
    plain.zeroize();
    Ok((json!({ "sealed": sealed_b64 }).to_string(), rpk, rsk))
}

/// The server's answer in its usual plain shape: a sealed success is opened, a
/// plain JSON error is passed through, anything else becomes `{"error":...}`.
///
/// A success is accepted only sealed to our one-shot key: a plain object is
/// passed through only when it is an error (has `error`, carries no token or
/// user fields), so whoever can alter the HTTPS answer cannot forge a login.
///
/// 把服务端应答还原成平常的明文形式。登录成功只接受封装给我们一次性密钥的应答；明文对象只有在确
/// 实是错误（有 `error`，且不带令牌或用户字段）时才放行，因此能改动 HTTPS 应答的人伪造不出登录
/// 成功。
pub fn open_login_reply(
    status: u16,
    text: &str,
    rpk: &box_::PublicKey,
    rsk: &box_::SecretKey,
) -> String {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return json!({ "error": format!("HTTP {status}") }).to_string();
    };
    match v.get("sealed").and_then(|s| s.as_str()) {
        Some(s) => match sealed::open_with(s, rpk, rsk) {
            Ok(mut plain) => {
                let out = String::from_utf8_lossy(&plain).into_owned();
                plain.zeroize();
                out
            }
            Err(_) => json!({ "error": "bad sealed reply" }).to_string(),
        },
        None if is_plain_error(&v) => text.to_owned(),
        None if v.is_object() => json!({ "error": "bad login reply" }).to_string(),
        None => json!({ "error": format!("HTTP {status}") }).to_string(),
    }
}

/// `{"error": "..."}` without anything a login success would carry.
fn is_plain_error(v: &Value) -> bool {
    const SUCCESS_FIELDS: [&str; 5] = ["access_token", "rdv_token", "rdv_proof", "user", "type"];
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("error").is_some_and(|e| e.is_string())
        && !SUCCESS_FIELDS.iter().any(|k| obj.contains_key(*k))
}

/// Encrypted login: `main_qrd_login`. Answers the same JSON the plain `/api/login` would
/// (including `rdv_token`), or `{"error": ...}`.
///
/// 把加密的登录请求发给 API 并解开应答；无论成败都清除 `req_json`。
pub async fn login_sealed(mut req_json: String) -> String {
    match login_sealed_(&mut req_json).await {
        Ok(s) => s,
        Err(e) => {
            req_json.zeroize();
            log::warn!("qrd login failed: {e}");
            json!({ "error": e.to_string() }).to_string()
        }
    }
}

/// Sends the sealed login to `<api>/api/login` and opens the reply; wipes
/// `req_json` on every path.
async fn login_sealed_(req_json: &mut String) -> ResultType<String> {
    let key = crate::ui_interface::get_option("key");
    if key.is_empty() {
        req_json.zeroize();
        bail!("no server key configured");
    }
    let base = crate::ui_interface::get_api_server();
    if base.is_empty() {
        req_json.zeroize();
        bail!("no API server configured");
    }
    let url = format!("{}/api/login", base.trim_end_matches('/'));
    let (body, rpk, rsk) = seal_login_request(req_json, &key, sealed::now_secs())?;
    let resp = super::create_api_client_async(&url)?
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .timeout(Duration::from_secs(15))
        .send()
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    Ok(open_login_reply(status, &text, &rpk, &rsk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::sign;

    #[test]
    fn proof_matches_server_vector() {
        // Same vector as QRDeskServer src/rdvproof.rs (checked there against an
        // independent Python implementation).
        assert_eq!(
            make_proof(
                "qrd-test-rdv-token-0123456789abcdef",
                "123456789",
                1_800_000_000,
                "000102030405060708090a0b0c0d0e0f"
            ),
            "p1:d086ca02902800b8:1800000000:000102030405060708090a0b0c0d0e0f:b84cb5a99001acbb37f50a52c533460bed1cfea5423d7c283ef7ba733d7ac3c4"
        );
    }

    #[test]
    fn proof2_matches_server_vector() {
        // Computed independently with Python hashlib/hmac; QRDeskServer
        // src/rdvproof.rs asserts the same string.
        assert_eq!(
            make_proof2(
                "qrd-test-rdv-token-0123456789abcdef",
                "987654321",
                "123456789",
                1_800_000_000,
                "000102030405060708090a0b0c0d0e0f"
            ),
            "p2:d086ca02902800b8:1800000000:000102030405060708090a0b0c0d0e0f:987654321:43fb2a0aa751424e6f0c534866b499ec23196216087aafbf580e75799fdaa463"
        );
    }

    #[test]
    fn same_login_sig_binds_device_target_and_challenge() {
        let (pk, sk) = sign::gen_keypair();
        let (pk2, _) = sign::gen_keypair();
        let sig = same_login_sig(&sk.0, "111111111", "222222222", "AbC123").unwrap();
        assert!(same_login_sig_ok(
            &pk.0,
            &sig,
            "111111111",
            "222222222",
            "AbC123"
        ));
        // Another key, requester, target or challenge: refused.
        assert!(!same_login_sig_ok(
            &pk2.0,
            &sig,
            "111111111",
            "222222222",
            "AbC123"
        ));
        assert!(!same_login_sig_ok(
            &pk.0,
            &sig,
            "111111112",
            "222222222",
            "AbC123"
        ));
        assert!(!same_login_sig_ok(
            &pk.0,
            &sig,
            "111111111",
            "222222223",
            "AbC123"
        ));
        assert!(!same_login_sig_ok(
            &pk.0,
            &sig,
            "111111111",
            "222222222",
            "AbC124"
        ));
        // Missing or malformed signature, bad key, empty challenge.
        assert!(!same_login_sig_ok(
            &pk.0,
            &[],
            "111111111",
            "222222222",
            "AbC123"
        ));
        assert!(!same_login_sig_ok(
            &pk.0,
            &sig[..63],
            "111111111",
            "222222222",
            "AbC123"
        ));
        assert!(!same_login_sig_ok(
            &[0u8; 5],
            &sig,
            "111111111",
            "222222222",
            "AbC123"
        ));
        let sig0 = same_login_sig(&sk.0, "111111111", "222222222", "").unwrap();
        assert!(!same_login_sig_ok(
            &pk.0,
            &sig0,
            "111111111",
            "222222222",
            ""
        ));
        assert!(same_login_sig(&[1u8; 3], "a", "b", "c").is_none());
    }

    #[test]
    fn rdv_credential_is_a_proof_or_nothing() {
        let (rdv, id) = ("signalling-token", "987654321");
        for caps in ["", "p1", "p2", "p1,p2", "none"] {
            for from in [id, "", "my.pc"] {
                let c = credential_for(rdv, caps, from, "123456789");
                assert!(!c.contains(rdv), "{caps} {from}");
                let proof = c.starts_with("p1:") || c.starts_with("p2:");
                assert!(c.is_empty() || proof, "{caps} {from}: {c}");
                // Without a signalling token there is nothing to prove.
                assert_eq!(credential_for("", caps, from, "123456789"), "");
            }
        }
        assert_eq!(credential_for(rdv, "none", id, "123456789"), "");
        // Right after signing in, and never the same twice.
        let c = credential_for(rdv, "", id, "123456789");
        let f: Vec<_> = c.split(':').collect();
        assert_eq!(
            c,
            make_proof2(rdv, id, "123456789", f[2].parse().unwrap(), f[3])
        );
        assert_ne!(c, credential_for(rdv, "", id, "123456789"));
    }

    /// Mock server: opens the request with its secret key, checks the added
    /// fields, seals an answer back to `reply_pk`.
    #[test]
    fn sealed_login_round_trip() {
        hbb_common::sodiumoxide::init().ok();
        let (spk, ssk) = sign::gen_keypair();
        let key = crate::encode64(spk.as_ref());
        let mut req = r#"{"username":"<user>","password":"<password>","id":"<id>"}"#.to_owned();
        let (body, rpk, rsk) = seal_login_request(&mut req, &key, 1_700_000_000).unwrap();
        assert!(req.is_empty(), "request string must be wiped");
        assert!(!body.contains("<password>"));

        let sealed_req = serde_json::from_str::<Value>(&body).unwrap()["sealed"]
            .as_str()
            .unwrap()
            .to_owned();
        let (bpk, bsk) = sealed::server_box_sk(&ssk).unwrap();
        let plain: Value =
            serde_json::from_slice(&sealed::open_with(&sealed_req, &bpk, &bsk).unwrap()).unwrap();
        assert_eq!(plain["username"], "<user>");
        assert_eq!(plain["password"], "<password>");
        assert_eq!(plain["ts"], 1_700_000_000);
        let reply_pk = sealed::decode_pk(plain["reply_pk"].as_str().unwrap()).unwrap();

        let answer = r#"{"type":"access_token","access_token":"<a>","rdv_token":"<r>"}"#;
        let wire = json!({ "sealed": sealed::seal_to(answer.as_bytes(), &reply_pk) }).to_string();
        assert_eq!(open_login_reply(200, &wire, &rpk, &rsk), answer);
    }

    #[test]
    fn login_reply_errors() {
        hbb_common::sodiumoxide::init().ok();
        let (rpk, rsk) = sealed::gen_reply_keypair();
        let err = r#"{"error":"Stale request"}"#;
        assert_eq!(open_login_reply(400, err, &rpk, &rsk), err);
        assert_eq!(
            open_login_reply(502, "<html>", &rpk, &rsk),
            r#"{"error":"HTTP 502"}"#
        );
        // Sealed to someone else's key.
        let (other, _) = sealed::gen_reply_keypair();
        let wire = json!({ "sealed": sealed::seal_to(b"{}", &other) }).to_string();
        assert!(open_login_reply(200, &wire, &rpk, &rsk).contains("bad sealed reply"));
    }

    #[test]
    fn plain_success_rejected() {
        hbb_common::sodiumoxide::init().ok();
        let (rpk, rsk) = sealed::gen_reply_keypair();
        let bad = r#"{"error":"bad login reply"}"#;
        for forged in [
            r#"{"type":"access_token","access_token":"<a>","user":{"name":"x"}}"#,
            r#"{"access_token":"<a>"}"#,
            r#"{"rdv_token":"<r>"}"#,
            // An "error" next to a token is still not a plain error.
            r#"{"error":"","access_token":"<a>"}"#,
            r#"{}"#,
        ] {
            assert_eq!(open_login_reply(200, forged, &rpk, &rsk), bad, "{forged}");
        }
        // A plain error still passes, whatever the status.
        let err = r#"{"error":"Wrong username or password"}"#;
        assert_eq!(open_login_reply(200, err, &rpk, &rsk), err);
    }

    #[test]
    fn bad_server_key_wipes_request() {
        let mut req = r#"{"password":"<password>"}"#.to_owned();
        assert!(seal_login_request(&mut req, "not-a-key", 1).is_err());
        assert!(req.is_empty());
    }

    #[test]
    fn proof_format_follows_the_server() {
        let id = "987654321";
        let mode = |p1, p2, id| proof_mode_for(proof_caps_value(p1, p2), id, true);
        assert_eq!(mode(true, true, id), "p2");
        assert_eq!(mode(false, true, id), "p2");
        assert_eq!(mode(true, false, id), "p1");
        assert_eq!(mode(false, false, id), "");
        // Not signed in: nothing to prove.
        assert_eq!(proof_mode_for("p1,p2", id, false), "");
        assert_eq!(proof_mode_for("", id, false), "");
        // Caps not seen yet: the one that gets a same-account login.
        assert_eq!(proof_mode_for("", id, true), "p2");
        // No ID the server would take: the account's device list still works.
        for bad in ["", "my.pc", "a:b", &"1".repeat(65)] {
            assert_eq!(mode(true, true, bad), "p1", "{bad}");
            assert_eq!(proof_mode_for("", bad, true), "p1", "{bad}");
            assert_eq!(mode(false, true, bad), "", "{bad}");
        }
    }
}
