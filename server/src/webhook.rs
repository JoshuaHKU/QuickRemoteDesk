//! Signed webhooks (doc 38 C): the Standard Webhooks format
//! (https://www.standardwebhooks.com/), one secret per `webhook` channel.
//!
//! 给通知加签名（Standard Webhooks 格式），每个 `webhook` 渠道一把密钥，
//! 接收方可以据此确认消息确实来自本服务器。

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;

/// Secret format of Standard Webhooks.
const PREFIX: &str = "whsec_";
const KEY_LEN: usize = 24;

/// The HMAC key in a `whsec_` secret, or `None` when it is not a valid one.
fn key_of(secret: &str) -> Option<Vec<u8>> {
    let key = base64::decode(secret.strip_prefix(PREFIX)?).ok()?;
    (KEY_LEN..=64).contains(&key.len()).then_some(key)
}

pub fn valid_secret(secret: &str) -> bool {
    key_of(secret).is_some()
}

pub fn new_secret() -> String {
    format!(
        "{PREFIX}{}",
        base64::encode(sodiumoxide::randombytes::randombytes(KEY_LEN))
    )
}

pub fn new_message_id() -> String {
    format!("msg_{}", uuid::Uuid::new_v4().simple())
}

/// The `webhook-signature` value for exactly these body bytes.
pub fn sign(secret: &str, id: &str, ts: i64, body: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key_of(secret)?).ok()?;
    mac.update(format!("{id}.{ts}.").as_bytes());
    mac.update(body);
    Some(format!(
        "v1,{}",
        base64::encode(mac.finalize().into_bytes())
    ))
}

/// Gives every `webhook` channel about to be stored its secret: the one sent, a new one when
/// `rotate` is set, else the stored one of the same URL (clients that know nothing of secrets
/// do not send any). Channels that share a URL are matched in order.
pub fn assign_secrets(new: &mut Value, old: &Value) {
    let mut stored: HashMap<&str, Vec<&str>> = HashMap::new();
    for c in old["channels"].as_array().into_iter().flatten().rev() {
        if let (Some("webhook"), Some(url)) = (c["kind"].as_str(), c["url"].as_str()) {
            // A channel without a secret keeps its place in the order.
            let s = c["secret"].as_str().filter(|s| valid_secret(s));
            stored.entry(url).or_default().push(s.unwrap_or(""));
        }
    }
    let Some(channels) = new["channels"].as_array_mut() else {
        return;
    };
    for c in channels {
        let rotate = c["rotate"] == true;
        if let Some(o) = c.as_object_mut() {
            o.remove("rotate");
        }
        if c["kind"] != "webhook" {
            continue;
        }
        let kept = c["url"]
            .as_str()
            .and_then(|u| stored.get_mut(u))
            .and_then(|v| v.pop())
            .filter(|s| !s.is_empty() && !rotate);
        if rotate || !c["secret"].is_string() {
            c["secret"] = json!(kept.map(str::to_owned).unwrap_or_else(new_secret));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S1: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const S2: &str = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX";

    #[test]
    fn signature_matches_the_published_vector() {
        let sig = sign(
            S1,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1614265330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(
            sig.as_deref(),
            Some("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=")
        );
    }

    #[test]
    fn secrets_are_checked() {
        assert!(valid_secret(&new_secret()));
        assert_ne!(new_secret(), new_secret());
        for bad in [
            "",
            "whsec_",
            "whsec_AAAA",
            "whsec_!!",
            "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
        ] {
            assert!(!valid_secret(bad), "{bad}");
        }
    }

    fn hook(url: &str) -> Value {
        json!({"kind": "webhook", "url": url})
    }

    fn with(url: &str, secret: &str) -> Value {
        json!({"kind": "webhook", "url": url, "secret": secret})
    }

    #[test]
    fn old_clients_keep_the_secret() {
        let old = json!({"channels": [with("https://a", S1)]});
        let mut new = json!({"channels": [hook("https://b"), hook("https://a"), {"kind": "bark", "url": "https://a"}]});
        assign_secrets(&mut new, &old);
        assert_eq!(new["channels"][1]["secret"], S1);
        let b = new["channels"][0]["secret"].as_str().unwrap();
        assert!(valid_secret(b) && b != S1);
        assert!(new["channels"][2].get("secret").is_none());
    }

    #[test]
    fn rotate_and_given_secrets() {
        let old = json!({"channels": [with("https://a", S1), with("https://c", S1)]});
        let mut new = json!({"channels": [
            {"kind": "webhook", "url": "https://a", "rotate": true, "secret": S1},
            with("https://c", S2),
        ]});
        assign_secrets(&mut new, &old);
        let a = &new["channels"][0];
        assert_ne!(a["secret"], S1);
        assert!(valid_secret(a["secret"].as_str().unwrap()));
        assert!(a.get("rotate").is_none());
        assert_eq!(new["channels"][1]["secret"], S2);
    }

    #[test]
    fn channels_with_the_same_url_are_matched_in_order() {
        let old = json!({"channels": [with("https://a", S1), with("https://a", S2)]});
        let mut new =
            json!({"channels": [hook("https://a"), hook("https://a"), hook("https://a")]});
        assign_secrets(&mut new, &old);
        assert_eq!(new["channels"][0]["secret"], S1);
        assert_eq!(new["channels"][1]["secret"], S2);
        let c = new["channels"][2]["secret"].as_str().unwrap();
        assert!(c != S1 && c != S2);
    }
}
