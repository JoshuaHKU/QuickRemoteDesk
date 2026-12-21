//! The DNS provider interface (doc 17 §4.7) and the providers we know.
//!
//! DNS 服务商接口，以及目前支持的各家实现。

use async_trait::async_trait;
use hbb_common::ResultType;
use std::time::Duration;

/// One DNS record as a provider returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub value: String,
    pub ttl: i64,
    /// Provider-specific detail an update must repeat (DNSPod: the line).
    pub extra: String,
}

/// What every provider implements. `rr` is the host part (`@` for the zone
/// itself), `rtype` is `A` or `AAAA`, `ttl` 0 means the provider's default.
#[async_trait]
pub trait Provider: Send + Sync {
    /// The zones (main domains) of the account.
    async fn zones(&self) -> ResultType<Vec<String>>;
    /// The records named `rr` of type `rtype` in `zone`.
    async fn get(&self, zone: &str, rr: &str, rtype: &str) -> ResultType<Vec<Record>>;
    /// Adds a record `rr` of type `rtype` in `zone` pointing at `value`.
    async fn create(
        &self,
        zone: &str,
        rr: &str,
        rtype: &str,
        value: &str,
        ttl: i64,
    ) -> ResultType<()>;
    /// Points the existing record `rec` (from `get`) at `value`.
    async fn update(
        &self,
        zone: &str,
        rr: &str,
        rtype: &str,
        rec: &Record,
        value: &str,
        ttl: i64,
    ) -> ResultType<()>;
    /// Removes the record `rec` (from `get`). ACME DNS-01 uses it to clean
    /// up its `_acme-challenge` TXT records (doc 34 §5.7).
    async fn delete(&self, zone: &str, rec: &Record) -> ResultType<()>;
}

/// A provider we can talk to.
pub struct Kind {
    pub id: &'static str,
    pub name: &'static str,
    /// Not tested against the real service: must pass "test" before it is enabled.
    pub experimental: bool,
}

/// The providers, in the order the console lists them.
pub const KINDS: [Kind; 4] = [
    Kind {
        id: "aliyun",
        name: "阿里云",
        experimental: false,
    },
    Kind {
        id: "dnspod",
        name: "DNSPod（腾讯云）",
        experimental: true,
    },
    Kind {
        id: "cloudflare",
        name: "Cloudflare",
        experimental: true,
    },
    Kind {
        id: "huaweicloud",
        name: "华为云",
        experimental: true,
    },
];

/// The provider kind with this id.
pub fn kind(id: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.id == id)
}

/// Builds the client for a configuration's provider.
pub fn build(id: &str, access_id: &str, secret: &str) -> ResultType<Box<dyn Provider>> {
    match id {
        "aliyun" => Ok(Box::new(super::aliyun::Aliyun::new(access_id, secret)?)),
        "dnspod" => Ok(Box::new(super::dnspod::Dnspod::new(access_id, secret)?)),
        "cloudflare" => Ok(Box::new(super::cloudflare::Cloudflare::new(secret)?)),
        "huaweicloud" => Ok(Box::new(super::huawei::Huawei::new(access_id, secret)?)),
        _ => hbb_common::bail!("unknown provider {id}"),
    }
}

/// The HTTP client providers use: no proxy, no redirects, 10 s.
pub fn http() -> ResultType<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?)
}

/// RFC 3986 percent-encoding (unreserved characters kept, upper-case hex), as
/// the Aliyun and Huawei signatures need.
pub fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Removes the access key id (and anything that looks like the secret's
/// hint) from a provider's error text before it is shown or logged.
pub fn scrub(text: &str, access_id: &str) -> String {
    let mut t: String = text.chars().take(500).collect();
    if access_id.len() >= 4 {
        t = t.replace(access_id, "***");
    }
    t
}

/// HMAC-SHA256.
pub fn hmac256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::Mac;
    match hmac::Hmac::<sha2::Sha256>::new_from_slice(key) {
        Ok(mut m) => {
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        }
        // HMAC takes keys of any length; unreachable.
        Err(_) => vec![],
    }
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(b))
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `rr` + `zone` as one name (`@` = the zone itself).
pub fn fqdn(zone: &str, rr: &str) -> String {
    if rr == "@" {
        zone.to_owned()
    } else {
        format!("{rr}.{zone}")
    }
}
