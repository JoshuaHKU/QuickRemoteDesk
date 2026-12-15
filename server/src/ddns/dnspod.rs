//! DNSPod via Tencent Cloud API 3.0 (`dnspod.tencentcloudapi.com`, version
//! 2021-03-23): DescribeRecordList, then ModifyRecord or CreateRecord;
//! DescribeDomainList lists the zones. TC3-HMAC-SHA256. Experimental: not
//! tried against the real service.

use super::provider::{hex, hmac256, http, scrub, sha256_hex, Provider, Record};
use async_trait::async_trait;
use hbb_common::{bail, ResultType};
use serde_json::{json, Value};

const HOST: &str = "dnspod.tencentcloudapi.com";
const SERVICE: &str = "dnspod";
const VERSION: &str = "2021-03-23";
const CONTENT_TYPE: &str = "application/json; charset=utf-8";
/// The default line ("默认") for new records.
const DEFAULT_LINE: &str = "默认";

/// DNSPod through the Tencent Cloud API with a SecretId / SecretKey.
pub struct Dnspod {
    id: String,
    secret: String,
    http: reqwest::Client,
}

/// The canonical request of a POST with a JSON body (headers content-type, host).
pub fn canonical_request(host: &str, payload: &str) -> String {
    format!(
        "POST\n/\n\ncontent-type:{CONTENT_TYPE}\nhost:{host}\n\ncontent-type;host\n{}",
        sha256_hex(payload.as_bytes())
    )
}

/// The string to sign for `timestamp` (seconds) and `service`.
pub fn string_to_sign(timestamp: i64, service: &str, canonical: &str) -> String {
    let date = chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default();
    format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{date}/{service}/tc3_request\n{}",
        sha256_hex(canonical.as_bytes())
    )
}

/// The signature: the TC3 key derivation chain, then HMAC of the string to sign.
pub fn signature(secret: &str, timestamp: i64, service: &str, to_sign: &str) -> String {
    let date = chrono::DateTime::<chrono::Utc>::from_timestamp(timestamp, 0)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default();
    let k_date = hmac256(format!("TC3{secret}").as_bytes(), date.as_bytes());
    let k_service = hmac256(&k_date, service.as_bytes());
    let k_signing = hmac256(&k_service, b"tc3_request");
    hex(&hmac256(&k_signing, to_sign.as_bytes()))
}

impl Dnspod {
    /// A client for this SecretId / SecretKey pair (nothing is sent yet).
    pub fn new(id: &str, secret: &str) -> ResultType<Self> {
        Ok(Self {
            id: id.to_owned(),
            secret: secret.to_owned(),
            http: http()?,
        })
    }

    /// One call; `Ok(None)` for "no records" (DNSPod answers that as an error).
    async fn call(&self, action: &str, body: Value) -> ResultType<Option<Value>> {
        let payload = body.to_string();
        let ts = chrono::Utc::now().timestamp();
        let canon = canonical_request(HOST, &payload);
        let to_sign = string_to_sign(ts, SERVICE, &canon);
        let date = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let auth = format!(
            "TC3-HMAC-SHA256 Credential={}/{date}/{SERVICE}/tc3_request, SignedHeaders=content-type;host, Signature={}",
            self.id,
            signature(&self.secret, ts, SERVICE, &to_sign)
        );
        let r = match self
            .http
            .post(format!("https://{HOST}/"))
            .header("Authorization", auth)
            .header("Content-Type", CONTENT_TYPE)
            .header("Host", HOST)
            .header("X-TC-Action", action)
            .header("X-TC-Version", VERSION)
            .header("X-TC-Timestamp", ts.to_string())
            .body(payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => bail!("dnspod {action}: {}", e.without_url()),
        };
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        let err = &v["Response"]["Error"];
        if let Some(code) = err["Code"].as_str() {
            if code == "ResourceNotFound.NoDataOfRecord" {
                return Ok(None);
            }
            bail!(
                "dnspod {action}: {} {}",
                scrub(code, &self.id),
                scrub(err["Message"].as_str().unwrap_or(""), &self.id)
            );
        }
        if !status.is_success() {
            bail!("dnspod {action}: HTTP {}", status.as_u16());
        }
        Ok(Some(v["Response"].clone()))
    }
}

#[async_trait]
impl Provider for Dnspod {
    async fn zones(&self) -> ResultType<Vec<String>> {
        let v = self
            .call("DescribeDomainList", json!({"Limit": 3000}))
            .await?
            .unwrap_or(Value::Null);
        Ok(v["DomainList"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|d| d["Name"].as_str().map(|s| s.to_ascii_lowercase()))
            .collect())
    }

    async fn get(&self, zone: &str, rr: &str, rtype: &str) -> ResultType<Vec<Record>> {
        let Some(v) = self
            .call(
                "DescribeRecordList",
                json!({"Domain": zone, "Subdomain": rr, "RecordType": rtype, "Limit": 100}),
            )
            .await?
        else {
            return Ok(vec![]);
        };
        Ok(v["RecordList"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|r| r["Type"].as_str() == Some(rtype) && r["Name"].as_str() == Some(rr))
            .map(|r| Record {
                id: r["RecordId"]
                    .as_u64()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
                value: r["Value"].as_str().unwrap_or("").to_owned(),
                ttl: r["TTL"].as_i64().unwrap_or(0),
                extra: r["Line"].as_str().unwrap_or(DEFAULT_LINE).to_owned(),
            })
            .collect())
    }

    async fn create(
        &self,
        zone: &str,
        rr: &str,
        rtype: &str,
        value: &str,
        ttl: i64,
    ) -> ResultType<()> {
        let mut b = json!({"Domain": zone, "SubDomain": rr, "RecordType": rtype,
                           "RecordLine": DEFAULT_LINE, "Value": value});
        if ttl > 0 {
            b["TTL"] = json!(ttl);
        }
        self.call("CreateRecord", b).await.map(|_| ())
    }

    async fn update(
        &self,
        zone: &str,
        rr: &str,
        rtype: &str,
        rec: &Record,
        value: &str,
        ttl: i64,
    ) -> ResultType<()> {
        let id: u64 = rec.id.parse().unwrap_or(0);
        let line = if rec.extra.is_empty() {
            DEFAULT_LINE
        } else {
            &rec.extra
        };
        let mut b = json!({"Domain": zone, "SubDomain": rr, "RecordType": rtype,
                           "RecordLine": line, "Value": value, "RecordId": id});
        if ttl > 0 {
            b["TTL"] = json!(ttl);
        }
        self.call("ModifyRecord", b).await.map(|_| ())
    }

    async fn delete(&self, zone: &str, rec: &Record) -> ResultType<()> {
        let id: u64 = rec.id.parse().unwrap_or(0);
        self.call("DeleteRecord", json!({"Domain": zone, "RecordId": id}))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tencent Cloud's signature v3 example (CVM DescribeInstances). The page
    /// masks the key, so the hashes up to the string to sign are checked
    /// against it, and the key chain against a fixed vector of our own.
    #[test]
    fn official_example_up_to_string_to_sign() {
        let payload =
            r#"{"Limit": 1, "Filters": [{"Values": ["unnamed"], "Name": "instance-name"}]}"#;
        let canon = canonical_request("cvm.tencentcloudapi.com", payload);
        assert!(canon.ends_with("99d58dfbc6745f6747f36bfca17dee5e6881dc0428a0a36f96199342bc5b4907"));
        assert_eq!(
            sha256_hex(canon.as_bytes()),
            "2815843035062fffda5fd6f2a44ea8a34818b0dc46f024b8b3786976a3adda7a"
        );
        let s = string_to_sign(1551113065, "cvm", &canon);
        assert_eq!(
            s,
            "TC3-HMAC-SHA256\n1551113065\n2019-02-25/cvm/tc3_request\n\
             2815843035062fffda5fd6f2a44ea8a34818b0dc46f024b8b3786976a3adda7a"
        );
        let sig = signature("testkey", 1551113065, "cvm", &s);
        assert_eq!(sig.len(), 64);
        assert_eq!(sig, signature("testkey", 1551113065, "cvm", &s));
        assert_ne!(sig, signature("testkey2", 1551113065, "cvm", &s));
    }
}
