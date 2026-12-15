//! Aliyun DNS (alidns.aliyuncs.com, API version 2015-01-09), the same calls
//! ddns-go makes: DescribeSubDomainRecords, then UpdateDomainRecord or
//! AddDomainRecord; DescribeDomains lists the zones. RPC signature,
//! HMAC-SHA1.

use super::provider::{fqdn, http, pct, scrub, Provider, Record};
use async_trait::async_trait;
use hbb_common::{bail, ResultType};
use hmac::{Hmac, Mac};
use serde_json::Value;
use std::collections::BTreeMap;

const ENDPOINT: &str = "https://alidns.aliyuncs.com/";

/// Aliyun DNS with an AccessKey ID / Secret (a RAM user with DNS rights).
pub struct Aliyun {
    id: String,
    secret: String,
    http: reqwest::Client,
}

/// The RPC signature of a GET request with these (already complete) parameters.
pub fn sign(secret: &str, params: &BTreeMap<String, String>) -> String {
    let canon: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect();
    let to_sign = format!("GET&{}&{}", pct("/"), pct(&canon.join("&")));
    let key = format!("{secret}&");
    // HMAC accepts keys of any length.
    let mut mac = match Hmac::<sha1::Sha1>::new_from_slice(key.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(to_sign.as_bytes());
    base64::encode(mac.finalize().into_bytes())
}

/// What an Aliyun error code usually means, for the console.
fn hint(code: &str) -> &'static str {
    match code {
        "SignatureDoesNotMatch" | "IncompleteSignature" => {
            " (the AccessKey Secret does not belong to this AccessKey ID: re-enter it and \
             compare the last 4 characters shown after saving)"
        }
        "InvalidAccessKeyId.NotFound" | "InvalidAccessKeyId.Inactive" => {
            " (the AccessKey ID is wrong or disabled)"
        }
        "Forbidden.RAM" | "Forbidden" => {
            " (the RAM user lacks DNS permissions, e.g. AliyunDNSFullAccess)"
        }
        "SignatureNonceUsed" | "InvalidTimeStamp.Expired" => " (check the server clock)",
        _ => "",
    }
}

impl Aliyun {
    /// A client for this AccessKey pair (nothing is sent yet).
    pub fn new(id: &str, secret: &str) -> ResultType<Self> {
        Ok(Self {
            id: id.to_owned(),
            secret: secret.to_owned(),
            http: http()?,
        })
    }

    /// One signed RPC call (`Action` plus `extra` parameters); the JSON answer,
    /// or an error with the Aliyun code, a hint and the key id scrubbed.
    async fn call(&self, action: &str, extra: &[(&str, &str)]) -> ResultType<Value> {
        let mut p: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in [
            ("Action", action),
            ("Format", "JSON"),
            ("Version", "2015-01-09"),
            ("AccessKeyId", self.id.as_str()),
            ("SignatureMethod", "HMAC-SHA1"),
            ("SignatureVersion", "1.0"),
        ] {
            p.insert(k.to_owned(), v.to_owned());
        }
        p.insert(
            "Timestamp".into(),
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        );
        p.insert("SignatureNonce".into(), uuid::Uuid::new_v4().to_string());
        for (k, v) in extra {
            p.insert((*k).to_owned(), (*v).to_owned());
        }
        let sig = sign(&self.secret, &p);
        p.insert("Signature".into(), sig);
        let q: Vec<String> = p
            .iter()
            .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
            .collect();
        let url = format!("{ENDPOINT}?{}", q.join("&"));
        let r = match self.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => bail!("aliyun {action}: {}", e.without_url()),
        };
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !status.is_success() || v.get("Code").is_some() {
            let code = v["Code"].as_str().unwrap_or("");
            bail!(
                "aliyun {action}: HTTP {} {} {}{}",
                status.as_u16(),
                scrub(code, &self.id),
                scrub(v["Message"].as_str().unwrap_or(""), &self.id),
                hint(code)
            );
        }
        Ok(v)
    }
}

#[async_trait]
impl Provider for Aliyun {
    async fn zones(&self) -> ResultType<Vec<String>> {
        let mut out = vec![];
        for page in 1..=10 {
            let pn = page.to_string();
            let v = self
                .call(
                    "DescribeDomains",
                    &[("PageNumber", &pn), ("PageSize", "100")],
                )
                .await?;
            let items = v["Domains"]["Domain"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            out.extend(
                items
                    .iter()
                    .filter_map(|d| d["DomainName"].as_str().map(|s| s.to_ascii_lowercase())),
            );
            let total = v["TotalCount"].as_i64().unwrap_or(0);
            if items.is_empty() || out.len() as i64 >= total {
                break;
            }
        }
        Ok(out)
    }

    async fn get(&self, zone: &str, rr: &str, rtype: &str) -> ResultType<Vec<Record>> {
        let sub = fqdn(zone, rr);
        let v = self
            .call(
                "DescribeSubDomainRecords",
                &[
                    ("SubDomain", &sub),
                    ("DomainName", zone),
                    ("Type", rtype),
                    ("PageSize", "100"),
                ],
            )
            .await?;
        Ok(v["DomainRecords"]["Record"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|r| r["Type"].as_str() == Some(rtype) && r["RR"].as_str() == Some(rr))
            .map(|r| Record {
                id: r["RecordId"].as_str().unwrap_or("").to_owned(),
                value: r["Value"].as_str().unwrap_or("").to_owned(),
                ttl: r["TTL"].as_i64().unwrap_or(0),
                extra: String::new(),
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
        let t = ttl.to_string();
        let mut p = vec![
            ("DomainName", zone),
            ("RR", rr),
            ("Type", rtype),
            ("Value", value),
        ];
        if ttl > 0 {
            p.push(("TTL", &t));
        }
        self.call("AddDomainRecord", &p).await.map(|_| ())
    }

    async fn update(
        &self,
        _zone: &str,
        rr: &str,
        rtype: &str,
        rec: &Record,
        value: &str,
        ttl: i64,
    ) -> ResultType<()> {
        let t = ttl.to_string();
        let mut p = vec![
            ("RecordId", rec.id.as_str()),
            ("RR", rr),
            ("Type", rtype),
            ("Value", value),
        ];
        if ttl > 0 {
            p.push(("TTL", &t));
        }
        self.call("UpdateDomainRecord", &p).await.map(|_| ())
    }

    async fn delete(&self, _zone: &str, rec: &Record) -> ResultType<()> {
        self.call("DeleteDomainRecord", &[("RecordId", rec.id.as_str())])
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Aliyun's published RPC signature example (ECS DescribeRegions).
    #[test]
    fn official_signature_example() {
        let mut p = BTreeMap::new();
        for (k, v) in [
            ("AccessKeyId", "testid"),
            ("Action", "DescribeRegions"),
            ("Format", "XML"),
            ("SignatureMethod", "HMAC-SHA1"),
            ("SignatureNonce", "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf"),
            ("SignatureVersion", "1.0"),
            ("Timestamp", "2016-02-23T12:46:24Z"),
            ("Version", "2014-05-26"),
        ] {
            p.insert(k.to_owned(), v.to_owned());
        }
        assert_eq!(sign("testsecret", &p), "OLeaidS1JvxuMvnyHOwuJ+uX5qY=");
    }

    #[test]
    fn percent_encoding_rules() {
        assert_eq!(pct("a b*c~d/é"), "a%20b%2Ac~d%2F%C3%A9");
        assert_eq!(fqdn("example.com", "@"), "example.com");
        assert_eq!(fqdn("example.com", "rd"), "rd.example.com");
    }
}
