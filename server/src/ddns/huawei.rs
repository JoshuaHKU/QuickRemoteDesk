//! Huawei Cloud DNS (`dns.myhuaweicloud.com`): `/v2/zones` for the zones,
//! `/v2.1/zones/{id}/recordsets` to read, create and update. AK/SK
//! signature SDK-HMAC-SHA256. Experimental: not tried against the real service.

use super::provider::{fqdn, hex, hmac256, http, pct, scrub, sha256_hex, Provider, Record};
use async_trait::async_trait;
use hbb_common::{bail, ResultType};
use serde_json::{json, Value};
use std::sync::Mutex;

const HOST: &str = "dns.myhuaweicloud.com";
const CONTENT_TYPE: &str = "application/json";
/// TTL when the configuration says "provider default".
const DEFAULT_TTL: i64 = 300;

/// Huawei Cloud DNS with an AK / SK pair.
pub struct Huawei {
    ak: String,
    sk: String,
    http: reqwest::Client,
    /// zone name -> zone id, filled by `zones`.
    ids: Mutex<Vec<(String, String)>>,
}

/// The canonical request (headers content-type, host, x-sdk-date). The path
/// is signed with a trailing slash even when the request has none; the query
/// is sorted by name and RFC 3986-encoded.
pub fn canonical_request(
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    date: &str,
    body: &str,
) -> String {
    let mut p = path.to_owned();
    if !p.ends_with('/') {
        p.push('/');
    }
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (pct(k), pct(v))).collect();
    q.sort();
    let q: Vec<String> = q.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!(
        "{method}\n{p}\n{}\ncontent-type:{CONTENT_TYPE}\nhost:{HOST_PLACEHOLDER}\nx-sdk-date:{date}\n\ncontent-type;host;x-sdk-date\n{}",
        q.join("&"),
        sha256_hex(body.as_bytes())
    )
}

/// Placeholder replaced by the real host (lets tests sign the example's host).
const HOST_PLACEHOLDER: &str = "{host}";

/// [`canonical_request`] with the placeholder replaced by `host`.
fn canonical_for(
    host: &str,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    date: &str,
    body: &str,
) -> String {
    canonical_request(method, path, query, date, body).replacen(HOST_PLACEHOLDER, host, 1)
}

/// The string to sign.
pub fn string_to_sign(date: &str, canonical: &str) -> String {
    format!(
        "SDK-HMAC-SHA256\n{date}\n{}",
        sha256_hex(canonical.as_bytes())
    )
}

impl Huawei {
    /// A client for this AK / SK pair (nothing is sent yet).
    pub fn new(ak: &str, sk: &str) -> ResultType<Self> {
        Ok(Self {
            ak: ak.to_owned(),
            sk: sk.to_owned(),
            http: http()?,
            ids: Mutex::new(vec![]),
        })
    }

    /// One signed API call; the JSON answer, or an error with Huawei's code and
    /// message (the AK scrubbed).
    async fn call(
        &self,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> ResultType<Value> {
        let date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let canon = canonical_for(HOST, method, path, query, &date, &payload);
        let sig = hex(&hmac256(
            self.sk.as_bytes(),
            string_to_sign(&date, &canon).as_bytes(),
        ));
        let auth = format!(
            "SDK-HMAC-SHA256 Access={}, SignedHeaders=content-type;host;x-sdk-date, Signature={sig}",
            self.ak
        );
        let q: Vec<String> = query
            .iter()
            .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
            .collect();
        let url = if q.is_empty() {
            format!("https://{HOST}{path}")
        } else {
            format!("https://{HOST}{path}?{}", q.join("&"))
        };
        let m = reqwest::Method::from_bytes(method.as_bytes())?;
        let r = match self
            .http
            .request(m, url)
            .header("Authorization", auth)
            .header("Content-Type", CONTENT_TYPE)
            .header("Host", HOST)
            .header("X-Sdk-Date", &date)
            .body(payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => bail!("huaweicloud {method} {path}: {}", e.without_url()),
        };
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!(
                "huaweicloud {method}: HTTP {} {} {}",
                status.as_u16(),
                scrub(
                    v["code"]
                        .as_str()
                        .or(v["error_code"].as_str())
                        .unwrap_or(""),
                    &self.ak
                ),
                scrub(
                    v["message"]
                        .as_str()
                        .or(v["error_msg"].as_str())
                        .unwrap_or(""),
                    &self.ak
                )
            );
        }
        Ok(v)
    }

    /// Huawei's id of `zone`, listing the zones once when it is not cached.
    async fn zone_id(&self, zone: &str) -> ResultType<String> {
        if let Some((_, id)) = self.ids.lock().unwrap().iter().find(|(n, _)| n == zone) {
            return Ok(id.clone());
        }
        self.zones().await?;
        match self.ids.lock().unwrap().iter().find(|(n, _)| n == zone) {
            Some((_, id)) => Ok(id.clone()),
            None => bail!("huaweicloud: no public zone {zone} in this account"),
        }
    }
}

#[async_trait]
impl Provider for Huawei {
    async fn zones(&self) -> ResultType<Vec<String>> {
        let v = self
            .call(
                "GET",
                "/v2/zones",
                &[("limit", "500"), ("type", "public")],
                None,
            )
            .await?;
        let list: Vec<(String, String)> = v["zones"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|z| {
                Some((
                    z["name"]
                        .as_str()?
                        .trim_end_matches('.')
                        .to_ascii_lowercase(),
                    z["id"].as_str()?.to_owned(),
                ))
            })
            .collect();
        let names = list.iter().map(|(n, _)| n.clone()).collect();
        *self.ids.lock().unwrap() = list;
        Ok(names)
    }

    async fn get(&self, zone: &str, rr: &str, rtype: &str) -> ResultType<Vec<Record>> {
        let id = self.zone_id(zone).await?;
        let name = format!("{}.", fqdn(zone, rr));
        let v = self
            .call(
                "GET",
                &format!("/v2.1/zones/{id}/recordsets"),
                &[("name", &name), ("search_mode", "equal"), ("type", rtype)],
                None,
            )
            .await?;
        Ok(v["recordsets"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|r| {
                r["type"].as_str() == Some(rtype) && r["name"].as_str() == Some(name.as_str())
            })
            .map(|r| Record {
                id: r["id"].as_str().unwrap_or("").to_owned(),
                value: r["records"][0].as_str().unwrap_or("").to_owned(),
                ttl: r["ttl"].as_i64().unwrap_or(0),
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
        let id = self.zone_id(zone).await?;
        let ttl = if ttl > 0 { ttl } else { DEFAULT_TTL };
        let value = txt_value(rtype, value);
        let body = json!({"name": format!("{}.", fqdn(zone, rr)), "type": rtype, "records": [value], "ttl": ttl});
        self.call(
            "POST",
            &format!("/v2.1/zones/{id}/recordsets"),
            &[],
            Some(body),
        )
        .await
        .map(|_| ())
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
        let id = self.zone_id(zone).await?;
        let ttl = if ttl > 0 {
            ttl
        } else if rec.ttl > 0 {
            rec.ttl
        } else {
            DEFAULT_TTL
        };
        let body = json!({"name": format!("{}.", fqdn(zone, rr)), "type": rtype, "records": [value], "ttl": ttl});
        self.call(
            "PUT",
            &format!("/v2.1/zones/{id}/recordsets/{}", rec.id),
            &[],
            Some(body),
        )
        .await
        .map(|_| ())
    }

    async fn delete(&self, zone: &str, rec: &Record) -> ResultType<()> {
        let id = self.zone_id(zone).await?;
        self.call(
            "DELETE",
            &format!("/v2.1/zones/{id}/recordsets/{}", rec.id),
            &[],
            None,
        )
        .await
        .map(|_| ())
    }
}

/// Huawei Cloud wants TXT record values in double quotes.
fn txt_value(rtype: &str, value: &str) -> String {
    if rtype == "TXT" && !value.starts_with('"') {
        format!("\"{value}\"")
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Huawei's worked example (API signing guide): canonical request and
    /// string to sign are checked verbatim; the page masks the SK.
    #[test]
    fn official_example() {
        let c = canonical_for(
            "service.region.example.com",
            "GET",
            "/v1/77b6a44cba5143ab91d13ab9a8ff44fd/vpcs",
            &[
                ("marker", "13551d6b-755d-4757-b956-536f674975c0"),
                ("limit", "2"),
            ],
            "20191115T033655Z",
            "",
        );
        assert_eq!(
            c,
            "GET\n/v1/77b6a44cba5143ab91d13ab9a8ff44fd/vpcs/\n\
             limit=2&marker=13551d6b-755d-4757-b956-536f674975c0\n\
             content-type:application/json\nhost:service.region.example.com\nx-sdk-date:20191115T033655Z\n\n\
             content-type;host;x-sdk-date\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            string_to_sign("20191115T033655Z", &c),
            "SDK-HMAC-SHA256\n20191115T033655Z\n\
             b25362e603ee30f4f25e7858e8a7160fd36e803bb2dfe206278659d71a9bcd7a"
        );
    }
}
