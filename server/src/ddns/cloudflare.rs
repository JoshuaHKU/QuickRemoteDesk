//! Cloudflare (`api.cloudflare.com/client/v4`) with an API token (the
//! configuration's secret; the access key id is not used). Zones, then
//! dns_records. Records are created unproxied. Experimental: not tried
//! against the real service.

use super::provider::{fqdn, http, Provider, Record};
use async_trait::async_trait;
use hbb_common::{bail, ResultType};
use serde_json::{json, Value};
use std::sync::Mutex;

const API: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare with an API token; zone ids are cached by `zones`.
pub struct Cloudflare {
    token: String,
    http: reqwest::Client,
    ids: Mutex<Vec<(String, String)>>,
}

/// The first error message of a Cloudflare answer.
pub fn error_text(v: &Value) -> String {
    v["errors"]
        .as_array()
        .and_then(|a| a.first())
        .map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or("")))
        .unwrap_or_default()
}

impl Cloudflare {
    /// A client for this API token (nothing is sent yet).
    pub fn new(token: &str) -> ResultType<Self> {
        Ok(Self {
            token: token.to_owned(),
            http: http()?,
            ids: Mutex::new(vec![]),
        })
    }

    /// One API call with the bearer token; the JSON answer, or an error with
    /// Cloudflare's first error message when `success` is not true.
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> ResultType<Value> {
        let mut req = self
            .http
            .request(method.clone(), format!("{API}{path}"))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let r = match req.send().await {
            Ok(r) => r,
            Err(e) => bail!("cloudflare {method}: {}", e.without_url()),
        };
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !status.is_success() || v["success"].as_bool() != Some(true) {
            bail!(
                "cloudflare {method}: HTTP {} {}",
                status.as_u16(),
                error_text(&v)
            );
        }
        Ok(v)
    }

    /// Cloudflare's id of `zone`, listing the zones once when it is not cached.
    async fn zone_id(&self, zone: &str) -> ResultType<String> {
        if let Some((_, id)) = self.ids.lock().unwrap().iter().find(|(n, _)| n == zone) {
            return Ok(id.clone());
        }
        self.zones().await?;
        match self.ids.lock().unwrap().iter().find(|(n, _)| n == zone) {
            Some((_, id)) => Ok(id.clone()),
            None => bail!("cloudflare: the token cannot see zone {zone}"),
        }
    }
}

#[async_trait]
impl Provider for Cloudflare {
    async fn zones(&self) -> ResultType<Vec<String>> {
        let mut list = vec![];
        for page in 1..=10 {
            let v = self
                .call(
                    reqwest::Method::GET,
                    &format!("/zones?per_page=50&page={page}"),
                    None,
                )
                .await?;
            let items = v["result"].as_array().cloned().unwrap_or_default();
            list.extend(items.iter().filter_map(|z| {
                Some((
                    z["name"].as_str()?.to_ascii_lowercase(),
                    z["id"].as_str()?.to_owned(),
                ))
            }));
            let pages = v["result_info"]["total_pages"].as_i64().unwrap_or(1);
            if items.is_empty() || page >= pages {
                break;
            }
        }
        let names = list.iter().map(|(n, _)| n.clone()).collect();
        *self.ids.lock().unwrap() = list;
        Ok(names)
    }

    async fn get(&self, zone: &str, rr: &str, rtype: &str) -> ResultType<Vec<Record>> {
        let id = self.zone_id(zone).await?;
        let name = fqdn(zone, rr);
        let v = self
            .call(
                reqwest::Method::GET,
                &format!(
                    "/zones/{id}/dns_records?type={rtype}&name={}",
                    super::provider::pct(&name)
                ),
                None,
            )
            .await?;
        Ok(v["result"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter(|r| {
                r["type"].as_str() == Some(rtype) && r["name"].as_str() == Some(name.as_str())
            })
            .map(|r| Record {
                id: r["id"].as_str().unwrap_or("").to_owned(),
                value: r["content"].as_str().unwrap_or("").to_owned(),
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
        // ttl 1 = "automatic" at Cloudflare.
        let body = json!({"type": rtype, "name": fqdn(zone, rr), "content": value,
                          "ttl": if ttl > 0 { ttl } else { 1 }, "proxied": false});
        self.call(
            reqwest::Method::POST,
            &format!("/zones/{id}/dns_records"),
            Some(body),
        )
        .await
        .map(|_| ())
    }

    async fn update(
        &self,
        zone: &str,
        _rr: &str,
        _rtype: &str,
        rec: &Record,
        value: &str,
        ttl: i64,
    ) -> ResultType<()> {
        let id = self.zone_id(zone).await?;
        let mut body = json!({"content": value});
        if ttl > 0 {
            body["ttl"] = json!(ttl);
        }
        self.call(
            reqwest::Method::PATCH,
            &format!("/zones/{id}/dns_records/{}", rec.id),
            Some(body),
        )
        .await
        .map(|_| ())
    }

    async fn delete(&self, zone: &str, rec: &Record) -> ResultType<()> {
        let id = self.zone_id(zone).await?;
        self.call(
            reqwest::Method::DELETE,
            &format!("/zones/{id}/dns_records/{}", rec.id),
            None,
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_readable() {
        let v = json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]});
        assert_eq!(error_text(&v), "10000 Authentication error");
        assert_eq!(error_text(&json!({})), "");
    }
}
