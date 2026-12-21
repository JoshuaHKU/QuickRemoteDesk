//! Public-CA certificates by ACME DNS-01 (doc 34 §5.7, phase 5).
//!
//! Only for deployments whose clients trust the public roots (public builds:
//! no `QRD_API_CA`). Internal clients trust only the private CA, so 252 never
//! turns this on. Before it can be enabled the admin confirms three things
//! on the page (clients without QRD_API_CA; relay without QRD_RELAY_CA or
//! with QRD_RELAY_SERVER_KEY; both cluster members with
//! QRD_CLUSTER_PUBLIC_CA=Y).
//!
//! The challenge TXT records are written with a DNS provider account already
//! saved on the DDNS page (same secrets, `qrd_secret`), so port 80 is not
//! needed. The ACME account key (P-256) is kept in `qrd_secret` (`acme:account`).
//!
//! Once a day, when the certificate in use has 30 days or fewer left (or does
//! not cover the configured names), a new one is ordered. The certificate key
//! is made by `certrenew::csr_create` and never leaves the pending directory;
//! the chain goes through the same checks, publish, self-check and rollback as
//! a manual renewal (doc 34 §5.4 ④). Three failures in a row raise alarm 2019.
//!
//! This is a small RFC 8555 client written for this purpose (JWS ES256 with
//! `ring`, requests with `reqwest`), not a dependency: the server builds
//! offline from crates already in Cargo.lock.
//!
//! 用 ACME DNS-01 申请公共 CA 证书，只适合客户端信任公共根证书的部署。
//! 内部客户端只信私有 CA，启用会让它们全部连不上，所以要管理员先在页面确认三项
//! 前提。每天检查一次，剩 30 天以内才续；新证书走与手工续期相同的核对、启用、
//! 自检和回退流程，连续失败三次告警。

use crate::database::Database;
use crate::ddns::provider::Provider;
use crate::qrd::{self, QrdState};
use hbb_common::{log, tokio};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use std::ops::DerefMut;
use std::time::Duration;

/// Alarm: three ACME renewals in a row failed.
pub const ALARM_ACME_FAILED: i64 = 2019;
pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Renew when this many days or fewer are left.
pub const RENEW_DAYS: i64 = 30;
pub const FAILS_BEFORE_ALARM: i64 = 3;
const CONFIG_ROW: &str = "@acme";
const STATE_ROW: &str = "@acme_state";
const ACCOUNT_SECRET: &str = "acme:account";
/// Default wait for the TXT records to be visible to the CA's resolvers.
const DNS_WAIT_SECS: u64 = 60;
const POLL_TRIES: usize = 60;

// ------------------------------------------------------------------ settings

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub enabled: bool,
    /// "production" | "staging" (tests: any http URL).
    pub directory: String,
    /// The DDNS configuration whose DNS account writes the TXT records.
    pub ddns_id: i64,
    pub names: Vec<String>,
    pub email: String,
    /// The three confirmations (doc 34 §5.7) were given.
    pub confirmed: bool,
    pub dns_wait_secs: u64,
}

impl Config {
    fn to_json(&self) -> Value {
        json!({"enabled": self.enabled, "directory": self.directory, "ddns_id": self.ddns_id,
               "names": self.names, "email": self.email, "confirmed": self.confirmed,
               "dns_wait_secs": self.dns_wait_secs})
    }

    fn from_json(v: &Value) -> Self {
        Config {
            enabled: v["enabled"].as_bool().unwrap_or(false),
            directory: v["directory"].as_str().unwrap_or("staging").to_owned(),
            ddns_id: v["ddns_id"].as_i64().unwrap_or(0),
            names: v["names"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            email: v["email"].as_str().unwrap_or("").to_owned(),
            confirmed: v["confirmed"].as_bool().unwrap_or(false),
            dns_wait_secs: v["dns_wait_secs"].as_u64().unwrap_or(DNS_WAIT_SECS),
        }
    }

    pub fn directory_url(&self) -> String {
        match self.directory.as_str() {
            "production" => LETSENCRYPT.to_owned(),
            "staging" | "" => LETSENCRYPT_STAGING.to_owned(),
            other => other.to_owned(),
        }
    }
}

async fn read_row(db: &Database, key: &'static str) -> Option<Value> {
    db.with_conn(|mut c| async move {
        let r: Option<(String,)> = sqlx::query_as("select value from qrd_config where key = ?")
            .bind(key)
            .fetch_optional(c.deref_mut())
            .await?;
        Ok(r.and_then(|(v,)| serde_json::from_str(&v).ok()))
    })
    .await
    .ok()
    .flatten()
}

async fn write_row(
    db: &Database,
    key: &'static str,
    v: &Value,
    by: &str,
) -> hbb_common::ResultType<()> {
    let (v, by) = (v.to_string(), by.to_owned());
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_config(key, value, by_user) values(?, ?, ?)
             on conflict(key) do update set prev = value, value = excluded.value,
               by_user = excluded.by_user, at = current_timestamp",
        )
        .bind(key)
        .bind(&v)
        .bind(&by)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

pub async fn config(db: &Database) -> Config {
    read_row(db, CONFIG_ROW)
        .await
        .map(|v| Config::from_json(&v))
        .unwrap_or_else(|| Config {
            directory: "staging".into(),
            dns_wait_secs: DNS_WAIT_SECS,
            ..Default::default()
        })
}

/// Validates and saves; public trust follows the confirmation.
pub async fn save(db: &Database, c: &Config, by: &str) -> Result<(), (&'static str, String)> {
    if !matches!(c.directory.as_str(), "production" | "staging")
        && !(cfg!(test) && c.directory.starts_with("http://127.0.0.1"))
    {
        return Err(("bad_directory", c.directory.clone()));
    }
    for n in &c.names {
        if !crate::certrenew::valid_name(n) {
            return Err(("bad_name", n.clone()));
        }
    }
    if c.names.len() > 10 {
        return Err(("bad_name", "too many names".into()));
    }
    if !c.email.is_empty() && (!c.email.contains('@') || c.email.contains([' ', ',', '\n'])) {
        return Err(("bad_email", c.email.clone()));
    }
    if c.enabled {
        if !c.confirmed {
            return Err(("acme_unconfirmed", String::new()));
        }
        if c.names.is_empty() {
            return Err(("bad_name", "no names".into()));
        }
        let ddns = crate::ddns::load_all(db).await.unwrap_or_default();
        if !ddns.iter().any(|d| d.id == c.ddns_id) {
            return Err(("no_ddns", c.ddns_id.to_string()));
        }
    }
    write_row(db, CONFIG_ROW, &c.to_json(), by)
        .await
        .map_err(|e| ("db", e.to_string()))?;
    crate::certrenew::set_public_trust(c.confirmed);
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct State {
    pub last_run: i64,
    pub last_ok: i64,
    pub fails: i64,
    pub last_error: String,
    pub account_url: String,
}

async fn state(db: &Database) -> State {
    let v = read_row(db, STATE_ROW).await.unwrap_or(Value::Null);
    State {
        last_run: v["last_run"].as_i64().unwrap_or(0),
        last_ok: v["last_ok"].as_i64().unwrap_or(0),
        fails: v["fails"].as_i64().unwrap_or(0),
        last_error: v["last_error"].as_str().unwrap_or("").to_owned(),
        account_url: v["account_url"].as_str().unwrap_or("").to_owned(),
    }
}

async fn save_state(db: &Database, s: &State) {
    let v = json!({"last_run": s.last_run, "last_ok": s.last_ok, "fails": s.fails,
                   "last_error": s.last_error, "account_url": s.account_url});
    let _ = write_row(db, STATE_ROW, &v, "acme").await;
}

/// The page: settings, state, the DNS accounts that can be used.
pub async fn view(db: &Database) -> Value {
    let c = config(db).await;
    let s = state(db).await;
    let ddns: Vec<Value> = crate::ddns::load_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|d| json!({"id": d.id, "name": d.name, "provider": d.provider}))
        .collect();
    json!({
        "config": c.to_json(),
        "state": {"last_run": s.last_run, "last_ok": s.last_ok, "fails": s.fails, "last_error": s.last_error,
                  "account": !s.account_url.is_empty()},
        "ddns": ddns,
        "running": RUNNING.try_lock().is_err(),
    })
}

// ------------------------------------------------------------------ JWS

fn b64u(b: &[u8]) -> String {
    base64::encode_config(b, base64::URL_SAFE_NO_PAD)
}

/// The ACME account key (P-256), from `qrd_secret` or made once.
pub struct AccountKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl AccountKey {
    pub fn generate() -> Result<(Self, Vec<u8>), String> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "account key generation failed".to_owned())?;
        let pkcs8 = doc.as_ref().to_vec();
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_| "bad account key".to_owned())?;
        Ok(Self { pair, rng })
    }

    /// The public key as a JWK (members in the order RFC 7638 hashes them).
    pub fn jwk(&self) -> Value {
        let p = self.pair.public_key().as_ref(); // 0x04 || x || y
        json!({"crv": "P-256", "kty": "EC", "x": b64u(&p[1..33]), "y": b64u(&p[33..65])})
    }

    /// RFC 7638 thumbprint.
    pub fn thumbprint(&self) -> String {
        let j = self.jwk();
        let canon = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            j["x"].as_str().unwrap_or(""),
            j["y"].as_str().unwrap_or("")
        );
        b64u(ring::digest::digest(&ring::digest::SHA256, canon.as_bytes()).as_ref())
    }

    /// A flattened JWS: `kid` once the account exists, else the JWK.
    fn jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<Value, String> {
        let mut prot = json!({"alg": "ES256", "nonce": nonce, "url": url});
        match kid {
            Some(k) => prot["kid"] = json!(k),
            None => prot["jwk"] = self.jwk(),
        }
        let p64 = b64u(prot.to_string().as_bytes());
        let pl64 = payload
            .map(|p| b64u(p.to_string().as_bytes()))
            .unwrap_or_default();
        let sig = self
            .pair
            .sign(&self.rng, format!("{p64}.{pl64}").as_bytes())
            .map_err(|_| "signing failed".to_owned())?;
        Ok(json!({"protected": p64, "payload": pl64, "signature": b64u(sig.as_ref())}))
    }
}

/// The TXT value for a dns-01 challenge `token`.
pub fn dns01_value(token: &str, thumbprint: &str) -> String {
    b64u(
        ring::digest::digest(
            &ring::digest::SHA256,
            format!("{token}.{thumbprint}").as_bytes(),
        )
        .as_ref(),
    )
}

// ------------------------------------------------------------------ client

struct Client {
    http: reqwest::Client,
    key: AccountKey,
    dir: Value,
    nonce: Option<String>,
    kid: Option<String>,
}

struct Reply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn problem(r: &Reply) -> String {
    let v = r.json();
    let detail = v["detail"].as_str().unwrap_or("");
    let typ = v["type"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches("urn:ietf:params:acme:error:");
    format!("HTTP {} {typ} {detail}", r.status)
        .trim()
        .to_owned()
}

impl Client {
    async fn new(dir_url: &str, key: AccountKey) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .user_agent(format!("QRDeskServer/{}", crate::version::VERSION))
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;
        let r = http
            .get(dir_url)
            .send()
            .await
            .map_err(|e| format!("directory: {e}"))?;
        if !r.status().is_success() {
            return Err(format!("directory: HTTP {}", r.status().as_u16()));
        }
        let dir: Value = r.json().await.map_err(|e| format!("directory: {e}"))?;
        for k in ["newNonce", "newAccount", "newOrder"] {
            if dir[k].as_str().is_none() {
                return Err(format!("directory has no {k}"));
            }
        }
        Ok(Self {
            http,
            key,
            dir,
            nonce: None,
            kid: None,
        })
    }

    async fn fresh_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let url = self.dir["newNonce"].as_str().unwrap_or("").to_owned();
        let r = self
            .http
            .head(&url)
            .send()
            .await
            .map_err(|e| format!("nonce: {e}"))?;
        r.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| "no Replay-Nonce".to_owned())
    }

    /// POST a JWS (payload `None` = POST-as-GET); retries once on badNonce.
    async fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        accept: Option<&str>,
    ) -> Result<Reply, String> {
        for attempt in 0..2 {
            let nonce = self.fresh_nonce().await?;
            let body = self.key.jws(url, &nonce, self.kid.as_deref(), payload)?;
            let mut req = self
                .http
                .post(url)
                .header("Content-Type", "application/jose+json")
                .body(body.to_string());
            if let Some(a) = accept {
                req = req.header("Accept", a);
            }
            let r = req.send().await.map_err(|e| format!("{url}: {e}"))?;
            self.nonce = r
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let status = r.status().as_u16();
            let location = r
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = r.bytes().await.map_err(|e| e.to_string())?.to_vec();
            let reply = Reply {
                status,
                location,
                body,
            };
            if status == 400
                && reply.json()["type"].as_str() == Some("urn:ietf:params:acme:error:badNonce")
                && attempt == 0
            {
                continue;
            }
            return Ok(reply);
        }
        unreachable!()
    }

    async fn account(&mut self, email: &str) -> Result<String, String> {
        let mut p = json!({"termsOfServiceAgreed": true});
        if !email.is_empty() {
            p["contact"] = json!([format!("mailto:{email}")]);
        }
        let url = self.dir["newAccount"].as_str().unwrap_or("").to_owned();
        let r = self.post(&url, Some(&p), None).await?;
        if !(r.status == 200 || r.status == 201) {
            return Err(format!("account: {}", problem(&r)));
        }
        let kid = r.location.ok_or("account: no Location")?;
        self.kid = Some(kid.clone());
        Ok(kid)
    }

    /// Polls `url` (POST-as-GET) until `status` is not pending/processing.
    async fn poll(&mut self, url: &str, interval: Duration) -> Result<Value, String> {
        for _ in 0..POLL_TRIES {
            let r = self.post(url, None, None).await?;
            if r.status != 200 {
                return Err(problem(&r));
            }
            let v = r.json();
            match v["status"].as_str() {
                Some("pending") | Some("processing") => tokio::time::sleep(interval).await,
                _ => return Ok(v),
            }
        }
        Err(format!("{url}: still pending"))
    }
}

/// `_acme-challenge` record for `name` in one of `zones`: (zone, rr).
pub fn challenge_record(name: &str, zones: &[String]) -> Result<(String, String), String> {
    let name = name
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let zone = zones
        .iter()
        .map(|z| z.trim_end_matches('.').to_ascii_lowercase())
        .filter(|z| name == *z || name.ends_with(&format!(".{z}")))
        .max_by_key(|z| z.len())
        .ok_or_else(|| format!("{name} is not in a zone of this DNS account"))?;
    let rr = if name == zone {
        "_acme-challenge".to_owned()
    } else {
        format!("_acme-challenge.{}", &name[..name.len() - zone.len() - 1])
    };
    Ok((zone, rr))
}

/// Everything one order needs.
pub struct Order<'a> {
    pub directory: String,
    pub key: AccountKey,
    pub email: String,
    pub names: Vec<String>,
    pub provider: &'a dyn Provider,
    pub dns_wait: Duration,
    pub poll_interval: Duration,
}

/// The result: the chain (PEM); the key stays in certrenew's pending dir.
pub struct Issued {
    pub chain_pem: Vec<u8>,
    pub account_url: String,
}

/// Runs one order to the end. The certificate request comes from
/// `certrenew::csr_create` (its key is written to the pending directory).
pub async fn obtain(o: Order<'_>) -> Result<Issued, String> {
    let thumb = o.key.thumbprint();
    let mut c = Client::new(&o.directory, o.key).await?;
    let account_url = c.account(&o.email).await?;
    let ids: Vec<Value> = o
        .names
        .iter()
        .map(|n| json!({"type": "dns", "value": n}))
        .collect();
    let url = c.dir["newOrder"].as_str().unwrap_or("").to_owned();
    let r = c
        .post(&url, Some(&json!({"identifiers": ids})), None)
        .await?;
    if r.status != 201 {
        return Err(format!("order: {}", problem(&r)));
    }
    let order_url = r.location.clone().ok_or("order: no Location")?;
    let order = r.json();
    let zones = o
        .provider
        .zones()
        .await
        .map_err(|e| format!("DNS account: {e}"))?;
    // Authorizations: write every TXT record, then answer the challenges.
    let mut todo: Vec<(String, String, String, String, String)> = Vec::new(); // authz, chal, zone, rr, value
    for a in order["authorizations"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let authz_url = a.as_str().unwrap_or("").to_owned();
        let r = c.post(&authz_url, None, None).await?;
        let authz = r.json();
        if authz["status"].as_str() == Some("valid") {
            continue;
        }
        let name = authz["identifier"]["value"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let chal = authz["challenges"]
            .as_array()
            .and_then(|l| {
                l.iter()
                    .find(|x| x["type"].as_str() == Some("dns-01"))
                    .cloned()
            })
            .ok_or_else(|| format!("{name}: no dns-01 challenge offered"))?;
        let (zone, rr) = challenge_record(&name, &zones)?;
        let value = dns01_value(chal["token"].as_str().unwrap_or(""), &thumb);
        todo.push((
            authz_url,
            chal["url"].as_str().unwrap_or("").to_owned(),
            zone,
            rr,
            value,
        ));
    }
    let mut written: Vec<(String, String, String)> = Vec::new();
    let r = async {
        for (_, _, zone, rr, value) in &todo {
            o.provider
                .create(zone, rr, "TXT", value, 600)
                .await
                .map_err(|e| format!("TXT {rr}.{zone}: {e}"))?;
            written.push((zone.clone(), rr.clone(), value.clone()));
        }
        if !todo.is_empty() {
            tokio::time::sleep(o.dns_wait).await;
        }
        for (_, chal_url, ..) in &todo {
            let r = c.post(chal_url, Some(&json!({})), None).await?;
            if r.status != 200 {
                return Err(format!("challenge: {}", problem(&r)));
            }
        }
        for (authz_url, ..) in &todo {
            let v = c.poll(authz_url, o.poll_interval).await?;
            if v["status"].as_str() != Some("valid") {
                let why = v["challenges"]
                    .as_array()
                    .and_then(|l| {
                        l.iter()
                            .find_map(|x| x["error"]["detail"].as_str().map(str::to_owned))
                    })
                    .unwrap_or_else(|| v["status"].to_string());
                return Err(format!(
                    "{}: {why}",
                    v["identifier"]["value"].as_str().unwrap_or("")
                ));
            }
        }
        Ok(())
    }
    .await;
    cleanup(o.provider, &written).await;
    r?;
    // Finalize with a request whose key stays on this server.
    let csr_pem = crate::certrenew::csr_create(&o.names)?;
    let csr_der = {
        let b64: String = csr_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        base64::decode(b64.trim()).map_err(|_| "CSR: not PEM".to_owned())?
    };
    let fin = order["finalize"].as_str().unwrap_or("").to_owned();
    let r = c
        .post(&fin, Some(&json!({"csr": b64u(&csr_der)})), None)
        .await?;
    if r.status != 200 {
        crate::certrenew::discard_pending();
        return Err(format!("finalize: {}", problem(&r)));
    }
    let done = match c.poll(&order_url, o.poll_interval).await {
        Ok(v) => v,
        Err(e) => {
            crate::certrenew::discard_pending();
            return Err(e);
        }
    };
    let Some(cert_url) = done["certificate"]
        .as_str()
        .filter(|_| done["status"] == "valid")
    else {
        crate::certrenew::discard_pending();
        return Err(format!("order ended {}", done["status"]));
    };
    let cert_url = cert_url.to_owned();
    let r = c
        .post(&cert_url, None, Some("application/pem-certificate-chain"))
        .await?;
    if r.status != 200 {
        crate::certrenew::discard_pending();
        return Err(format!("certificate: {}", problem(&r)));
    }
    Ok(Issued {
        chain_pem: r.body,
        account_url,
    })
}

async fn cleanup(p: &dyn Provider, written: &[(String, String, String)]) {
    for (zone, rr, value) in written {
        match p.get(zone, rr, "TXT").await {
            Ok(recs) => {
                for rec in recs.iter().filter(|r| r.value.trim_matches('"') == value) {
                    if let Err(e) = p.delete(zone, rec).await {
                        log::warn!("ACME: could not remove TXT {rr}.{zone}: {e}");
                    }
                }
            }
            Err(e) => log::warn!("ACME: could not list TXT {rr}.{zone}: {e}"),
        }
    }
}

// ------------------------------------------------------------------ renewal

lazy_static::lazy_static! {
    static ref RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::new(());
}

#[cfg(test)]
lazy_static::lazy_static! {
    /// Tests: the DNS provider instead of the DDNS account's real one.
    pub static ref TEST_PROVIDER: std::sync::Mutex<Option<std::sync::Arc<dyn Provider>>> = Default::default();
}

/// Whether the certificate in use needs a new one: ≤ 30 days left, or it
/// does not cover the configured names.
pub fn due(cfg: &Config) -> bool {
    let (cert, _) = crate::listener::tls_paths();
    let Some(info) = crate::certmgr::load_chain(&cert)
        .ok()
        .and_then(|c| c.first().and_then(|d| crate::certmgr::parse(d)))
    else {
        return true;
    };
    let days = (info.not_after - chrono::Utc::now().timestamp()) / 86400;
    days <= RENEW_DAYS || cfg.names.iter().any(|n| !info.names.contains(n))
}

async fn provider(db: &Database, ddns_id: i64) -> Result<std::sync::Arc<dyn Provider>, String> {
    #[cfg(test)]
    if let Some(p) = TEST_PROVIDER.lock().unwrap().clone() {
        return Ok(p);
    }
    let all = crate::ddns::load_all(db).await.map_err(|e| e.to_string())?;
    let c = all
        .into_iter()
        .find(|c| c.id == ddns_id)
        .ok_or("the DDNS configuration was removed")?;
    crate::ddns::provider_for(db, &c)
        .await
        .map(std::sync::Arc::from)
}

/// The ACME account key, kept through `crate::secret` and made on first use.
///
/// ACME 账号密钥，经 `crate::secret` 保存，首次使用时生成。
async fn account_key(db: &Database) -> Result<AccountKey, String> {
    if let Some(s) = crate::secret::get(db, ACCOUNT_SECRET)
        .await
        .map_err(|e| e.to_string())?
    {
        let raw = base64::decode(s.trim()).map_err(|_| "stored account key unreadable")?;
        return AccountKey::from_pkcs8(&raw);
    }
    let (k, pkcs8) = AccountKey::generate()?;
    crate::secret::put(db, ACCOUNT_SECRET, &base64::encode(&pkcs8))
        .await
        .map_err(|e| e.to_string())?;
    Ok(k)
}

/// One renewal: order, check, publish. `by` names who started it.
pub async fn renew(state: &QrdState, by: &str) -> Result<String, String> {
    let Ok(_g) = RUNNING.try_lock() else {
        return Err("acme_busy".into());
    };
    let db = &state.db;
    let cfg = config(db).await;
    if !cfg.confirmed || cfg.names.is_empty() {
        return Err("acme_unconfigured".into());
    }
    let (cert, _) = crate::listener::tls_paths();
    if crate::certmgr::api_source(&cert) == "env" {
        return Err("env_locked".into());
    }
    if crate::certrenew::pending_name().is_some() {
        return Err("pending_in_progress".into());
    }
    let mut st = self::state(db).await;
    st.last_run = chrono::Utc::now().timestamp();
    let r = renew_inner(db, &cfg).await;
    match &r {
        Ok((issued, change)) => {
            st.fails = 0;
            st.last_ok = st.last_run;
            st.last_error.clear();
            st.account_url = issued.account_url.clone();
            crate::certrenew::record_event(
                db,
                "acme",
                "api",
                &change.from_fp,
                &change.to_fp,
                &change.not_after,
                by,
                "ok",
                &change.note,
            )
            .await;
            qrd::record_server_alarm(
                state,
                crate::certrenew::ALARM_CERT_CHANGED,
                json!({"cert": "api", "kind": "acme", "from_fp": change.from_fp, "to_fp": change.to_fp,
                       "not_after": change.not_after, "by": by}),
                format!("【QRDesk】账号接口证书已由 ACME 续签（{}，有效期至 {}）", change.name, change.not_after),
                String::new(),
            )
            .await;
        }
        Err(e) => {
            st.fails += 1;
            st.last_error = e.chars().take(500).collect();
            crate::certrenew::record_event(
                db,
                "acme",
                "api",
                "",
                "",
                "",
                by,
                "failed",
                &st.last_error,
            )
            .await;
            if st.fails == FAILS_BEFORE_ALARM {
                qrd::record_server_alarm(
                    state,
                    ALARM_ACME_FAILED,
                    json!({"fails": st.fails, "error": st.last_error}),
                    format!(
                        "【QRDesk】ACME 证书续签已连续失败 {} 次：{}",
                        st.fails, st.last_error
                    ),
                    String::new(),
                )
                .await;
            }
        }
    }
    save_state(db, &st).await;
    r.map(|(_, c)| format!("{} {}", c.name, c.to_fp))
}

/// Order, check as an upload would be, then publish. A failed check or publish discards the pending
/// key, so nothing half-made goes live.
///
/// 申请证书，按上传的同一套检查，再发布；检查或发布失败就丢弃待用密钥，半成品不会上线。
async fn renew_inner(
    db: &Database,
    cfg: &Config,
) -> Result<(Issued, crate::certrenew::Change), String> {
    let p = provider(db, cfg.ddns_id).await?;
    let key = account_key(db).await?;
    let issued = obtain(Order {
        directory: cfg.directory_url(),
        key,
        email: cfg.email.clone(),
        names: cfg.names.clone(),
        provider: p.as_ref(),
        dns_wait: Duration::from_secs(cfg.dns_wait_secs),
        poll_interval: if cfg!(test) {
            Duration::from_millis(50)
        } else {
            Duration::from_secs(3)
        },
    })
    .await?;
    if let Err(checks) = crate::certrenew::upload(&issued.chain_pem) {
        crate::certrenew::discard_pending();
        let failed: Vec<String> = checks
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|c| c["ok"] == false)
                    .map(|c| {
                        format!(
                            "{}: {}",
                            c["id"].as_str().unwrap_or(""),
                            c["detail"].as_str().unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        return Err(format!("check: {}", failed.join("; ")));
    }
    match crate::certrenew::publish().await {
        Ok(c) => Ok((issued, c)),
        Err((code, detail)) => {
            crate::certrenew::discard_pending();
            Err(format!("{code} {detail}").trim().to_owned())
        }
    }
}

/// Start-up: public trust from the saved confirmation; then once a day
/// (first check 5 minutes after start) renew when due. Not on a backup server.
pub fn spawn(state: QrdState) {
    tokio::spawn(async move {
        let c = config(&state.db).await;
        crate::certrenew::set_public_trust(c.confirmed);
        tokio::time::sleep(Duration::from_secs(300)).await;
        loop {
            let c = config(&state.db).await;
            if c.enabled && c.confirmed && !crate::cluster::is_backup() && due(&c) {
                match renew(&state, "acme").await {
                    Ok(m) => log::info!("ACME: certificate renewed: {m}"),
                    Err(e) => log::warn!("ACME: renewal failed: {e}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(86400)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_values() {
        let z = vec!["example.com".to_owned(), "sub.example.com".to_owned()];
        assert_eq!(
            challenge_record("example.com", &z).unwrap(),
            ("example.com".into(), "_acme-challenge".into())
        );
        assert_eq!(
            challenge_record("*.a.example.com", &z).unwrap(),
            ("example.com".into(), "_acme-challenge.a".into())
        );
        assert_eq!(
            challenge_record("x.sub.example.com", &z).unwrap(),
            ("sub.example.com".into(), "_acme-challenge.x".into())
        );
        assert!(challenge_record("example.org", &z).is_err());
        // RFC 8555 §8.4: base64url(SHA-256(keyAuthorization)), no padding.
        let v = dns01_value("tok", "thumb");
        assert_eq!(v.len(), 43);
        assert!(!v.contains('='));
    }

    #[test]
    fn jws_verifies() {
        let (k, _) = AccountKey::generate().unwrap();
        let j = k
            .jws("https://x/acct", "n1", None, Some(&json!({"a": 1})))
            .unwrap();
        let input = format!(
            "{}.{}",
            j["protected"].as_str().unwrap(),
            j["payload"].as_str().unwrap()
        );
        let sig = base64::decode_config(j["signature"].as_str().unwrap(), base64::URL_SAFE_NO_PAD)
            .unwrap();
        let pk = k.pair.public_key().as_ref().to_vec();
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, pk)
            .verify(input.as_bytes(), &sig)
            .unwrap();
        assert_eq!(k.thumbprint().len(), 43);
    }
}
