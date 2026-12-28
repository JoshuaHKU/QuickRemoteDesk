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

use crate::certmgr::Slot;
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

/// The `qrd_config` rows with the settings and the state of `slot`.
fn rows_of(slot: Slot) -> (&'static str, &'static str) {
    match slot {
        Slot::Api => ("@acme", "@acme_state"),
        Slot::Web => ("@acme_web", "@acme_web_state"),
    }
}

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

    /// Whether the CA is a test environment, whose certificates nobody trusts.
    ///
    /// 这个 CA 是否为测试环境；它签发的证书没有人信任。
    fn is_staging(&self) -> bool {
        matches!(self.directory.as_str(), "staging" | "")
            || cfg!(test) && self.directory.contains("/staging/")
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
    config_for(Slot::Api, db).await
}

/// [`config`] for `slot`. The entrance's certificate is for `QRD_WEB_HOST`
/// alone unless told otherwise, and needs none of the confirmations: they are
/// about clients of the API.
///
/// `slot` 的 [`config`]。没有另行设置时，网页入口的证书只为 `QRD_WEB_HOST` 一个名字申请；它不需要那
/// 些确认，确认的内容都是关于账号接口的客户端的。
pub async fn config_for(slot: Slot, db: &Database) -> Config {
    let mut c = read_row(db, rows_of(slot).0)
        .await
        .map(|v| Config::from_json(&v))
        .unwrap_or_else(|| Config {
            directory: "staging".into(),
            dns_wait_secs: DNS_WAIT_SECS,
            ..Default::default()
        });
    if slot == Slot::Web {
        if c.names.is_empty() {
            c.names.extend(crate::switches::web_host());
        }
        c.confirmed = true;
    }
    c
}

/// Whether a certificate for `names` will do for the entrance's own host. Said
/// before anything is ordered: the CA would issue it, and nobody could use it.
///
/// 为 `names` 申请的证书能否用于网页入口自己的主机名。要在下单前判断：CA 照样会签发，只是没人用得
/// 上。
fn web_host_covered(names: &[String]) -> Result<(), (&'static str, String)> {
    let host = crate::switches::web_host().ok_or(("web_bad_settings", String::new()))?;
    if names.iter().any(|n| crate::certmgr::covers(n, &host)) {
        return Ok(());
    }
    let detail = format!("{} / {host}", names.join(", "));
    Err(("web_host_not_covered", detail))
}

/// Whether the entrance may start as it is set up: a host of its own, and one
/// that the certificate to be renewed for it covers.
///
/// 以当前设置能否启动网页入口：有自己专用的主机名，且将要续签的证书覆盖它。
pub(crate) async fn web_may_start(db: &Database) -> Result<(), (&'static str, String)> {
    let host = crate::switches::web_host().ok_or(("web_bad_settings", String::new()))?;
    crate::certmgr::web_host_free(db, &host).await?;
    let c = config_for(Slot::Web, db).await;
    if c.enabled && !Slot::Web.locked() {
        web_host_covered(&c.names)?;
    }
    Ok(())
}

/// What the names of an order for the entrance must be: good for its host, which
/// nothing else uses, and no other host among them.
///
/// 为网页入口下单的名字要满足：覆盖它的主机名，该主机名没有别的用途，且不夹带其他主机名。
async fn web_names_ok(db: &Database, names: &[String]) -> Result<(), (&'static str, String)> {
    let host = crate::switches::web_host().ok_or(("web_bad_settings", String::new()))?;
    web_host_covered(names)?;
    crate::certmgr::web_host_free(db, &host).await?;
    crate::certmgr::web_names_free(db, names, &host).await
}

/// Validates and saves; public trust follows the confirmation.
pub async fn save(db: &Database, c: &Config, by: &str) -> Result<(), (&'static str, String)> {
    save_for(Slot::Api, db, c, by).await
}

/// [`save`] for `slot`; the entrance's settings leave the API's trust alone.
///
/// 保存 `slot` 的设置（[`save`]）；网页入口的设置不影响账号接口信任哪些 CA。
pub async fn save_for(
    slot: Slot,
    db: &Database,
    c: &Config,
    by: &str,
) -> Result<(), (&'static str, String)> {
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
        if slot == Slot::Web {
            web_names_ok(db, &c.names).await?;
        }
    }
    write_row(db, rows_of(slot).0, &c.to_json(), by)
        .await
        .map_err(|e| ("db", e.to_string()))?;
    match slot {
        Slot::Api => crate::certrenew::set_public_trust(c.confirmed),
        // New settings start afresh: earlier failures do not hold them back.
        Slot::Web => {
            let old = state(slot, db).await;
            let new = State {
                last_run: old.last_run,
                last_ok: old.last_ok,
                account_url: old.account_url,
                ..Default::default()
            };
            save_state(slot, db, &new).await;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct State {
    pub last_run: i64,
    pub last_ok: i64,
    pub fails: i64,
    pub last_error: String,
    pub account_url: String,
    /// Orders in a row (the entrance's only) that came to nothing.
    pub lost_orders: i64,
    /// When a run with the CA's test environment last went through.
    pub test_ok: i64,
}

async fn state(slot: Slot, db: &Database) -> State {
    let v = read_row(db, rows_of(slot).1).await.unwrap_or(Value::Null);
    State {
        last_run: v["last_run"].as_i64().unwrap_or(0),
        last_ok: v["last_ok"].as_i64().unwrap_or(0),
        fails: v["fails"].as_i64().unwrap_or(0),
        last_error: v["last_error"].as_str().unwrap_or("").to_owned(),
        account_url: v["account_url"].as_str().unwrap_or("").to_owned(),
        lost_orders: v["lost_orders"].as_i64().unwrap_or(0),
        test_ok: v["test_ok"].as_i64().unwrap_or(0),
    }
}

async fn save_state(slot: Slot, db: &Database, s: &State) {
    let v = json!({"last_run": s.last_run, "last_ok": s.last_ok, "fails": s.fails,
                   "last_error": s.last_error, "account_url": s.account_url,
                   "lost_orders": s.lost_orders, "test_ok": s.test_ok});
    let _ = write_row(db, rows_of(slot).1, &v, "acme").await;
}

/// Settings and state of `slot` for the console; no key and no account address.
async fn slot_view(slot: Slot, db: &Database) -> Value {
    let c = config_for(slot, db).await;
    let s = state(slot, db).await;
    // Issued, but not in use yet: that part is tried again without a new order.
    let waiting =
        slot == Slot::Web && crate::certrenew::issued(slot, &c.names, &c.directory_url()).is_some();
    json!({
        "issued_waiting": waiting,
        "config": c.to_json(),
        "state": {"last_run": s.last_run, "last_ok": s.last_ok, "fails": s.fails, "last_error": s.last_error,
                  "account": !s.account_url.is_empty(), "test_ok": s.test_ok},
    })
}

/// The page: settings, state, the DNS accounts that can be used.
pub async fn view(db: &Database) -> Value {
    let ddns: Vec<Value> = crate::ddns::load_all(db)
        .await
        .unwrap_or_default()
        .iter()
        .map(|d| json!({"id": d.id, "name": d.name, "provider": d.provider}))
        .collect();
    let mut v = slot_view(Slot::Api, db).await;
    v["ddns"] = json!(ddns);
    v["running"] = json!(RUNNING.try_lock().is_err());
    if crate::switches::web() {
        v["web"] = slot_view(Slot::Web, db).await;
        v["web"]["locked"] = json!(Slot::Web.locked());
        v["web"]["pending"] = json!(crate::certrenew::has_pending(Slot::Web));
    }
    v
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
    /// Whose pending directory the new key goes to.
    pub slot: Slot,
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
    let csr_pem = crate::certrenew::csr_create_for(o.slot, &o.names)?;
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
        crate::certrenew::discard_pending_for(o.slot);
        return Err(format!("finalize: {}", problem(&r)));
    }
    let done = match c.poll(&order_url, o.poll_interval).await {
        Ok(v) => v,
        Err(e) => {
            crate::certrenew::discard_pending_for(o.slot);
            return Err(e);
        }
    };
    let Some(cert_url) = done["certificate"]
        .as_str()
        .filter(|_| done["status"] == "valid")
    else {
        crate::certrenew::discard_pending_for(o.slot);
        return Err(format!("order ended {}", done["status"]));
    };
    let cert_url = cert_url.to_owned();
    // It is issued by now and counts against the CA's quota, so the entrance asks for it again
    // before giving it up.
    let mut tries = if o.slot == Slot::Web { 5 } else { 1 };
    let r = loop {
        tries -= 1;
        let r = c
            .post(&cert_url, None, Some("application/pem-certificate-chain"))
            .await;
        match r {
            Ok(r) if r.status == 200 || tries == 0 => break r,
            Err(e) if tries == 0 => return Err(e),
            _ => tokio::time::sleep(o.poll_interval).await,
        }
    };
    if r.status != 200 {
        crate::certrenew::discard_pending_for(o.slot);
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
    pub(crate) static ref RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::new(());
}

#[cfg(test)]
lazy_static::lazy_static! {
    /// Tests: the DNS provider instead of the DDNS account's real one.
    pub static ref TEST_PROVIDER: std::sync::Mutex<Option<std::sync::Arc<dyn Provider>>> = Default::default();
}

/// Whether the certificate in use needs a new one: ≤ 30 days left, or it
/// does not cover the configured names.
pub fn due(cfg: &Config) -> bool {
    due_for(Slot::Api, cfg)
}

/// [`due`] for `slot`. The entrance renews with a third of the certificate's life
/// left, whatever that life is: public certificates are getting shorter.
///
/// 网页入口在证书剩三分之一寿命时续期，不写死天数，因为公共证书的有效期正在缩短。
pub fn due_for(slot: Slot, cfg: &Config) -> bool {
    let (cert, _) = slot.paths();
    let Some(info) = crate::certmgr::load_chain(&cert)
        .ok()
        .and_then(|c| c.first().and_then(|d| crate::certmgr::parse(d)))
    else {
        return true;
    };
    let now = chrono::Utc::now().timestamp();
    let soon = match slot {
        Slot::Api => (info.not_after - now) / 86400 <= RENEW_DAYS,
        Slot::Web => crate::certmgr::third_left(info.not_before, info.not_after, now),
    };
    soon || cfg.names.iter().any(|n| !info.names.contains(n))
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
    renew_for(Slot::Api, state, by).await
}

/// [`renew`] for `slot`. One renewal at a time, for both certificates together. An order that came
/// to nothing is counted: [`retry_after`] waits longer because of it.
///
/// 对 `slot` 执行 [`renew`]。两张证书合起来同一时刻只续一张。下了单却没有结果的要计数，
/// [`retry_after`] 据此延长等待。
pub async fn renew_for(slot: Slot, state: &QrdState, by: &str) -> Result<String, String> {
    let Ok(_g) = RUNNING.try_lock() else {
        return Err(BUSY.into());
    };
    let db = &state.db;
    let cfg = config_for(slot, db).await;
    if !cfg.confirmed || cfg.names.is_empty() {
        return Err("acme_unconfigured".into());
    }
    if slot.locked() {
        return Err("env_locked".into());
    }
    // Only the API's request can be a person's; nobody makes one by hand for
    // the entrance, so what is left there is from a renewal that was cut off.
    if slot == Slot::Api && crate::certrenew::pending_name().is_some() {
        return Err("pending_in_progress".into());
    }
    let mut st = self::state(slot, db).await;
    st.last_run = chrono::Utc::now().timestamp();
    let mut ordered = false;
    let r = match may_order(slot, db, &cfg).await {
        Ok(()) => renew_inner(slot, db, &cfg, &mut ordered).await,
        Err(e) => Err(e),
    };
    st.lost_orders = match &r {
        Err(e) if ordered && e != TEST_OK => st.lost_orders + 1,
        Err(_) if !ordered => st.lost_orders,
        _ => 0,
    };
    match &r {
        // The test environment has done all it can: its certificates are not trusted, so none is
        // put into service.
        Err(e) if e == TEST_OK => {
            st.fails = 0;
            st.last_error.clear();
            st.test_ok = st.last_run;
            crate::certrenew::record_event(
                db,
                "acme",
                slot.as_str(),
                "",
                "",
                "",
                by,
                "ok",
                "staging",
            )
            .await;
        }
        Ok((account_url, change)) => {
            st.fails = 0;
            st.last_ok = st.last_run;
            st.last_error.clear();
            if let Some(u) = account_url {
                st.account_url = u.clone();
            }
            crate::certrenew::record_event(
                db,
                "acme",
                slot.as_str(),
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
                json!({"cert": slot.as_str(), "kind": "acme", "from_fp": change.from_fp, "to_fp": change.to_fp,
                       "not_after": change.not_after, "by": by}),
                format!("【QRDesk】{}证书已由 ACME 续签（{}，有效期至 {}）", what(slot), change.name, change.not_after),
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
                slot.as_str(),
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
                    json!({"cert": slot.as_str(), "fails": st.fails, "error": st.last_error}),
                    format!(
                        "【QRDesk】{}证书的 ACME 续签已连续失败 {} 次：{}",
                        what(slot),
                        st.fails,
                        st.last_error
                    ),
                    String::new(),
                )
                .await;
            }
        }
    }
    save_state(slot, db, &st).await;
    r.map(|(_, c)| format!("{} {}", c.name, c.to_fp))
}

/// Gives up what was issued for the entrance and could not be put into service, with
/// its key; `false` if there is nothing. Not during a run, which works on it. The
/// count of lost orders stays, so the next order still waits its time. The directory
/// is compared first: were it the API's, the API's request would go.
///
/// 放弃已为网页入口签发但一直启用不了的证书，连同私钥；没有可放弃的返回 `false`。续签进行中不能
/// 放弃，因为它正在用。白费的订单数不清零，下一次下单仍要等够时间。先核对目录：如果它其实是账号
/// 接口的目录，删掉的就会是账号接口的请求。
pub(crate) fn discard_web() -> Result<bool, (&'static str, String)> {
    let Ok(_g) = RUNNING.try_lock() else {
        return Err((BUSY, String::new()));
    };
    if let Some(dirs) = crate::certmgr::web_dir_conflict() {
        return Err(("web_dir_conflict", dirs));
    }
    Ok(crate::certrenew::discard_pending_for(Slot::Web))
}

/// What a run ends with that went through up to a certificate of the CA's test environment.
pub(crate) const TEST_OK: &str = "acme_test_ok";

/// What has to be right before the entrance's certificate is ordered: an order that cannot end
/// in service costs one of the few the CA grants, and publishes the name for ever. The directory
/// is compared again because a link may have changed since the start.
///
/// 为网页入口下单前必须成立的条件。用不上的订单会白白占掉 CA 有限的额度，还会永久公开域名。
/// 目录要再核对一次，因为启动之后符号链接可能变了。
async fn may_order(slot: Slot, db: &Database, cfg: &Config) -> Result<(), String> {
    if slot == Slot::Api {
        return Ok(());
    }
    if let Some(dirs) = crate::certmgr::web_dir_conflict() {
        return Err(format!("web_dir_conflict {dirs}"));
    }
    web_names_ok(db, &cfg.names)
        .await
        .map_err(|(code, detail)| format!("{code} {detail}").trim().to_owned())?;
    crate::listener::web_port_ready().await
}

/// Order, check as an upload would be, then publish; the URL of the ACME account if there was an
/// order, which `ordered` tells too. After a failed check or publish nothing half-made goes live:
/// the API's pending key is discarded; the entrance's is kept with what was issued for it, and
/// the next run starts from there.
///
/// 申请证书，按上传的同一套检查，再发布。检查或发布失败时，半成品不会上线：账号接口的待用密钥直接
/// 丢弃；网页入口的连同已签的证书一起保留，下次从这里接着做，不重新下单。
async fn renew_inner(
    slot: Slot,
    db: &Database,
    cfg: &Config,
    ordered: &mut bool,
) -> Result<(Option<String>, crate::certrenew::Change), String> {
    let directory = cfg.directory_url();
    if slot == Slot::Web {
        if let Some(pem) = crate::certrenew::issued(slot, &cfg.names, &directory) {
            log::info!("ACME: putting the certificate issued earlier into service, no new order");
            return put_in_service(slot, cfg, &pem).await.map(|c| (None, c));
        }
    }
    let p = provider(db, cfg.ddns_id).await?;
    let key = account_key(db).await?;
    *ordered = true;
    let issued = obtain(Order {
        slot,
        directory: directory.clone(),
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
    if slot == Slot::Web {
        if let Err(e) = crate::certrenew::keep_issued(slot, &issued.chain_pem, &directory) {
            log::warn!("ACME: the new certificate could not be kept for later: {e}");
        }
    }
    let c = put_in_service(slot, cfg, &issued.chain_pem).await?;
    Ok((Some(issued.account_url), c))
}

/// Checks a chain issued for the pending key and publishes it. On failure the API's request is
/// dropped; the entrance's is kept, because putting the same certificate into service again costs
/// no new order. A test certificate that fails only for its CA is the expected end of a test run.
///
/// 检查为等待中的密钥签发的证书链，然后发布。失败时账号接口的申请作废；网页入口的留着，因为再次启用
/// 同一张证书不用重新下单。测试证书如果只有 CA 一项不过，就是试跑的正常结果。
async fn put_in_service(
    slot: Slot,
    cfg: &Config,
    chain_pem: &[u8],
) -> Result<crate::certrenew::Change, String> {
    if let Err(checks) = crate::certrenew::upload_for(slot, chain_pem) {
        let bad = |c: &&Value| c["ok"] == false;
        let only_ca = checks
            .as_array()
            .is_some_and(|a| a.iter().filter(bad).all(|c| c["id"] == "ca"));
        let test_ok = slot == Slot::Web && cfg.is_staging() && only_ca;
        if slot == Slot::Api || test_ok {
            crate::certrenew::discard_pending_for(slot);
        }
        if test_ok {
            return Err(TEST_OK.to_owned());
        }
        let failed: Vec<String> = checks
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(bad)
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
    match crate::certrenew::publish_for(slot).await {
        Ok(c) => Ok(c),
        Err((code, detail)) => {
            if slot == Slot::Api {
                crate::certrenew::discard_pending_for(slot);
            }
            Err(format!("{code} {detail}").trim().to_owned())
        }
    }
}

/// The certificate's name in messages.
fn what(slot: Slot) -> &'static str {
    match slot {
        Slot::Api => "账号接口",
        Slot::Web => "浏览器控制",
    }
}

/// How long after the last run the entrance's next one waits. An order that came to nothing is
/// repeated ever later, so that a lasting fault does not use up the CA's quota. What costs no
/// order (putting an issued certificate into service, a port in use) is tried again soon.
///
/// 网页入口上次续签后隔多久再试。下单后没有结果的，间隔越来越长，免得持续的故障用光签发额度；
/// 不用下单的（启用已签发的证书、端口被占）很快就再试。
fn retry_after(lost_orders: i64, issued: bool) -> Duration {
    if issued || lost_orders <= 0 {
        return WEB_RETRY;
    }
    (WEB_CHECK_EVERY * 2u32.pow(lost_orders.clamp(1, 8) as u32 - 1)).min(WEB_RETRY_MAX)
}

/// One look at the entrance's certificate; how long until the next.
///
/// 检查一次网页入口的证书，返回多久之后再查。
pub(crate) async fn web_round(state: &QrdState) -> Duration {
    let slot = Slot::Web;
    let c = config_for(slot, &state.db).await;
    let st = self::state(slot, &state.db).await;
    if !c.enabled
        || c.names.is_empty()
        || slot.locked()
        || crate::cluster::is_backup()
        || !due_for(slot, &c)
        // Once is enough to try the flow.
        || c.is_staging() && st.test_ok > 0
    {
        return WEB_CHECK_EVERY;
    }
    let kept = || crate::certrenew::issued(slot, &c.names, &c.directory_url()).is_some();
    if st.fails > 0 {
        let past = chrono::Utc::now().timestamp() - st.last_run;
        let wait = retry_after(st.lost_orders, kept()).as_secs() as i64;
        // A clock that was set back must not hold it up for longer than that.
        if (0..wait).contains(&past) {
            return Duration::from_secs((wait - past) as u64).min(WEB_CHECK_EVERY);
        }
    }
    match renew_for(slot, state, "acme").await {
        Ok(m) => log::info!("ACME: browser entrance certificate renewed: {m}"),
        Err(e) if e == TEST_OK => log::info!("ACME: browser entrance: the test run went through"),
        Err(e) if e == BUSY => return BUSY_RETRY,
        Err(e) => {
            log::warn!("ACME: browser entrance renewal failed: {e}");
            let lost = self::state(slot, &state.db).await.lost_orders;
            return retry_after(lost, kept()).min(WEB_CHECK_EVERY);
        }
    }
    WEB_CHECK_EVERY
}

/// The entrance's certificate, looked at twice a day from `WEB_CHECK_FIRST` after the start.
fn spawn_web(state: QrdState) {
    tokio::spawn(async move {
        tokio::time::sleep(WEB_CHECK_FIRST).await;
        loop {
            let next = web_round(&state).await;
            tokio::time::sleep(next).await;
        }
    });
}

const WEB_CHECK_FIRST: Duration = Duration::from_secs(240);
const WEB_CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
const WEB_RETRY: Duration = Duration::from_secs(3 * 3600);
const WEB_RETRY_MAX: Duration = Duration::from_secs(72 * 3600);
/// The other certificate is being renewed.
const BUSY: &str = "acme_busy";
const BUSY_RETRY: Duration = Duration::from_secs(300);

/// One look at the API's certificate; how long until the next.
///
/// 检查一次账号接口的证书，返回多久之后再查。
pub(crate) async fn api_round(state: &QrdState) -> Duration {
    let c = config(&state.db).await;
    if c.enabled && c.confirmed && !crate::cluster::is_backup() && due(&c) {
        match renew(state, "acme").await {
            Ok(m) => log::info!("ACME: certificate renewed: {m}"),
            // Not a day later: the entrance's renewal may hold the lock right then every day.
            Err(e) if e == BUSY => return BUSY_RETRY,
            Err(e) => log::warn!("ACME: renewal failed: {e}"),
        }
    }
    Duration::from_secs(86400)
}

/// Start-up: public trust from the saved confirmation; then once a day
/// (first check 5 minutes after start) renew when due. Not on a backup server.
pub fn spawn(state: QrdState) {
    if crate::switches::web() {
        spawn_web(state.clone());
    }
    tokio::spawn(async move {
        let c = config(&state.db).await;
        crate::certrenew::set_public_trust(c.confirmed);
        tokio::time::sleep(Duration::from_secs(300)).await;
        loop {
            let next = api_round(&state).await;
            tokio::time::sleep(next).await;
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
    fn lost_orders_are_repeated_ever_later() {
        let h = |lost, issued| retry_after(lost, issued).as_secs() / 3600;
        assert_eq!([1, 2, 3, 4, 99].map(|n| h(n, false)), [12, 24, 48, 72, 72]);
        assert_eq!((h(0, false), h(9, true)), (3, 3), "nothing to order");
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
