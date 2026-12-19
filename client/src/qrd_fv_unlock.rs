//! QRDesk doc 54: unlock a FileVault Mac that stopped at its pre-boot screen.
//!
//! A FileVault Mac restarted without `fdesetup authrestart` waits at the
//! pre-boot unlock screen, where nothing of ours runs. macOS 26 lets an SSH
//! login unlock it there (`sshd-fvunlock`), if Remote Login is on.
//!
//! Host side (macOS): while online, the host reports in its PeerInfo
//! (`platform_additions`, inside the authenticated, encrypted session) whether
//! pre-boot SSH unlock is on (`qrd_fvssh`), the pre-boot host keys
//! (`qrd_fvssh_keys`, the same keys as the running sshd: doc 54 §9) and its
//! LAN addresses (`qrd_lan_addrs`).
//!
//! Controller side: [`remember`] keeps that per device in
//! `qrd_fv_peers.json` (no password, ever). When a connection to such a device
//! fails because it is offline, the UI calls [`start_probe`]: we connect to
//! port 22 on the remembered addresses and finish the SSH key exchange only.
//! The Mac counts as "probably locked" when (1) the server says it is offline,
//! (2) its SSH answers and (3) the host key matches the reported one (doc 54
//! §5.3: the locked sshd gives no other sign before authentication). Nothing is
//! authenticated while probing -- not even an empty password: the pre-boot sshd
//! counts that as a failed unlock (doc 54 §9.2).
//!
//! The user then types the password once ([`start_unlock`]). It goes to that
//! one SSH connection only, after the host key matched again, and is wiped
//! afterwards. Whether the Mac was locked (`System successfully unlocked`) or
//! already running (the login just succeeds; we open no channel and run
//! nothing), the password only reached the Mac itself. Then we wait for the
//! device to come online and the UI reconnects.

use hbb_common::{config::Config, log, tokio};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const STORE_FILE: &str = "qrd_fv_peers.json";
/// A record not refreshed by a session for this long is ignored (doc 54 §5.2).
const MAX_AGE_SECS: u64 = 90 * 24 * 3600;
/// At most this many addresses per device are kept and probed.
const MAX_ADDRS: usize = 4;
/// At most this many host keys per device.
const MAX_KEYS: usize = 4;
const SSH_PORT: u16 = 22;
/// TCP connect per address while probing.
const PROBE_CONNECT: Duration = Duration::from_secs(2);
/// SSH key exchange.
const HANDSHAKE: Duration = Duration::from_secs(6);
/// How long we wait for the answer to the password. The pre-boot sshd does
/// not answer an unlock that worked with "success": it hangs or drops the
/// connection while the Mac boots on (b68 test, doc 54 §11). Only a clear
/// "failure" means a wrong password; silence after this long means "sent".
const AUTH_WAIT: Duration = Duration::from_secs(10);
/// How long we wait for the unlocked Mac to show up online (doc 54 §9.1:
/// QRDesk starts 2 s after the unlock, online some 15 s later).
const ONLINE_WAIT: Duration = Duration::from_secs(120);
const ONLINE_POLL: Duration = Duration::from_secs(3);

/// Failed unlocks per device: this many within the window lock it out
/// (the same numbers as the secure restart, `qrd_restart`; doc 54 §5.6), so
/// this dialog cannot be used to guess the Mac's password at speed. macOS
/// keeps its own count on top.
const LOCKOUT_FAILURES: usize = 5;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(10 * 60);
const LOCKOUT_DURATION: Duration = Duration::from_secs(20 * 60);

lazy_static::lazy_static! {
    static ref STORE_LOCK: Mutex<()> = Mutex::new(());
    static ref STATES: Mutex<HashMap<String, String>> = Default::default();
    static ref LOCKOUTS: Mutex<HashMap<String, Lockout>> = Default::default();
}

/// What a controller remembers about one FileVault Mac (never a password).
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
pub struct Rec {
    /// Pre-boot SSH unlock is on.
    #[serde(default)]
    pub fvssh: bool,
    /// Pre-boot host keys, `"<alg> <base64>"`.
    #[serde(default)]
    pub keys: Vec<String>,
    /// LAN addresses (private IPv4, IPv6 ULA).
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Account name to prefill: the last one that unlocked, else the session's user.
    #[serde(default)]
    pub user: String,
    /// Unix seconds of the last update.
    #[serde(default)]
    pub at: u64,
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct Store {
    #[serde(default)]
    peers: HashMap<String, Rec>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn store_path() -> PathBuf {
    // Tests never touch the installed app's file.
    if cfg!(test) {
        return std::env::temp_dir().join(format!("qrd_fv_peers_test_{}.json", std::process::id()));
    }
    Config::path(STORE_FILE)
}

fn load() -> Store {
    std::fs::read(store_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(s: &Store) {
    let path = store_path();
    match serde_json::to_vec_pretty(s) {
        Ok(b) => {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                if let Err(e) = std::fs::rename(&tmp, &path) {
                    log::warn!("qrd_fv_unlock: save: {e}");
                }
            }
        }
        Err(e) => log::warn!("qrd_fv_unlock: save: {e}"),
    }
}

/// An address we keep and probe: private IPv4 or IPv6 unique-local only, never
/// a public or link-local one (the latter needs a scope we cannot carry).
/// Doc 54 §5.6: a peer cannot point us at a host on the internet, and we never
/// scan a network; only addresses the device itself reported are tried.
fn lan_addr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Host side: our LAN addresses for `qrd_lan_addrs` (macOS: the `en*`
/// interfaces, i.e. Ethernet and Wi-Fi; no VPN tunnels or bridges).
pub fn host_lan_addrs() -> Vec<String> {
    let mut out = vec![];
    for i in crate::qrd_ifaces::get().iter() {
        if !i.name.starts_with("en") {
            continue;
        }
        let v4 = i.ipv4.iter().map(|a| IpAddr::V4(a.addr));
        let v6 = i.ipv6.iter().map(|a| IpAddr::V6(a.addr));
        for ip in v4.chain(v6) {
            let s = ip.to_string();
            if lan_addr(&ip) && !out.contains(&s) && out.len() < MAX_ADDRS {
                out.push(s);
            }
        }
    }
    out
}

/// Parses `"<alg> <base64>"` as an SSH public key.
fn parse_key(s: &str) -> Option<russh::keys::PublicKey> {
    russh::keys::PublicKey::from_openssh(s.trim()).ok()
}

/// Controller side: a session's PeerInfo arrived. A FileVault Mac is
/// remembered (or refreshed); a device that says FileVault is off is forgotten.
pub fn remember(id: &str, platform_additions: &str, username: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(platform_additions) else {
        return;
    };
    let fv = v["qrd_fv"].as_i64();
    if fv.is_none() {
        return; // not a macOS host that knows its FileVault state
    }
    let _g = STORE_LOCK.lock().unwrap();
    let mut s = load();
    if fv != Some(1) {
        if s.peers.remove(id).is_some() {
            save(&s);
        }
        return;
    }
    let mut rec = s.peers.get(id).cloned().unwrap_or_default();
    // Everything below comes from the peer: only parseable keys, private
    // addresses and a short user name are kept, each list capped.
    // Doc 55 L-3: right after boot the host may know its FileVault state but
    // not yet whether pre-boot SSH is on (its refresher has not run): then
    // `qrd_fvssh` is missing, and what was learned before is kept. Only an
    // explicit 0 forgets the keys.
    let Some(fvssh) = v["qrd_fvssh"].as_i64() else {
        if !s.peers.contains_key(id) {
            let mut rec = Rec::default();
            rec.user = username.chars().take(64).collect();
            rec.at = now_secs();
            s.peers.insert(id.to_owned(), rec);
            save(&s);
        }
        return;
    };
    rec.fvssh = fvssh == 1;
    if rec.fvssh {
        rec.keys = v["qrd_fvssh_keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|k| k.as_str())
                    .filter(|k| parse_key(k).is_some())
                    .take(MAX_KEYS)
                    .map(|k| k.trim().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        rec.addrs = v["qrd_lan_addrs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .filter_map(|x| x.parse::<IpAddr>().ok())
                    .filter(lan_addr)
                    .take(MAX_ADDRS)
                    .map(|ip| ip.to_string())
                    .collect()
            })
            .unwrap_or_default();
    } else {
        rec.keys.clear();
        rec.addrs.clear();
    }
    if rec.user.is_empty() && !username.is_empty() {
        rec.user = username.chars().take(64).collect();
    }
    rec.at = now_secs();
    s.peers.insert(id.to_owned(), rec);
    save(&s);
}

/// The record of `id`, if it is recent enough.
pub fn record(id: &str) -> Option<Rec> {
    let _g = STORE_LOCK.lock().unwrap();
    load()
        .peers
        .get(id)
        .filter(|r| now_secs().saturating_sub(r.at) < MAX_AGE_SECS)
        .cloned()
}

fn set_user(id: &str, user: &str) {
    let _g = STORE_LOCK.lock().unwrap();
    let mut s = load();
    if let Some(r) = s.peers.get_mut(id) {
        if r.user != user {
            r.user = user.to_owned();
            save(&s);
        }
    }
}

#[derive(Default)]
struct Lockout {
    fails: Vec<Instant>,
    until: Option<Instant>,
}

impl Lockout {
    fn locked(&mut self, now: Instant) -> bool {
        match self.until {
            Some(u) if now < u => true,
            Some(_) => {
                self.until = None;
                self.fails.clear();
                false
            }
            None => false,
        }
    }

    fn fail(&mut self, now: Instant) {
        self.fails
            .retain(|t| now.saturating_duration_since(*t) < LOCKOUT_WINDOW);
        self.fails.push(now);
        if self.fails.len() >= LOCKOUT_FAILURES {
            self.fails.clear();
            self.until = Some(now + LOCKOUT_DURATION);
        }
    }
}

fn locked_out(id: &str) -> bool {
    LOCKOUTS
        .lock()
        .unwrap()
        .entry(id.to_owned())
        .or_default()
        .locked(Instant::now())
}

/// The UI state of `id` as JSON (`{"state": ...}`); `{}` when idle.
///
/// States: `probing`; `locked` (+ `addr`, `user`): ask for the password;
/// `none` (+ `fv`, `fvssh`): nothing to unlock here; `unlocking`; `waiting`
/// (sent, waiting for the device to come online); `online`; `online_timeout`;
/// `bad_password`; `key_mismatch`; `unreachable`; `locked_out`; `error`.
pub fn state(id: &str) -> String {
    STATES
        .lock()
        .unwrap()
        .get(id)
        .cloned()
        .unwrap_or_else(|| "{}".to_owned())
}

fn set_state(id: &str, v: serde_json::Value) {
    STATES.lock().unwrap().insert(id.to_owned(), v.to_string());
}

pub fn clear(id: &str) {
    STATES.lock().unwrap().remove(id);
}

fn busy(id: &str) -> bool {
    let s = state(id);
    ["\"probing\"", "\"unlocking\"", "\"waiting\""]
        .iter()
        .any(|b| s.contains(b))
}

/// russh callbacks: accept only the remembered host keys; keep any banner.
struct Pinned {
    keys: Vec<russh::keys::PublicKey>,
    mismatch: Arc<Mutex<bool>>,
    banner: Arc<Mutex<String>>,
}

impl russh::client::Handler for Pinned {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        // Doc 54 §5.4: the password only ever goes to a host whose key is one
        // the device reported over its authenticated session; any other key
        // ends the key exchange before any authentication is attempted.
        let ok = self.keys.iter().any(|k| k.key_data() == key.key_data());
        *self.mismatch.lock().unwrap() = !ok;
        Ok(ok)
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        let mut b = self.banner.lock().unwrap();
        // The banner is the remote side's text: kept bounded.
        if b.len() < 4096 {
            b.push_str(banner);
        }
        Ok(())
    }
}

enum Reach {
    /// SSH answered with the remembered host key.
    Ok(
        SocketAddr,
        russh::client::Handle<Pinned>,
        Arc<Mutex<String>>,
    ),
    /// SSH answered with another key.
    Mismatch,
    /// Nothing answered.
    Unreachable,
}

fn ssh_config() -> Arc<russh::client::Config> {
    Arc::new(russh::client::Config {
        inactivity_timeout: Some(AUTH_WAIT + Duration::from_secs(20)),
        nodelay: true,
        ..Default::default()
    })
}

/// Connects to `addrs` in turn and completes the key exchange with a pinned
/// host key. No authentication of any kind: the pre-boot sshd counts even an
/// empty password as a failed unlock (doc 54 §5.3, §9.2).
async fn reach(addrs: &[String], keys: &[String]) -> Reach {
    let keys: Vec<_> = keys.iter().filter_map(|k| parse_key(k)).collect();
    if keys.is_empty() {
        return Reach::Unreachable;
    }
    let mut mismatch = false;
    for a in addrs {
        let Ok(ip) = a.parse::<IpAddr>() else {
            continue;
        };
        if !lan_addr(&ip) {
            continue;
        }
        let sa = SocketAddr::new(ip, SSH_PORT);
        let tcp =
            match tokio::time::timeout(PROBE_CONNECT, tokio::net::TcpStream::connect(sa)).await {
                Ok(Ok(t)) => t,
                _ => continue,
            };
        let flag = Arc::new(Mutex::new(false));
        let banner = Arc::new(Mutex::new(String::new()));
        let h = Pinned {
            keys: keys.clone(),
            mismatch: flag.clone(),
            banner: banner.clone(),
        };
        match tokio::time::timeout(
            HANDSHAKE,
            russh::client::connect_stream(ssh_config(), tcp, h),
        )
        .await
        {
            Ok(Ok(handle)) => return Reach::Ok(sa, handle, banner),
            Ok(Err(e)) => {
                if *flag.lock().unwrap() {
                    log::warn!(
                        "qrd_fv_unlock: {sa}: host key differs from the one the device reported"
                    );
                    mismatch = true;
                } else {
                    log::info!("qrd_fv_unlock: {sa}: ssh: {e}");
                }
            }
            Err(_) => log::info!("qrd_fv_unlock: {sa}: ssh key exchange timed out"),
        }
    }
    if mismatch {
        Reach::Mismatch
    } else {
        Reach::Unreachable
    }
}

async fn bye(handle: russh::client::Handle<Pinned>) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
    )
    .await;
}

fn spawn<F: std::future::Future<Output = ()> + Send + 'static>(name: &str, f: F) {
    let _ = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(f),
                Err(e) => log::error!("qrd_fv_unlock: runtime: {e}"),
            }
        });
}

/// The connection to `id` failed because it is offline: look whether it waits
/// at its FileVault screen. Result in [`state`].
pub fn start_probe(id: &str) {
    if busy(id) {
        return;
    }
    let Some(rec) = record(id) else {
        set_state(id, serde_json::json!({"state": "none"}));
        return;
    };
    if !rec.fvssh || rec.addrs.is_empty() || rec.keys.is_empty() {
        set_state(
            id,
            serde_json::json!({"state": "none", "fv": 1, "fvssh": rec.fvssh as i32}),
        );
        return;
    }
    set_state(id, serde_json::json!({"state": "probing"}));
    let id = id.to_owned();
    spawn("qrd-fv-probe", async move {
        // Doc 55 I-2: a Mac the server sees online only timed out; its running
        // sshd has the same host key, so asking for a password here would just
        // be an ordinary SSH login. Only an offline Mac can be at the screen.
        if is_online(&id).await {
            log::info!("qrd_fv_unlock: {id} is online: nothing to unlock");
            set_state(
                &id,
                serde_json::json!({"state": "none", "fv": 1, "fvssh": 1}),
            );
            return;
        }
        let v = match reach(&rec.addrs, &rec.keys).await {
            Reach::Ok(sa, handle, _) => {
                bye(handle).await;
                log::info!("qrd_fv_unlock: {id} is offline but its SSH at {sa} answers: probably at the FileVault screen");
                serde_json::json!({"state": "locked", "addr": sa.ip().to_string(), "user": rec.user})
            }
            Reach::Mismatch => serde_json::json!({"state": "key_mismatch"}),
            Reach::Unreachable => serde_json::json!({"state": "none", "fv": 1, "fvssh": 1}),
        };
        set_state(&id, v);
    });
}

/// What came back after the password was sent.
#[derive(Debug, PartialEq, Clone, Copy)]
enum Answer {
    Success,
    Failure,
    /// The connection dropped or failed after the password went out.
    Dropped,
    /// No answer within `AUTH_WAIT`.
    Silent,
}

/// Outcome of one password attempt.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// Unlocked, or accepted by an already running Mac, or sent to a locked
    /// Mac that went quiet: wait for it to come online.
    Accepted,
    BadPassword,
}

/// Judges one attempt from the answer and any banner (doc 54 §5.3, §11).
/// Only an explicit authentication failure without an "unlocked" banner is a
/// wrong password: the host key matched, so the password reached the Mac
/// itself, and `sshd-fvunlock` drops or stalls the connection once it has
/// unlocked. Whether it really unlocked shows when the Mac comes online.
fn judge(answer: Answer, banner: &str) -> Outcome {
    let unlocked = banner.to_ascii_lowercase().contains("unlocked");
    match answer {
        Answer::Failure if !unlocked => Outcome::BadPassword,
        _ => Outcome::Accepted,
    }
}

/// The user typed the password for the Mac `id` waits with at its FileVault
/// screen. Result in [`state`]; the password is wiped when this attempt ends.
pub fn start_unlock(id: &str, user: &str, password: Zeroizing<String>) {
    if busy(id) {
        return;
    }
    if locked_out(id) {
        set_state(id, serde_json::json!({"state": "locked_out"}));
        return;
    }
    let Some(rec) = record(id) else {
        set_state(id, serde_json::json!({"state": "error"}));
        return;
    };
    let user: String = user.trim().chars().take(64).collect();
    if user.is_empty() || password.is_empty() {
        set_state(id, serde_json::json!({"state": "bad_password"}));
        return;
    }
    set_state(id, serde_json::json!({"state": "unlocking"}));
    let id = id.to_owned();
    spawn("qrd-fv-unlock", async move {
        let (mut handle, banner) = match reach(&rec.addrs, &rec.keys).await {
            Reach::Ok(_, h, b) => (h, b),
            Reach::Mismatch => {
                set_state(&id, serde_json::json!({"state": "key_mismatch"}));
                return;
            }
            Reach::Unreachable => {
                set_state(&id, serde_json::json!({"state": "unreachable"}));
                return;
            }
        };
        let sent = Instant::now();
        let answer = match tokio::time::timeout(
            AUTH_WAIT,
            handle.authenticate_password(user.clone(), password.as_str()),
        )
        .await
        {
            Ok(Ok(r)) if r.success() => Answer::Success,
            Ok(Ok(_)) => Answer::Failure,
            Ok(Err(e)) => {
                log::info!("qrd_fv_unlock: {id}: connection after the password: {e}");
                Answer::Dropped
            }
            Err(_) => Answer::Silent,
        };
        // Doc 54 §5.6: the password is wiped as soon as it has been sent; it
        // is never stored or logged.
        drop(password);
        let b = banner.lock().unwrap().clone();
        bye(handle).await;
        let outcome = judge(answer, &b);
        log::info!(
            "qrd_fv_unlock: {id}: answer {answer:?} after {:?}, banner {:?} -> {outcome:?}",
            sent.elapsed(),
            b.chars().take(200).collect::<String>()
        );
        match outcome {
            Outcome::Accepted => {
                // Doc 54 §5.6: only an answer that confirms the password clears
                // the lockout at once. A silent or dropped answer is what an
                // unlock looks like, but also what a stalled wrong guess looks
                // like, so it counts as a failure until the Mac comes online
                // (which proves the password); otherwise silence would reset
                // the 5-in-10-minutes limit after every guess.
                let confirmed =
                    answer == Answer::Success || b.to_ascii_lowercase().contains("unlocked");
                if confirmed {
                    LOCKOUTS.lock().unwrap().remove(&id);
                    set_user(&id, &user);
                } else {
                    LOCKOUTS
                        .lock()
                        .unwrap()
                        .entry(id.clone())
                        .or_default()
                        .fail(Instant::now());
                }
                set_state(&id, serde_json::json!({"state": "waiting"}));
                if wait_online(&id).await && !confirmed {
                    LOCKOUTS.lock().unwrap().remove(&id);
                    set_user(&id, &user);
                }
            }
            Outcome::BadPassword => {
                LOCKOUTS
                    .lock()
                    .unwrap()
                    .entry(id.clone())
                    .or_default()
                    .fail(Instant::now());
                set_state(&id, serde_json::json!({"state": "bad_password"}));
            }
        }
    });
}

/// Whether the server reports `id` online (false when it cannot tell).
async fn is_online(id: &str) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    crate::client::peer_online::query_online_states(vec![id.to_owned()], move |on, _| {
        let _ = tx.send(on);
    })
    .await;
    rx.try_recv()
        .map(|on| on.iter().any(|x| x == id))
        .unwrap_or(false)
}

/// Waits for `id` to come online after an unlock; true once it has.
async fn wait_online(id: &str) -> bool {
    let start = Instant::now();
    while start.elapsed() < ONLINE_WAIT {
        tokio::time::sleep(ONLINE_POLL).await;
        if !state(id).contains("\"waiting\"") {
            return false; // the user cancelled
        }
        if is_online(id).await {
            set_state(id, serde_json::json!({"state": "online"}));
            return true;
        }
    }
    set_state(id, serde_json::json!({"state": "online_timeout"}));
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmBUvDLCbW1/oOy6+lNgtpkiaMcaCg3S7ehAt6dqw9B";

    #[test]
    fn only_lan_addresses_are_kept() {
        for (a, ok) in [
            ("192.168.1.10", true),
            ("10.0.0.2", true),
            ("172.20.1.1", true),
            ("8.8.8.8", false),
            ("fd00::1", true),
            ("fe80::1", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(lan_addr(&a.parse().unwrap()), ok, "{a}");
        }
    }

    #[test]
    fn a_filevault_mac_is_remembered_and_forgotten() {
        let id = format!("t{}", std::process::id());
        let pa = serde_json::json!({
            "qrd_fv": 1, "qrd_fvssh": 1,
            "qrd_fvssh_keys": [ED, "ssh-ed25519 not-a-key"],
            "qrd_lan_addrs": ["192.168.1.10", "8.8.8.8", "fd12::5", "junk"],
        })
        .to_string();
        remember(&id, &pa, "alice");
        let r = record(&id).unwrap();
        assert!(r.fvssh);
        assert_eq!(r.keys, vec![ED.to_owned()]);
        assert_eq!(
            r.addrs,
            vec!["192.168.1.10".to_owned(), "fd12::5".to_owned()]
        );
        assert_eq!(r.user, "alice");
        // Just after boot the SSH state is not known yet: keys are kept.
        remember(&id, &serde_json::json!({"qrd_fv": 1}).to_string(), "");
        assert_eq!(record(&id).unwrap().keys, vec![ED.to_owned()]);
        // The account that unlocked wins over the session's user name.
        set_user(&id, "admin");
        remember(&id, &pa, "alice");
        assert_eq!(record(&id).unwrap().user, "admin");
        // Pre-boot SSH turned off: keys and addresses go.
        remember(
            &id,
            &serde_json::json!({"qrd_fv": 1, "qrd_fvssh": 0}).to_string(),
            "",
        );
        let r = record(&id).unwrap();
        assert!(!r.fvssh && r.keys.is_empty() && r.addrs.is_empty());
        // No FileVault state at all (not a macOS host): nothing changes.
        remember(&id, "{}", "");
        assert!(record(&id).is_some());
        // FileVault off: forgotten.
        remember(&id, &serde_json::json!({"qrd_fv": 0}).to_string(), "");
        assert!(record(&id).is_none());
        let _ = std::fs::remove_file(store_path());
    }

    #[test]
    fn only_an_explicit_failure_is_a_wrong_password() {
        use Answer::*;
        assert_eq!(
            judge(Failure, "System successfully unlocked.\n"),
            Outcome::Accepted
        );
        assert_eq!(judge(Success, ""), Outcome::Accepted);
        // b68: the pre-boot sshd went quiet / dropped after a good password.
        assert_eq!(judge(Silent, ""), Outcome::Accepted);
        assert_eq!(judge(Dropped, ""), Outcome::Accepted);
        assert_eq!(judge(Failure, ""), Outcome::BadPassword);
        assert_eq!(
            judge(Failure, "This system is locked."),
            Outcome::BadPassword
        );
    }

    #[test]
    fn five_failures_lock_out_for_twenty_minutes() {
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for _ in 0..LOCKOUT_FAILURES - 1 {
            l.fail(t0);
            assert!(!l.locked(t0));
        }
        l.fail(t0);
        assert!(l.locked(t0 + Duration::from_secs(60)));
        assert!(!l.locked(t0 + LOCKOUT_DURATION + Duration::from_secs(1)));
    }

    /// Against a real Mac: `QRD_FV_TEST_ADDR=<ip> QRD_FV_TEST_KEY="<alg> <b64>"`
    /// (its `/etc/ssh/ssh_host_ed25519_key.pub`); `--ignored`.
    #[test]
    #[ignore]
    fn a_real_mac_answers_with_its_pinned_key() {
        let addr = std::env::var("QRD_FV_TEST_ADDR").unwrap();
        let key = std::env::var("QRD_FV_TEST_KEY").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            match reach(&[addr.clone()], &[key]).await {
                Reach::Ok(sa, h, _) => {
                    bye(h).await;
                    eprintln!("ok {sa}");
                }
                _ => panic!("no pinned answer"),
            }
            assert!(matches!(
                reach(&[addr], &[ED.to_owned()]).await,
                Reach::Mismatch
            ));
        });
    }

    #[test]
    fn nothing_answers_on_a_closed_port() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // 10.255.255.1 is a private address nobody answers on; no keys -> no try at all.
        assert!(matches!(
            rt.block_on(reach(&["10.255.255.1".into()], &[])),
            Reach::Unreachable
        ));
    }
}
