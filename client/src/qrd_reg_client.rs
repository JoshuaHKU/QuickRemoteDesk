//! The device's side of the registration proof (doc 72 §1, §6.4): what `qrd_reg_state` decides, with
//! the settings, the clock and one [`Host`] per ID server.
//!
//! 登记证明的设备端（设计 72 §1、§6.4）：给 `qrd_reg_state` 的判断配上设置、时钟，以及每台 ID 服务器一个
//! [`Host`]。

use crate::qrd_reg_state::{server_of, Deadline, Host, KeyPair, NEW_ID_AFTER};
pub use crate::qrd_reg_state::{Next, Sent};
use hbb_common::{
    config::{Config, Status},
    log,
    rendezvous_proto::register_pk_response::Result as Answer,
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

/// Once the server has accepted the new key, how long the replaced one can still sign for it, for the
/// other servers.
const OLD_KEY_AGE: Duration = Duration::from_secs(600);
/// At most this often, "I do not know you" from the API makes the device register again.
const UNKNOWN_EVERY: Duration = Duration::from_secs(600);

lazy_static::lazy_static! {
    static ref HOSTS: Mutex<HashMap<String, Host>> = Default::default();
    static ref OLD_KEY: Mutex<OldKey> = Default::default();
    static ref LAST_UNKNOWN: Mutex<Option<Instant>> = Default::default();
}
/// Counts how often the API said it does not know this device's key.
static UNKNOWN: AtomicU64 = AtomicU64::new(0);

fn hosts() -> MutexGuard<'static, HashMap<String, Host>> {
    HOSTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// `f` with what is known about the server `host`. It outlives connections and restarts of the
/// mediator.
pub fn with<R>(host: &str, f: impl FnOnce(&mut Host) -> R) -> R {
    f(hosts().entry(host.to_owned()).or_default())
}

/// Only in memory: the key that was replaced, and when the first server accepted its successor.
#[derive(Default)]
struct OldKey {
    keys: Option<KeyPair>,
    accepted: Option<Instant>,
}

impl OldKey {
    /// `old` was replaced. If the server never heard of `old` itself, it still has the one before.
    fn replaced(&mut self, old: KeyPair) {
        if self.keys.is_none() || self.accepted.is_some() {
            *self = Self {
                keys: Some(old),
                accepted: None,
            };
        }
    }

    fn accepted(&mut self, now: Instant) {
        if self.keys.is_some() {
            self.accepted.get_or_insert(now);
        }
    }

    fn get(&mut self, now: Instant) -> Option<KeyPair> {
        if self
            .accepted
            .is_some_and(|at| now.duration_since(at) > OLD_KEY_AGE)
        {
            *self = Self::default();
        }
        self.keys.clone()
    }
}

/// The config sync replaced the key the device may have registered with. Until the server has
/// accepted the new one, however long that takes, the old one signs for it. Never on disk.
///
/// 配置同步换掉了可能已经登记过的密钥。在服务器接受新密钥之前，不论多久，都由旧密钥为它签名。绝不落盘。
pub fn key_replaced(old: KeyPair) {
    if let Ok(mut o) = OLD_KEY.lock() {
        o.replaced(old);
    }
}

pub fn old_key() -> Option<KeyPair> {
    OLD_KEY.lock().ok()?.get(Instant::now())
}

/// The API's answer to a request this device signed. A server that lost or replaced the device's key
/// refuses all of them until the device registers again.
///
/// API 对本机签名请求的应答。服务器丢失或换掉了本机公钥时，会拒绝所有这样的请求，直到本机重新登记。
pub fn api_answer(status: u16, body: &str) {
    if !refused_as_unknown(status, body) {
        return;
    }
    if LAST_UNKNOWN
        .lock()
        .is_ok_and(|mut last| rarely(&mut last, Instant::now()))
    {
        log::info!("the API does not know this device's key: registering again");
        UNKNOWN.fetch_add(1, Ordering::SeqCst);
    }
}

/// Whether [`UNKNOWN_EVERY`] is over; then it starts again.
fn rarely(last: &mut Option<Instant>, now: Instant) -> bool {
    let due = last.map_or(true, |t| now.duration_since(t) >= UNKNOWN_EVERY);
    if due {
        *last = Some(now);
    }
    due
}

pub fn unknown() -> u64 {
    UNKNOWN.load(Ordering::SeqCst)
}

fn refused_as_unknown(status: u16, body: &str) -> bool {
    status == 401 && matches!(body.trim(), "bad signature" | "unknown device")
}

const DEADLINE: &str = "qrd_key_pending";

fn load(server: &str) -> Deadline {
    let pk = Config::get_key_pair().1;
    Deadline::from(&Status::get(DEADLINE), &Config::get_id(), &pk, server)
}

/// The answer of `host` to `sent`: what to do about it.
/// `no_room`: `RegisterPkResponse.qrd_key_no_room`.
pub fn answered(host: &str, sent: &Sent, answer: Answer, no_room: bool, challenge: &[u8]) -> Next {
    let (id, pk) = (Config::get_id(), Config::get_key_pair().1);
    let stored = Status::get(DEADLINE);
    with(host, |h| {
        h.resume(&stored, &id, &pk);
        if no_room && answer == Answer::TOO_FREQUENT {
            return h.no_room(sent, challenge, Instant::now());
        }
        h.answered(sent, answer, challenge, &id, &pk, Instant::now())
    })
}

/// Only the first server decides about the ID: with several, one of them may be the odd one out.
///
/// 只有第一台服务器能决定编号：有多台时，出问题的可能只是其中一台。
fn main_host() -> Option<String> {
    let first = Config::get_rendezvous_servers().into_iter().next()?;
    Some(crate::check_port(
        &first,
        hbb_common::config::RENDEZVOUS_PORT,
    ))
}

/// The server `host` has just answered that it waits for the administrator. The only place where the
/// device takes a new ID by itself: whatever happened since the last answer, the server has not
/// allowed the key up to now.
///
/// 服务器 `host` 刚刚回答在等管理员放行。只有这里会自动换编号：不管上次应答之后发生过什么，到此刻为止服务器确实
/// 还没有放行。
pub fn on_pending(host: &str) {
    log::warn!("{host} waits for its administrator to allow this device's new key");
    if main_host().as_deref() != Some(host) {
        return;
    }
    let (id, pk) = (Config::get_id(), Config::get_key_pair().1);
    let stored = Status::get(DEADLINE);
    let (stored, up) = with(host, |h| {
        let server = server_of(host, h.server_pk());
        h.wait_on(&stored, &server, &id, &pk, Instant::now())
    });
    if up {
        log::warn!("the new key was not allowed in time: taking a new ID");
        take_new_id();
    } else {
        Status::set(DEADLINE, stored);
    }
}

pub fn on_registered(host: &str) {
    if main_host().as_deref() == Some(host) {
        Status::set(DEADLINE, String::new());
        if let Ok(mut o) = OLD_KEY.lock() {
            o.accepted(Instant::now());
        }
    }
}

/// Whether nothing is to be sent to `host` for now. Decides nothing about the ID: what is known here
/// may be hours old.
///
/// 现在是否先不向 `host` 发送。这里不对编号做任何决定：手里的状态可能是几小时前的。
pub fn held(host: &str) -> bool {
    with(host, |h| h.held(Instant::now()))
}

fn take_new_id() {
    Config::set_key_confirmed(false);
    Config::update_id();
    Status::set(DEADLINE, String::new());
    for h in hosts().values_mut() {
        h.stop_waiting();
    }
}

/// How long the first server has been saying "pending" without a gap, and which it is
/// ([`server_of`]); `None` when the device does not wait, and for the seconds while no time counts.
fn pending_server() -> Option<(Option<u64>, String)> {
    let m = main_host()?;
    let hosts = hosts();
    let host = hosts.get(&m).filter(|h| h.is_pending())?;
    Some((host.lasted(), server_of(&m, host.server_pk())))
}

/// The key was released with the account: registers again at the next tick instead of in a minute.
/// Whether it may have the ID now, the server says then.
///
/// 已用账号放行：下一次定时检查就重新登记，不再等一分钟。编号能不能用，到时由服务器回答。
pub fn released() {
    if let Some(h) = main_host() {
        with(&h, |h| h.ask_now(Instant::now()));
    }
}

/// For the home page: empty, or `{"key": fingerprint, "min": minutes until a new ID}`, without `min`
/// after "Keep waiting" and while no time counts ([`Host::lasted`]).
///
/// 供首页显示：空，或 `{"key": 指纹, "min": 多少分钟后换新编号}`；选过“继续等待”、或现在不计时
/// （[`Host::lasted`]），就没有 `min`。
pub fn pending_state() -> String {
    let Some((lasted, server)) = pending_server() else {
        return String::new();
    };
    let key = crate::common::pk_to_fingerprint(Config::get_key_pair().1);
    pending_json(&key, lasted.map(|s| load(&server).left(s)))
}

/// `left`: seconds until a new ID, if any count.
fn pending_json(key: &str, left: Option<u64>) -> String {
    let mut v = serde_json::json!({ "key": key });
    if let Some(left) = left.filter(|l| *l <= NEW_ID_AFTER) {
        v["min"] = left.div_ceil(60).into();
    }
    v.to_string()
}

/// The user's choice on the home page.
pub fn pending_choice(choice: &str) {
    let Some((_, server)) = pending_server() else {
        return;
    };
    match choice {
        "new-id" => take_new_id(),
        "wait" => {
            let mut d = load(&server);
            d.keep_waiting();
            Status::set(DEADLINE, d.to_json());
        }
        _ => {}
    }
}

#[cfg(test)]
mod qrd_reg_client_tests {
    use super::*;

    /// The key the server knows signs until its successor is accepted, not for ten minutes.
    #[test]
    fn the_old_key_is_kept_until_the_new_one_is_accepted() {
        let k = |n: u8| (vec![n; 64], vec![n; 32]);
        let start = Instant::now();
        let after = |s| start + Duration::from_secs(s);
        let mut o = OldKey::default();
        assert_eq!(o.get(start), None);
        o.replaced(k(1));
        assert_eq!(o.get(after(86_400)), Some(k(1)));
        // Replaced again before the server heard of the second: it still has the first.
        o.replaced(k(2));
        assert_eq!(o.get(after(86_400)), Some(k(1)));
        o.accepted(after(90_000));
        o.accepted(after(90_500));
        assert_eq!(o.get(after(90_600)), Some(k(1)));
        assert_eq!(o.get(after(90_601)), None);
        o.replaced(k(3));
        o.accepted(after(100_000));
        o.replaced(k(4));
        assert_eq!(o.get(after(200_000)), Some(k(4)));
        // For the rest of the program.
        key_replaced(k(5));
        assert!(old_key().is_some());
    }

    /// The home page names the minutes only while they run.
    #[test]
    fn minutes_only_while_they_run() {
        for (left, want) in [
            (None, r#"{"key":"k"}"#),
            (Some(61), r#"{"key":"k","min":2}"#),
            (Some(NEW_ID_AFTER), r#"{"key":"k","min":30}"#),
            (Some(NEW_ID_AFTER + 1), r#"{"key":"k"}"#),
        ] {
            assert_eq!(pending_json("k", left), want);
        }
    }

    #[test]
    fn the_api_not_knowing_the_key_registers_again_but_rarely() {
        assert!(refused_as_unknown(401, "bad signature"));
        assert!(refused_as_unknown(401, "unknown device\n"));
        assert!(!refused_as_unknown(401, "login required"));
        assert!(!refused_as_unknown(503, "unknown device"));
        let (start, mut last) = (Instant::now(), None);
        let after = |s| start + Duration::from_secs(s);
        assert!(rarely(&mut last, start) && !rarely(&mut last, after(599)));
        assert!(rarely(&mut last, after(600)) && !rarely(&mut last, after(1100)));
    }
}
