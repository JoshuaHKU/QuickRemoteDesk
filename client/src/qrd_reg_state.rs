//! Doc 72 §1: the device's side of the registration proof. A `RegisterPk` says "this ID has this
//! public key"; the proof shows that the sender holds the private key, by signing a challenge the
//! server made for this ID and source address.
//!
//! No settings, no network, no clock of its own: `qrd_reg_client` has those. The server's tests
//! compile this file too and let it talk to the real registration code.
//!
//! `rendezvous_mediator` sends and receives; here is only what to put into a request and what an
//! answer means, one [`Host`] per ID server. What must hold:
//! - A server that knows nothing of proofs sees one more field and answers as before; nothing here
//!   waits for it, and nothing extra is sent to it.
//! - A server that asks again and again cannot keep the device offline: after [`MAX_ASKS`] refusals
//!   the device registers without a proof. The count outlives the connection, since over TCP the
//!   server may close it.
//! - Only one answer counts per request (`Sent::nonce`), so duplicates cannot cause more requests.
//! - The ID changes only for an answer to a request that was needed, never for one made only to
//!   show the proof.
//! - While the key waits to be allowed ([`Deadline`]), no answer changes the ID at once: only the
//!   time running out does.
//!
//! 文档 72 §1：登记证明的设备端。`RegisterPk` 说“这个编号用这个公钥”；证明则表明发送者确实持有私钥：对服务
//! 器按本编号和来源地址生成的挑战签名。
//!
//! 这里不碰设置、网络和时钟，那些在 `qrd_reg_client` 里。服务端的测试也编译这个文件，让它和真正的登记代码
//! 对接。
//!
//! 收发由 `rendezvous_mediator` 负责，这里只决定请求里放什么、应答是什么意思，每台 ID 服务器一个 [`Host`]。
//! 必须成立：
//! - 不认识证明的服务器只是多看到一个字段，照旧应答；这里不为它等待，也不多发任何东西。
//! - 服务器反复要求证明，也不能让设备一直离线：被拒 [`MAX_ASKS`] 次后改为不带证明登记。计数跨连接保留，
//!   因为 TCP 上服务器可能关闭连接。
//! - 每个请求只认一个应答（`Sent::nonce`），重复的应答不会引出更多请求。
//! - 只有必须的登记，其应答才可能让设备换编号；只为出示证明的登记绝不会。
//! - 密钥等待放行期间（[`Deadline`]），任何应答都不会立刻换编号，只有等待时间用完才换。

use hbb_common::{
    log,
    qrd_reg_proof::{RegText, CHALLENGE_LEN, PROOF_V},
    rand::{thread_rng, Rng},
    rendezvous_proto::{register_pk_response::Result as Answer, RegisterPk},
    sha2::{Digest, Sha256},
    sodiumoxide::randombytes::randombytes,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// Secret and public, as `Config` has them.
pub type KeyPair = (Vec<u8>, Vec<u8>);

/// Refusals in a row after which the device registers without a proof.
const MAX_ASKS: u32 = 3;
/// How long it stays without one, and the least time between requests that only show the proof.
///
/// 之后多久不带证明；也是只为出示证明的登记之间的最短间隔。
const PAUSE: Duration = Duration::from_secs(60);
/// The server takes a challenge for 60 s at least.
const CHALLENGE_AGE: Duration = Duration::from_secs(55);
/// An answer slower than this does not come any more.
const ANSWER_WAIT: Duration = Duration::from_secs(5);
/// Requests that only show the proof, per server and key, until one is accepted.
const MAX_SHOWS: u32 = 3;
/// How long the user has before the device takes a new ID by itself, and after "Keep waiting", in
/// seconds. Only time in which the server keeps saying "pending" counts, see [`Deadline::heard`].
///
/// 设备自动换编号之前留给用户的时间，以及“继续等待”之后的时间，单位秒。只有服务器持续回答“等待放行”的时间才
/// 算，见 [`Deadline::heard`]。
pub const NEW_ID_AFTER: u64 = 30 * 60;
const KEEP_WAITING: u64 = 7 * 24 * 3600;
/// Answers further apart than this do not count as contact in between: the device asks every 60 to
/// 70 s. More means sleep, a broken network or a server that was away.
///
/// 两次应答相隔超过这么久，中间就不算保持联系：设备每 60 到 70 秒问一次，更久说明睡眠过、断过网或服务器不在。
const CONTACT_GAP: Duration = Duration::from_secs(120);
/// After such a gap, or a start, the user has at least this many seconds to see the notice.
///
/// 中断或启动之后，至少再留这么多秒，让用户能看到提示。
const GRACE: u64 = 5 * 60;

/// A request not answered yet. An answer counts for what was sent, not for what is set now.
///
/// 还没有应答的请求。应答只对当时发出的内容有效，而不是对现在的设置。
#[derive(Clone, Debug, PartialEq)]
pub struct Sent {
    pub nonce: Vec<u8>,
    pub id: String,
    pub pk: Vec<u8>,
    /// Only to show the proof: the device is registered already.
    pub show: bool,
    proof: bool,
    signed: bool,
    old_pk: Vec<u8>,
    at: Instant,
}

impl Sent {
    /// The server has just said that it needs no registration. If this one was needed, its answer is
    /// lost by now; kept, it would stand in the way of every later one for show.
    ///
    /// 服务器刚说不需要登记。这个必须的登记如果发出已久，应答就是丢了；留着它会挡住以后所有出示证明的登记。
    pub fn answer_lost(&self, now: Instant) -> bool {
        !self.show && now.duration_since(self.at) >= ANSWER_WAIT
    }

    #[cfg(test)]
    pub fn sent_long_ago(&mut self) {
        self.at -= ANSWER_WAIT;
    }
}

/// What to do about an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Registered, with the ID and key the device still has.
    Registered,
    /// Registered with an ID or key it has no more: goes on as if not registered.
    Outdated,
    /// Send another request at once.
    Again,
    /// The ID belongs to another machine.
    TakeNewId,
    /// The administrator has to allow the new key; [`Host::held`] until the next try.
    Pending,
    /// Nothing now; the timer goes on as usual.
    Wait,
    /// Not about proofs.
    Other(Answer),
}

/// One ID server.
#[derive(Default)]
pub struct Host {
    server_pk: Option<Vec<u8>>,
    /// Refusals since the last success; see [`MAX_ASKS`].
    asked: u32,
    /// Set after too many: when, and whether a request without a proof was answered since.
    gave_up: Option<(Instant, bool)>,
    challenge: Option<(Vec<u8>, String, Instant)>,
    /// A replaced key this server need not or will not hear of again.
    old_done: Vec<u8>,
    /// The key proved here since the program started.
    proved: Vec<u8>,
    shows: u32,
    last_show: Option<Instant>,
    /// The value of [`UNKNOWN`] acted on.
    unknown_seen: u64,
    /// The new key is not allowed yet: when to ask again.
    pending: Option<Instant>,
    /// The last such answer, and for how many seconds there was contact without a gap up to it.
    contact: Option<(Instant, u64)>,
    /// The ID and key that wait to be allowed, whatever is answered meanwhile. Until OK.
    waits: Option<(String, Vec<u8>)>,
    /// The last "pending" counts towards the time to a new ID.
    counts: bool,
}

impl Host {
    /// A challenge is only good from the source address it was made for.
    pub fn new_connection(&mut self) {
        self.challenge = None;
    }

    pub fn take_challenge(&mut self, challenge: &[u8], id: &str, now: Instant) {
        if challenge.len() == CHALLENGE_LEN {
            self.challenge = Some((challenge.to_vec(), id.to_owned(), now));
        }
    }

    fn challenge(&self, id: &str, now: Instant) -> Option<&[u8]> {
        let (c, for_id, at) = self.challenge.as_ref()?;
        (for_id == id && now.duration_since(*at) < CHALLENGE_AGE).then_some(c)
    }

    /// Whether to register although the server has the device: once after the program started, to
    /// show the proof (only with a challenge, so never at an older server), or since the API does
    /// not know this key (`unknown` has changed).
    ///
    /// 已经登记的设备是否还要再登记一次：程序启动后为了出示证明（须有挑战，所以旧服务器上不会发生），或者因为
    /// API 说不认识这个公钥。
    pub fn wants_show(&mut self, unknown: u64, id: &str, pk: &[u8], now: Instant) -> bool {
        if self
            .last_show
            .is_some_and(|t| now.duration_since(t) < PAUSE)
        {
            return false;
        }
        if self.unknown_seen != unknown {
            self.unknown_seen = unknown;
            self.shows = 0;
            return true;
        }
        let paused = self
            .gave_up
            .is_some_and(|(at, _)| now.duration_since(at) < PAUSE);
        self.proved != pk && !paused && self.shows < MAX_SHOWS && self.challenge(id, now).is_some()
    }

    /// Fills in the proof. `before`: the last request, if it has no answer yet: the same nonce goes
    /// out again, so that a slow answer still counts.
    ///
    /// 填入证明。`before` 是还没有应答的上一个请求：沿用它的随机数，迟到的应答仍然有效。
    pub fn fill(
        &mut self,
        rk: &mut RegisterPk,
        before: Option<Sent>,
        show: bool,
        keys: &KeyPair,
        old: Option<KeyPair>,
        server_pk: Option<&[u8]>,
        now: Instant,
    ) -> Sent {
        if self.server_pk.as_deref() != server_pk {
            // Another server, or its key was corrected: nothing learned before holds.
            // 换了服务器或改正了它的公钥：以前得到的结论都不算数。
            *self = Self {
                server_pk: server_pk.map(<[u8]>::to_vec),
                challenge: self.challenge.take(),
                unknown_seen: self.unknown_seen,
                pending: self.pending,
                waits: self.waits.take(),
                ..Default::default()
            };
        }
        if self
            .gave_up
            .is_some_and(|(at, answered)| answered && now.duration_since(at) >= PAUSE)
        {
            self.gave_up = None;
            self.asked = 0;
        }
        if show {
            self.last_show = Some(now);
            self.shows += 1;
        }
        let mut sent = Sent {
            nonce: Vec::new(),
            id: rk.id.clone(),
            pk: rk.pk.to_vec(),
            show,
            proof: false,
            signed: false,
            old_pk: Vec::new(),
            at: now,
        };
        if let Some(server_pk) = server_pk.filter(|_| self.gave_up.is_none()) {
            rk.qrd_proof_v = PROOF_V;
            sent.proof = true;
            if let Some(challenge) = self.challenge(&rk.id, now) {
                let sign = |old: Option<&KeyPair>| {
                    let text = RegText {
                        id: &rk.id,
                        uuid: &rk.uuid,
                        pk: &rk.pk,
                        old_pk: old.map_or(&[], |k| &k.1),
                        challenge,
                        server_pk,
                    };
                    let old_sig = match old {
                        // Checked, so that a pair that does not match cannot be the reason for a
                        // refusal: the old key is offered again and again.
                        // 先自查：不配对的旧密钥不能成为被拒的原因，因为它会一直附上。
                        Some(k) => text.sign_old(&k.0).filter(|s| text.verify_old(s))?,
                        None => Default::default(),
                    };
                    Some((text.sign_new(&keys.0)?, old_sig))
                };
                let old = old.filter(|k| k.1[..] != rk.pk[..] && k.1 != self.old_done);
                let signed = match &old {
                    Some(k) => sign(Some(k)).map(|s| (s, k.1.clone())),
                    None => None,
                }
                .or_else(|| sign(None).map(|s| (s, Vec::new())));
                match signed {
                    Some(((sig, old_sig), old_pk)) => {
                        rk.qrd_challenge = challenge.to_vec().into();
                        rk.qrd_sig = sig.into();
                        rk.qrd_old_pk = old_pk.clone().into();
                        rk.qrd_old_sig = old_sig.into();
                        sent.old_pk = old_pk;
                        sent.signed = true;
                    }
                    None => {
                        // Nothing to prove with; saying so would only be refused.
                        // 无法签名；声明支持证明只会被拒。
                        rk.qrd_proof_v = 0;
                        sent.proof = false;
                    }
                }
            }
        }
        sent.nonce = match before {
            // A request that was only for show must not become one that can change the ID.
            // 只为出示证明的请求，不能变成可以导致换编号的请求。
            Some(b) if (&b.id, &b.pk, b.show) == (&sent.id, &sent.pk, show) => b.nonce,
            _ => randombytes(16),
        };
        rk.qrd_nonce = sent.nonce.clone().into();
        sent
    }

    /// `id`, `pk`: what the device has now.
    pub fn answered(
        &mut self,
        sent: &Sent,
        answer: Answer,
        challenge: &[u8],
        id: &str,
        pk: &[u8],
        now: Instant,
    ) -> Next {
        self.take_challenge(challenge, &sent.id, now);
        let waits = self
            .waits
            .as_ref()
            .is_some_and(|(i, k)| (i, k) == (&sent.id, &sent.pk));
        if answer != Answer::NEED_PROOF {
            // While the key waits, only OK ends that. Whatever else is answered, the next try is in
            // a minute, and the user can still choose.
            // 密钥等待放行期间，只有 OK 能结束等待；回答别的，也是一分钟后再试，用户仍能选择。
            self.pending = (waits && answer != Answer::OK).then(|| Self::next_try(now));
        }
        if !matches!(answer, Answer::NEED_PROOF | Answer::KEY_PENDING)
            && !(waits && answer == Answer::UUID_MISMATCH)
        {
            // Something else than "pending", if only a fault of the server: time spent like that
            // is not time in which somebody could have allowed the key.
            // 回答的不是“等待放行”，哪怕只是服务器出错：这段时间里没有人能放行，不能算进去。
            self.contact = None;
        }
        if !sent.proof {
            if let Some((_, answered)) = &mut self.gave_up {
                *answered = true;
            }
        }
        match answer {
            Answer::OK => {
                self.asked = 0;
                self.waits = None;
                if sent.signed {
                    self.proved = sent.pk.clone();
                }
                if !sent.old_pk.is_empty() {
                    self.old_done = sent.old_pk.clone();
                }
                if (&sent.id[..], &sent.pk[..]) == (id, pk) {
                    Next::Registered
                } else {
                    Next::Outdated
                }
            }
            Answer::NEED_PROOF if !sent.proof => Next::Wait,
            Answer::NEED_PROOF => {
                // The challenge was too old or the server started again: the old key signs for the
                // new one as well, until that is accepted.
                // 多半是挑战过期或服务器重启过：换用新挑战时旧密钥照样签名，直到换密钥成功。
                self.asked += 1;
                if self.asked < MAX_ASKS {
                    return Next::Again;
                }
                log::warn!(
                    "the registration proof was refused {} times: registering without it",
                    self.asked
                );
                // Registered already: nothing to do without a proof.
                self.gave_up = Some((now, sent.show));
                if sent.show {
                    Next::Wait
                } else {
                    Next::Again
                }
            }
            Answer::KEY_PENDING => {
                self.pending = Some(Self::next_try(now));
                self.waits = Some((sent.id.clone(), sent.pk.clone()));
                if sent.signed {
                    // The proof was good; the next try, a minute later, takes a new challenge
                    // again. Without this, waiting would soon end in giving up on proofs.
                    // 证明本身没有问题；一分钟后重试时又要换新挑战。不清零的话，等几分钟就会放弃证明。
                    self.asked = 0;
                }
                // Without a proof the server keeps no request: nobody can allow this one.
                // 没带证明时服务器不留请求，没有人能放行，这段时间不算。
                self.counts = sent.signed;
                Next::Pending
            }
            Answer::UUID_MISMATCH if sent.show => {
                log::warn!("the server has this ID for another machine; not registering again");
                self.shows = MAX_SHOWS;
                Next::Wait
            }
            // The administrator may have changed the rules (`QRD_REG_PROOF`, "register again
            // once"): that must not cost the device its ID while the user was told to wait. The time
            // goes on, so a device nobody looks after still gets a new ID.
            // 管理员可能改了规则（`QRD_REG_PROOF`、“允许重新登记一次”），不能因此让正在等待的设备丢掉
            // 编号。计时照常，所以没人看管的设备最后仍会换编号。
            Answer::UUID_MISMATCH if waits => {
                self.asked = 0;
                self.counts = true;
                Next::Pending
            }
            Answer::UUID_MISMATCH => Next::TakeNewId,
            other => Next::Other(other),
        }
    }

    /// "Too frequent", and the server says that the key would have to be allowed but it could not
    /// keep the request (`RegisterPkResponse.qrd_key_no_room`). The user is told as for "pending";
    /// the time to a new ID does not run, since nobody can allow this key yet.
    ///
    /// 服务器回“太频繁”，并说明密钥需要放行、但请求没能记下（`RegisterPkResponse.qrd_key_no_room`）。照
    /// “等待放行”告诉用户；还没有人能放行，所以不计时。
    pub fn no_room(&mut self, sent: &Sent, challenge: &[u8], now: Instant) -> Next {
        self.take_challenge(challenge, &sent.id, now);
        self.pending = Some(Self::next_try(now));
        self.waits = Some((sent.id.clone(), sent.pk.clone()));
        self.asked = 0;
        self.contact = None;
        self.counts = false;
        Next::Pending
    }

    fn next_try(now: Instant) -> Instant {
        now + PAUSE + Duration::from_secs(thread_rng().gen_range(0..10))
    }

    /// After a start, when `stored` ([`Deadline`]) says that this ID and key were waiting: whichever
    /// server answers, that is not forgotten.
    ///
    /// 程序启动后，若保存的内容（[`Deadline`]）表明本编号和本密钥正在等待，则不论哪台服务器应答，都接着等。
    pub fn resume(&mut self, stored: &str, id: &str, pk: &[u8]) {
        if self.waits.is_none() && Deadline::is_for(stored, id, pk) {
            self.waits = Some((id.to_owned(), pk.to_vec()));
        }
    }

    /// The first server has just answered "pending": what to store ([`Deadline`]), and whether the
    /// time is up.
    pub fn wait_on(
        &mut self,
        stored: &str,
        server: &str,
        id: &str,
        pk: &[u8],
        now: Instant,
    ) -> (String, bool) {
        let heard = self.still_pending(now);
        let mut d = Deadline::from(stored, id, pk, server);
        let up = d.heard(heard);
        (d.to_json(), up)
    }

    /// The device has a new ID, or may try the one it has at once.
    pub fn stop_waiting(&mut self) {
        self.pending = None;
        self.contact = None;
        self.waits = None;
    }

    /// The key may have been released: asks again at the next tick.
    pub fn ask_now(&mut self, now: Instant) {
        self.pending = self.pending.map(|_| now);
    }

    pub fn server_pk(&self) -> Option<&[u8]> {
        self.server_pk.as_deref()
    }

    /// For how many seconds the server has been saying "pending" without a gap; `None` while no
    /// time counts, so that no new ID is on its way.
    ///
    /// 服务器已连续多少秒回答“等待放行”；`None` 表示现在不计时，也就不会自动换编号。
    pub fn lasted(&self) -> Option<u64> {
        self.contact.map(|c| c.1)
    }

    /// "Pending" was just heard: how many seconds that adds to the time waited, and how long contact
    /// has lasted. `Instant` cannot be set, unlike the clock.
    ///
    /// 刚收到“等待放行”：等待时间增加多少秒，以及已经连续联系了多久。`Instant` 不像系统时钟那样能被改动。
    fn still_pending(&mut self, now: Instant) -> (u64, u64) {
        if !self.counts {
            self.contact = None;
            return (0, 0);
        }
        let (gap, lasted) = match self.contact {
            Some((last, lasted)) if now.duration_since(last) <= CONTACT_GAP => {
                (now.duration_since(last).as_secs(), lasted)
            }
            _ => (0, 0),
        };
        self.contact = Some((now, lasted + gap));
        (gap, lasted + gap)
    }

    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    #[cfg(test)]
    pub fn pending_long_ago(&mut self) {
        self.pending = Some(Instant::now());
        self.contact = None;
    }

    /// The server waits for the administrator: nothing is sent for now.
    pub fn held(&self, now: Instant) -> bool {
        self.pending.is_some_and(|until| now < until)
    }
}

/// How long the user has, kept over restarts. Seconds, not a time of day: time asleep, offline or
/// switched off does not count, and setting the clock changes nothing.
///
/// 用户还有多少时间，重启后仍保留。记的是秒数而不是时刻：睡眠、断网、关机的时间都不算，改系统时钟也没有影响。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Deadline {
    id: String,
    key: String,
    waited: u64,
    limit: u64,
    /// The server that keeps saying "pending", see [`server_of`]. Empty from build 81.
    #[serde(default)]
    server: String,
}

fn fingerprint(pk: &[u8]) -> String {
    Sha256::digest(pk)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Which server this is: the address in the settings and the key it has to show.
pub fn server_of(host: &str, server_pk: Option<&[u8]>) -> String {
    let mut m = host.as_bytes().to_vec();
    m.push(0);
    m.extend(server_pk.unwrap_or_default());
    fingerprint(&m)
}

impl Deadline {
    fn read(stored: &str, id: &str, pk: &[u8]) -> Option<Self> {
        let key = fingerprint(pk);
        serde_json::from_str::<Self>(stored)
            .ok()
            .filter(|d| d.id == id && d.key == key)
    }

    /// Whether `stored` says that this ID and key wait to be allowed.
    pub fn is_for(stored: &str, id: &str, pk: &[u8]) -> bool {
        Self::read(stored, id, pk).is_some()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The stored one if it is about this ID and key, else a new one. What the user has waited for
    /// one server does not count for another, which nobody may have been asked to allow the key on;
    /// the time given with "Keep waiting" stays.
    ///
    /// 保存的内容若针对本编号和本密钥就沿用，否则新建。在一台服务器上等过的时间不能算到另一台头上，那边
    /// 可能还没有人知道要放行；“继续等待”给的时间保留。
    pub fn from(stored: &str, id: &str, pk: &[u8], server: &str) -> Self {
        match Self::read(stored, id, pk) {
            Some(d) if d.server == server => d,
            other => Self {
                id: id.to_owned(),
                key: fingerprint(pk),
                waited: 0,
                limit: other.map_or(NEW_ID_AFTER, |d| {
                    NEW_ID_AFTER.max(d.limit.saturating_sub(d.waited))
                }),
                server: server.to_owned(),
            },
        }
    }

    /// The server has just said "pending" again (`Host::still_pending`). True if the time is up.
    ///
    /// 服务器刚刚又回答“等待放行”（`Host::still_pending`）。时间用完时返回真。
    fn heard(&mut self, (more, lasted): (u64, u64)) -> bool {
        self.waited = self.waited.saturating_add(more);
        self.left(lasted) == 0
    }

    pub fn left(&self, lasted: u64) -> u64 {
        let left = self.limit.saturating_sub(self.waited);
        left.max(GRACE.saturating_sub(lasted))
    }

    pub fn keep_waiting(&mut self) {
        self.limit = self.waited.saturating_add(KEEP_WAITING);
    }
}

#[cfg(test)]
mod qrd_reg_state_tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::sign;

    const ID: &str = "310000001";
    const UUID: &[u8] = b"uuid";

    fn keys() -> KeyPair {
        let (pk, sk) = sign::gen_keypair();
        (sk.0.to_vec(), pk.0.to_vec())
    }

    /// A device, and the server it talks to.
    struct Pair {
        host: Host,
        keys: KeyPair,
        old: Option<KeyPair>,
        server: Vec<u8>,
        /// The challenge that is good now.
        good: [u8; CHALLENGE_LEN],
        sent: Option<Sent>,
        now: Instant,
    }

    impl Pair {
        fn new() -> Self {
            Self {
                host: Default::default(),
                keys: keys(),
                old: None,
                server: keys().1,
                good: [1; CHALLENGE_LEN],
                sent: None,
                now: Instant::now(),
            }
        }

        fn send(&mut self, show: bool) -> RegisterPk {
            let mut rk = RegisterPk {
                id: ID.to_owned(),
                uuid: UUID.to_vec().into(),
                pk: self.keys.1.clone().into(),
                ..Default::default()
            };
            let (before, old) = (self.sent.take(), self.old.clone());
            let server = Some(&self.server[..]);
            let sent = self
                .host
                .fill(&mut rk, before, show, &self.keys, old, server, self.now);
            assert_eq!(sent.nonce, rk.qrd_nonce);
            assert_eq!(rk.qrd_old_pk.is_empty(), rk.qrd_old_sig.is_empty());
            self.sent = Some(sent);
            rk
        }

        /// What a server that checks proofs answers.
        fn judge(&self, rk: &RegisterPk) -> Answer {
            if rk.qrd_proof_v == 0 {
                return Answer::OK;
            }
            let text = RegText {
                id: ID,
                uuid: UUID,
                pk: &rk.pk,
                old_pk: &rk.qrd_old_pk,
                challenge: &rk.qrd_challenge,
                server_pk: &self.server,
            };
            let old = rk.qrd_old_pk.is_empty() || text.verify_old(&rk.qrd_old_sig);
            if rk.qrd_challenge[..] == self.good && text.verify_new(&rk.qrd_sig) && old {
                Answer::OK
            } else {
                Answer::NEED_PROOF
            }
        }

        fn hear(&mut self, answer: Answer) -> Next {
            let c: &[u8] = if answer == Answer::OK {
                &[]
            } else {
                &self.good
            };
            let sent = self.sent.take().unwrap();
            let pk = self.keys.1.clone();
            self.host.answered(&sent, answer, c, ID, &pk, self.now)
        }

        fn later(&mut self, secs: u64) {
            self.now += Duration::from_secs(secs);
        }

        /// Until the server has the device; how many requests it took.
        fn register(&mut self) -> usize {
            for n in 1..9 {
                let rk = self.send(false);
                let answer = self.judge(&rk);
                match self.hear(answer) {
                    Next::Registered => return n,
                    Next::Again => {}
                    next => panic!("{next:?}"),
                }
            }
            panic!("a loop");
        }
    }

    #[test]
    fn a_new_device_proves_after_the_first_answer() {
        let mut p = Pair::new();
        let rk = p.send(false);
        assert_eq!(rk.qrd_proof_v, PROOF_V);
        assert!(rk.qrd_challenge.is_empty() && rk.qrd_sig.is_empty());
        // The answer is lost twice: the same request, so that a late answer counts.
        let nonce = rk.qrd_nonce.clone();
        assert_eq!(p.send(false).qrd_nonce, nonce);
        assert_eq!(p.hear(Answer::NEED_PROOF), Next::Again);
        assert_ne!(p.send(false).qrd_nonce, nonce);
        let rk = p.send(false);
        assert_eq!(p.judge(&rk), Answer::OK);
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        // Registering too often is no refusal of the proof, and brings a challenge.
        let mut p = Pair::new();
        p.send(false);
        let next = p.hear(Answer::TOO_FREQUENT);
        assert_eq!(next, Next::Other(Answer::TOO_FREQUENT));
        assert_eq!(p.register(), 1);
    }

    #[test]
    fn an_older_server_sees_one_field_more_and_nothing_else() {
        let mut p = Pair::new();
        let rk = p.send(false);
        assert!(rk.qrd_challenge.is_empty() && rk.qrd_sig.is_empty());
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        for _ in 0..100 {
            p.later(4);
            p.host.take_challenge(&[], ID, p.now);
            assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        }
    }

    #[test]
    fn without_a_usable_server_key_nothing_is_offered() {
        let mut p = Pair::new();
        p.host.take_challenge(&p.good, ID, p.now);
        let mut rk = RegisterPk {
            id: ID.to_owned(),
            pk: p.keys.1.clone().into(),
            ..Default::default()
        };
        p.host
            .fill(&mut rk, None, false, &p.keys, None, None, p.now);
        assert_eq!(rk.qrd_proof_v, 0);
        assert!(rk.qrd_challenge.is_empty() && rk.qrd_sig.is_empty());
        // Nor with a key of its own that cannot sign.
        p.keys.0 = vec![1, 2];
        p.host.take_challenge(&p.good, ID, p.now);
        let rk = p.send(false);
        assert!(rk.qrd_proof_v == 0 && rk.qrd_challenge.is_empty());
    }

    #[test]
    fn three_refusals_and_it_registers_without_a_proof() {
        let mut p = Pair::new();
        // The user entered another server's key: no signature will do.
        let right = std::mem::replace(&mut p.server, keys().1);
        for n in 1..=3 {
            assert_eq!(p.send(false).qrd_proof_v, PROOF_V);
            assert_eq!(p.hear(Answer::NEED_PROOF), Next::Again);
            // Over TCP, a new connection each time.
            p.host.new_connection();
            assert_eq!(p.host.asked, n);
        }
        // However long that takes, and if it gets no answer.
        for _ in 0..3 {
            p.later(100);
            assert_eq!(p.send(false).qrd_proof_v, 0);
        }
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        // For a minute nothing about proofs, then some tries, each at most three requests.
        p.host.gave_up = Some((p.now, true));
        p.later(59);
        p.host.take_challenge(&p.good, ID, p.now);
        assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        assert_eq!(p.send(false).qrd_proof_v, 0);
        p.hear(Answer::OK);
        let (mut shows, mut requests) = (0, 0);
        for _ in 0..1000 {
            p.later(4);
            p.host.take_challenge(&p.good, ID, p.now);
            if p.host.wants_show(0, ID, &p.keys.1, p.now) {
                shows += 1;
                loop {
                    requests += 1;
                    p.send(true);
                    if p.hear(Answer::NEED_PROOF) != Next::Again {
                        break;
                    }
                }
            }
        }
        assert!(shows <= MAX_SHOWS && requests <= 9, "{shows} {requests}");
        // The key is corrected: proves again at once.
        p.server = right;
        assert_eq!(p.send(false).qrd_proof_v, PROOF_V);
        assert!(p.hear(Answer::NEED_PROOF) == Next::Again && p.register() == 1);
    }

    /// A server that refuses even a request without a proof does not set off a storm.
    #[test]
    fn a_plain_request_refused_waits_for_the_timer() {
        let mut p = Pair::new();
        for _ in 0..3 {
            p.send(false);
            assert_eq!(p.hear(Answer::NEED_PROOF), Next::Again);
        }
        assert_eq!(p.send(false).qrd_proof_v, 0);
        assert_eq!(p.hear(Answer::NEED_PROOF), Next::Wait);
        p.later(61);
        assert_eq!(p.register(), 2);
    }

    #[test]
    fn challenges_belong_to_a_connection_an_id_and_a_minute() {
        let mut p = Pair::new();
        let proves = |p: &mut Pair| !p.send(false).qrd_sig.is_empty();
        p.host.take_challenge(&p.good, ID, p.now);
        assert!(proves(&mut p));
        p.later(56);
        assert!(!proves(&mut p));
        p.host.take_challenge(&p.good, ID, p.now);
        assert!(proves(&mut p));
        p.host.new_connection();
        assert!(!proves(&mut p));
        p.host.take_challenge(&p.good, "310000002", p.now);
        assert!(!proves(&mut p));
        for bad in [&[][..], &[1; 16], &[1; 4000]] {
            p.host.take_challenge(bad, ID, p.now);
            assert!(!proves(&mut p));
        }
    }

    #[test]
    fn a_replaced_key_signs_for_the_new_one_once() {
        let mut p = Pair::new();
        p.register();
        let old = std::mem::replace(&mut p.keys, keys());
        p.old = Some(old.clone());
        p.host.take_challenge(&p.good, ID, p.now);
        let rk = p.send(false);
        assert_eq!(rk.qrd_old_pk[..], old.1[..]);
        assert_eq!(p.judge(&rk), Answer::OK);
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        assert!(p.send(false).qrd_old_pk.is_empty());

        // The challenge is too old, or the server started again: it signs the next one too, however
        // often that happens, until the new key is accepted.
        let mut p = Pair::new();
        p.old = Some(old.clone());
        p.host.take_challenge(&[2; CHALLENGE_LEN], ID, p.now);
        for _ in 0..2 {
            let rk = p.send(false);
            assert_eq!(rk.qrd_old_pk[..], old.1[..]);
            assert_eq!(p.judge(&rk), Answer::NEED_PROOF);
            let rk = p.sent.take().unwrap();
            let pk = p.keys.1.clone();
            let next =
                p.host
                    .answered(&rk, Answer::NEED_PROOF, &[2; CHALLENGE_LEN], ID, &pk, p.now);
            assert_eq!(next, Next::Again);
        }
        p.host.take_challenge(&p.good, ID, p.now);
        let rk = p.send(false);
        assert_eq!(rk.qrd_old_pk[..], old.1[..]);
        assert_eq!(p.judge(&rk), Answer::OK);
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        assert!(p.send(false).qrd_old_pk.is_empty());
        // One that cannot sign, or not for this public key, is left out, both fields.
        for bad in [(vec![1], vec![2; 32]), (keys().0, keys().1)] {
            let mut p = Pair::new();
            p.old = Some(bad);
            assert_eq!(p.register(), 2);
        }
    }

    #[test]
    fn an_answer_counts_for_what_was_sent() {
        let mut p = Pair::new();
        p.send(false);
        let before = p.sent.clone().unwrap();
        p.keys = keys();
        assert_eq!(p.hear(Answer::OK), Next::Outdated);
        // A new key is a new request.
        p.sent = Some(before.clone());
        assert_ne!(p.send(false).qrd_nonce, before.nonce);
        assert_eq!(p.hear(Answer::OK), Next::Registered);
    }

    #[test]
    fn showing_the_proof_never_changes_the_id() {
        let mut p = Pair::new();
        // Known from before the program started: once, at the first challenge.
        assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        p.send(false);
        p.hear(Answer::OK);
        p.host.take_challenge(&p.good, ID, p.now);
        assert!(p.host.wants_show(0, ID, &p.keys.1, p.now));
        p.send(true);
        // Not again while the answer is on its way.
        assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        let nonce = p.sent.as_ref().unwrap().nonce.clone();
        assert_eq!(p.hear(Answer::UUID_MISMATCH), Next::Wait);
        p.later(3600);
        p.host.take_challenge(&p.good, ID, p.now);
        assert!(!p.host.wants_show(0, ID, &p.keys.1, p.now));
        // A needed one does, and never with the number of the other kind.
        p.send(true);
        let shown = p.sent.as_ref().unwrap().nonce.clone();
        p.send(false);
        assert_ne!(p.sent.as_ref().unwrap().nonce, shown);
        assert_ne!(shown, nonce);
        assert_eq!(p.hear(Answer::UUID_MISMATCH), Next::TakeNewId);
    }

    #[test]
    fn a_key_the_administrator_has_to_allow() {
        let mut p = Pair::new();
        p.register();
        p.send(false);
        assert_eq!(p.hear(Answer::KEY_PENDING), Next::Pending);
        assert!(p.host.held(p.now) && p.host.is_pending());
        p.later(59);
        assert!(p.host.held(p.now));
        p.later(12);
        assert!(!p.host.held(p.now) && p.host.is_pending());
        // Asked for a proof first: still waiting.
        p.send(false);
        p.hear(Answer::NEED_PROOF);
        assert!(p.host.is_pending());
        p.send(false);
        assert_eq!(p.hear(Answer::OK), Next::Registered);
        assert!(!p.host.is_pending());
    }

    #[test]
    fn the_time_to_choose_belongs_to_one_id_and_key() {
        let pk = [1u8; 32];
        let mut d = Deadline::from("", ID, &pk, "s");
        assert_eq!((d.waited, d.limit), (0, NEW_ID_AFTER));
        d.heard((900, 900));
        let stored = serde_json::to_string(&d).unwrap();
        // Restarts neither prolong nor shorten it.
        assert_eq!(Deadline::from(&stored, ID, &pk, "s"), d);
        assert_eq!(Deadline::from(&stored, "310000002", &pk, "s").waited, 0);
        assert_eq!(Deadline::from(&stored, ID, &[2; 32], "s").waited, 0);
    }

    /// Doc 72 §6.4: what was waited for one server is not held against the device at another.
    #[test]
    fn another_server_starts_the_time_anew() {
        let pk = [1u8; 32];
        let mut d = Deadline::from("", ID, &pk, "s");
        d.heard((NEW_ID_AFTER - 1, NEW_ID_AFTER - 1));
        let stored = |d: &Deadline| serde_json::to_string(d).unwrap();
        let other = Deadline::from(&stored(&d), ID, &pk, "t");
        assert_eq!((other.waited, other.limit), (0, NEW_ID_AFTER));
        assert_eq!(other.server, "t");
        // "Keep waiting" is the user's word, and holds there too, for what is left of it.
        d.keep_waiting();
        d.heard((3600, 3600));
        let other = Deadline::from(&stored(&d), ID, &pk, "t");
        assert_eq!((other.waited, other.limit), (0, KEEP_WAITING - 3600));
        // One stored by build 81 names no server.
        let mut v = serde_json::to_value(&d).unwrap();
        v.as_object_mut().unwrap().remove("server");
        assert_eq!(Deadline::from(&v.to_string(), ID, &pk, "s").waited, 0);
        // The same address with another key is another server.
        let of = |host: &str, pk: Option<&[u8]>| server_of(host, pk);
        assert_eq!(of("a", Some(&[1])), of("a", Some(&[1])));
        assert_ne!(of("a", Some(&[1])), of("a", Some(&[2])));
        assert_ne!(of("a", Some(&[1])), of("b", Some(&[1])));
        assert_ne!(of("a", None), of("a", Some(&[1])));
    }

    /// Only "pending" counts: not a server that answers with a fault, as while it starts.
    #[test]
    fn faults_of_the_server_do_not_count() {
        for fault in [Answer::SERVER_ERROR, Answer::TOO_FREQUENT] {
            let mut w = Waiting::new();
            w.pending_after(0);
            for _ in 0..100 {
                w.p.later(50);
                w.p.send(false);
                w.p.hear(fault);
                assert!(!w.pending_after(50));
            }
            assert_eq!(w.deadline().waited, 0, "{fault:?}");
        }
    }

    /// A device whose key waits, as [`on_pending`] treats it.
    struct Waiting {
        p: Pair,
        stored: String,
    }

    impl Waiting {
        fn new() -> Self {
            Self {
                p: Pair::new(),
                stored: String::new(),
            }
        }

        /// `secs` later the server answers `a` to a request with a proof, or without one.
        fn hears(&mut self, secs: u64, a: Answer, proof: bool) -> Next {
            self.p.later(secs);
            self.p.host.new_connection();
            if proof {
                self.p.host.take_challenge(&self.p.good, ID, self.p.now);
            }
            self.p.send(false);
            // As `answered` of the client does.
            self.p.host.resume(&self.stored, ID, &self.p.keys.1);
            self.p.hear(a)
        }

        /// What follows [`Next::Pending`].
        fn wait_on(&mut self) -> bool {
            let (pk, now) = (self.p.keys.1.clone(), self.p.now);
            let (stored, up) = self.p.host.wait_on(&self.stored, "s", ID, &pk, now);
            self.stored = stored;
            up
        }

        /// `secs` later the server is asked and still says "pending"; whether that gives up the ID.
        fn pending_after(&mut self, secs: u64) -> bool {
            assert_eq!(self.hears(secs, Answer::KEY_PENDING, true), Next::Pending);
            self.wait_on()
        }

        fn deadline(&self) -> Deadline {
            Deadline::from(&self.stored, ID, &self.p.keys.1, "s")
        }

        /// Asked every 65 s: how many seconds until the ID is given up.
        fn until_up(&mut self) -> u64 {
            (1..20_000)
                .find(|_| self.pending_after(65))
                .map(|n| n * 65)
                .expect("never")
        }

        fn restart(&mut self) {
            self.p.host = Host::default();
        }
    }

    #[test]
    fn half_an_hour_of_contact_gives_up_the_id() {
        let mut w = Waiting::new();
        assert!(!w.pending_after(0));
        let t = w.until_up();
        assert!((NEW_ID_AFTER..NEW_ID_AFTER + 65).contains(&t), "{t}");
    }

    #[test]
    fn time_without_contact_does_not_count() {
        for (hours, restart) in [(1, false), (12, false), (12, true), (24 * 30, true)] {
            let mut w = Waiting::new();
            w.pending_after(0);
            // 26 minutes, then asleep, offline or off.
            for _ in 0..24 {
                assert!(!w.pending_after(65));
            }
            if restart {
                w.restart();
            }
            assert!(!w.pending_after(hours * 3600));
            assert_eq!(w.deadline().waited, 24 * 65);
            let t = w.until_up();
            // What was left is less than the time to see the notice.
            assert!((GRACE..GRACE + 65).contains(&t), "{hours} {restart} {t}");
        }
        // Over and over: never.
        let mut w = Waiting::new();
        assert!((0..1000).all(|_| !w.pending_after(600)));
        assert_eq!(w.deadline().waited, 0);
    }

    /// Allowed while the time was running out, or while the device slept past the end of it: the
    /// next answer is OK, and nothing before that answer touches the ID.
    #[test]
    fn allowed_in_time_keeps_the_id() {
        for sleep in [71, 8 * 3600] {
            let mut w = Waiting::new();
            w.pending_after(0);
            while w.deadline().waited + 65 < NEW_ID_AFTER {
                assert!(!w.pending_after(65));
            }
            w.p.later(sleep);
            assert!(!w.p.host.held(w.p.now));
            w.p.send(false);
            assert_eq!(w.p.hear(Answer::OK), Next::Registered);
            assert!(!w.p.host.is_pending() && w.p.host.contact.is_none());
        }
    }

    #[test]
    fn keep_waiting_is_seven_days_of_contact() {
        let mut w = Waiting::new();
        w.pending_after(0);
        w.pending_after(65);
        let mut d = w.deadline();
        d.keep_waiting();
        assert!(d.left(65) > NEW_ID_AFTER);
        w.stored = serde_json::to_string(&d).unwrap();
        let t = w.until_up();
        assert!((KEEP_WAITING..KEEP_WAITING + 65).contains(&t), "{t}");
    }

    #[test]
    fn a_device_the_api_does_not_know_shows_again() {
        let mut p = Pair::new();
        assert!(p.host.wants_show(1, ID, &p.keys.1, p.now));
        p.send(true);
        p.hear(Answer::OK);
        p.later(3600);
        assert!(!p.host.wants_show(1, ID, &p.keys.1, p.now));
    }

    /// The administrator changed the rules while the user was told to wait: the server has the ID
    /// for another machine again. It is still only the time that costs the device its ID, also
    /// after a restart and after "Keep waiting".
    #[test]
    fn a_waiting_device_keeps_its_id_when_the_rules_change() {
        for (restart, longer) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut w = Waiting::new();
            assert!(!w.pending_after(0) && !w.pending_after(65));
            if longer {
                let mut d = w.deadline();
                d.keep_waiting();
                w.stored = d.to_json();
            }
            let mut n = 1;
            loop {
                if restart {
                    w.restart();
                }
                // Most of a restart is no contact; without one all of it counts.
                assert_eq!(w.hears(65, Answer::UUID_MISMATCH, true), Next::Pending);
                n += 1;
                if w.wait_on() || n == 200 {
                    break;
                }
                assert!(w.p.host.is_pending() && w.p.host.held(w.p.now));
            }
            let up = NEW_ID_AFTER.div_ceil(65);
            assert_eq!(
                n,
                if restart || longer { 200 } else { up },
                "{restart} {longer}"
            );
            // Allowed after all.
            assert_eq!(w.hears(65, Answer::OK, true), Next::Registered);
            // From then on as ever.
            w.stored.clear();
            assert_eq!(w.hears(65, Answer::UUID_MISMATCH, true), Next::TakeNewId);
        }
        // Not for another ID or key.
        let mut w = Waiting::new();
        w.pending_after(0);
        w.p.keys = keys();
        assert_eq!(w.hears(65, Answer::UUID_MISMATCH, true), Next::TakeNewId);
        w.restart();
        assert_eq!(w.hears(65, Answer::UUID_MISMATCH, true), Next::TakeNewId);
    }

    /// Whatever else the server answers, the user still sees the notice and can choose, and the
    /// device goes on asking once a minute.
    #[test]
    fn other_answers_do_not_end_the_waiting() {
        let mut w = Waiting::new();
        w.pending_after(0);
        for a in [Answer::SERVER_ERROR, Answer::TOO_FREQUENT] {
            assert_eq!(w.hears(65, a, true), Next::Other(a));
            assert!(w.p.host.is_pending() && w.p.host.held(w.p.now));
        }
        assert_eq!(w.p.host.lasted(), None);
        w.p.host.ask_now(w.p.now);
        assert!(w.p.host.is_pending() && !w.p.host.held(w.p.now));
        w.p.host.stop_waiting();
        w.p.send(false);
        w.p.hear(Answer::TOO_FREQUENT);
        assert!(!w.p.host.is_pending());
    }

    /// Every try in the wait begins with "prove it", since the challenge is too old by then. That
    /// must not add up to giving up.
    #[test]
    fn waiting_long_is_not_giving_up_on_proofs() {
        for a in [Answer::KEY_PENDING, Answer::UUID_MISMATCH] {
            let mut w = Waiting::new();
            w.pending_after(0);
            for _ in 0..2 * MAX_ASKS {
                assert_eq!(w.hears(65, Answer::NEED_PROOF, false), Next::Again);
                assert_eq!(w.hears(0, a, true), Next::Pending);
                w.wait_on();
            }
            assert!(w.p.host.gave_up.is_none());
        }
    }

    /// Without a proof the server keeps no request, so there is nothing anybody could allow.
    #[test]
    fn without_a_proof_no_time_counts() {
        let mut w = Waiting::new();
        for _ in 0..100 {
            assert_eq!(w.hears(65, Answer::KEY_PENDING, false), Next::Pending);
            assert!(!w.wait_on());
            assert_eq!(w.p.host.lasted(), None);
        }
        assert_eq!(w.deadline().waited, 0);
        w.pending_after(65);
        assert_eq!(w.p.host.lasted(), Some(0));
        w.pending_after(65);
        assert_eq!(w.p.host.lasted(), Some(65));
    }

    /// No room for the request from the start: the user is told, also after a restart, and the ID
    /// stays for as long as nobody can allow the key.
    #[test]
    fn no_room_is_pending_without_a_countdown() {
        let mut w = Waiting::new();
        for n in 0..100 {
            if n == 50 {
                w.restart();
            }
            w.p.later(65);
            w.p.host.take_challenge(&w.p.good, ID, w.p.now);
            w.p.send(false);
            let sent = w.p.sent.take().unwrap();
            assert_eq!(w.p.host.no_room(&sent, &[], w.p.now), Next::Pending);
            assert!(!w.wait_on());
            assert!(w.p.host.is_pending() && w.p.host.held(w.p.now));
            assert_eq!(w.p.host.lasted(), None);
        }
        assert_eq!(w.deadline().waited, 0);
        // The rules change meanwhile: no new ID at once.
        w.restart();
        assert_eq!(w.hears(65, Answer::UUID_MISMATCH, true), Next::Pending);
        // There is room now: from here on the time runs.
        let t = w.until_up();
        assert!((NEW_ID_AFTER..NEW_ID_AFTER + 130).contains(&t), "{t}");
        assert_eq!(w.hears(65, Answer::OK, true), Next::Registered);
    }
}
