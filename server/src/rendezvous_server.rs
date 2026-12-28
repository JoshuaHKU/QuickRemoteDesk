//! The ID server: device registration and signalling.
//!
//! Devices register their ID, address and public key over UDP (or WebSocket)
//! and keep the entry alive with heartbeats. A controller asks for a target by
//! ID; the server answers with the target's signed key and passes the hole
//! punching and relay requests between the two. It never sees session content.
//!
//! Everything that arrives here is untrusted: signalling is not encrypted and
//! UDP sources can be forged. IDs are checked before they are stored, requests
//! are counted per source, and "same account" (no password needed) is decided
//! here only from a proof bound to the target, then handed to the target as a
//! grant signed with the server key.
//!
//! ID 服务器：设备注册与信令。
//! 设备用 UDP（或 WebSocket）登记 ID、地址和公钥，并靠心跳保持在线。控制端按 ID 请求
//! 目标，服务器给出目标的签名公钥，并在双方之间传递打洞和中继请求；会话内容不经过这里。
//! 这里收到的一切都不可信：信令没有加密，UDP 来源可以伪造。所以 ID 要先校验再入库，
//! 请求按来源限速；“同账号免密”只凭绑定到目标设备的证明来判断，再以服务器密钥签名的
//! 授权交给目标设备核对。

use crate::common::*;
use crate::peer::*;
use crate::regproof::{KeyChange, Offer};
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{
            KEY_PENDING, NEED_PROOF, SERVER_ERROR, TOO_FREQUENT, UUID_MISMATCH,
        },
        *,
    },
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::sign;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
}

const REG_TIMEOUT: i64 = 30_000;
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
/// A requester waiting on its TCP/WS connection for the target's answer.
struct Pending {
    sink: Sink,
    /// The device it asked for: only that one may answer (doc 43 S-B01).
    target: String,
    /// It asked for a relay: the target's plain RelayResponse names no device.
    relay: bool,
    /// Set while a forwarded PunchHoleRequest waits for its answer.
    asked: Option<Asked>,
}

/// The question a requester waits on (doc 70 §3): dropped together with the wait, and its timer
/// with it, so an answered or closed connection leaves nothing behind.
///
/// 请求方正在等的那一问（文档 70 §3）。随等待一起丢弃，定时任务也随之结束，所以已经回答或已经关闭的
/// 连接不留下任何东西。
struct Asked {
    /// Never used twice in this process: the table is keyed by address, and a later connection
    /// may come from the same one.
    ///
    /// 整个进程内不重复：等待表按地址登记，后来的连接可能来自同一地址。
    serial: u64,
    at: Instant,
    timer: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if let Some(t) = self.timer.take() {
            t.abort();
        }
    }
}

static ASKED_SERIAL: AtomicU64 = AtomicU64::new(1);

enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
    /// A browser session served by this process (`web::relay`): only the
    /// target's RelayResponse ever goes there, see `web_relay_answer`.
    Web(tokio::sync::oneshot::Sender<WebAnswer>),
}
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);

// LOCAL FORK (legacy 1.9): UDP hole punching. The client and controlled side have
// supported it since upstream 1.4.x (UDP NAT test, then KCP over the punched
// socket); only the open-source server was missing its three pieces:
//   1. answer `TestNatRequest` over UDP, so the client learns its public UDP port;
//   2. forward `udp_port` / `force_relay` in the `PunchHole` sent to the peer;
//   3. accept the peer's `PunchHoleSent` over UDP and tell the requester the
//      peer's public UDP address with `is_udp = true`.
// Every failure falls back to the old TCP punch / relay on the client, so the
// worst case is the previous behaviour. `UDP_PUNCH=N` turns all three off.
static UDP_PUNCH: AtomicBool = AtomicBool::new(true);

// IPv6 P2P. The client has carried it since upstream 1.4: the requester puts
// its public IPv6 address in `PunchHoleRequest.socket_addr_v6`, the peer
// starts a UDP (KCP) punch towards it and answers with its own IPv6 address
// in `PunchHoleSent` / `LocalAddr` / `RelayResponse`; whichever of IPv6, IPv4
// punch and relay finishes its handshake first carries the session. The
// open-source server never copied those fields across, so the feature was
// dead. `QRD_IPV6_PUNCH=N` turns the forwarding off (clients then fall back
// to IPv4 punch / relay, as before). Only global-unicast addresses are passed
// on, so a requester cannot point the peer at link-local, loopback or
// private ranges.
static IPV6_PUNCH: AtomicBool = AtomicBool::new(true);

/// Whether UDP hole punching is served (advertised as `udp` in `/api/qrd/caps`).
pub fn udp_punch_enabled() -> bool {
    UDP_PUNCH.load(Ordering::SeqCst)
}

/// Whether IPv6 addresses are forwarded (advertised as `ipv6` in `/api/qrd/caps`).
pub fn ipv6_punch_enabled() -> bool {
    IPV6_PUNCH.load(Ordering::SeqCst)
}

// RequestRelay (b39): the target connects to whatever relay the message names,
// and upstream let the requester choose it. Now only a relay this server is
// configured with (`-r` / `RELAY-SERVERS`, plus `local-ip` when `--mask` is
// set) is forwarded; any other is refused with a `RelayResponse` naming the
// reason. Without `-r` the server does not know the relay's public name
// (clients derive it from the rendezvous host), so nothing is restricted and
// a warning is logged at startup.

/// Refusal reasons sent back in `RelayResponse.refuse_reason`; the client
/// shows them as the connection error.
const RELAY_REFUSED_OFFLINE: &str = "Remote desktop is offline";
const RELAY_REFUSED_FOREIGN: &str = "Relay server not allowed by the ID server";
const RELAY_REFUSED_KEY: &str = "Key mismatch";
/// At most one refusal line per source (IPv4 address or IPv6 /64) per this many seconds.
const RELAY_REFUSAL_LOG_SECS: u64 = 60;

lazy_static::lazy_static! {
    /// Doc 29 (29b A2): concurrent signalling connections (41115, 41116,
    /// 41118) and new ones per source. Each device keeps one 41116
    /// connection, so the cap is far above the device count.
    static ref SIGNAL_GATE: crate::conngate::ConnGate = crate::conngate::ConnGate::from_env(
        "signalling",
        "QRD_SIGNAL_MAX_CONN",
        8192,
        "QRD_SIGNAL_CONN_PER_MIN",
        240,
        "QRD_SIGNAL_MAX_PER_SOURCE",
        256,
    );
    static ref RELAY_REFUSAL_LOGGED: std::sync::Mutex<HashMap<String, (Instant, u32)>> =
        Default::default();
    /// Doc 46 S-01: device IDs the server has never seen, registered per
    /// minute in all. RegisterPk comes over UDP, whose source address can be
    /// made up, so the per-source limits of `check_ip_blocker` cannot bound
    /// how fast the device table grows; this does. One bucket (key "").
    static ref NEW_IDS: crate::ratelimit::RateLimiter = crate::ratelimit::RateLimiter::new(
        new_id_per_min(),
        std::time::Duration::from_secs(60),
    );
}

/// Doc 46 S-01: default of `QRD_NEW_ID_PER_MIN`. A fleet that reinstalls
/// hundreds of machines at once is far below it.
const NEW_ID_PER_MIN_DEFAULT: u32 = 600;
/// Doc 46 S-01: the longest uuid a client sends is a machine id (36 bytes) or,
/// failing that, its 32-byte public key; this leaves room.
const RK_UUID_MAX: usize = 128;
/// Doc 46 S-01: hostname / platform kept from RegisterPk, in characters.
const RK_HOSTNAME_MAX: usize = 128;
const RK_PLATFORM_MAX: usize = 64;
/// Doc 46 S-01: in-memory device entries not registered for this long are
/// dropped (`PeerMap::evict_idle`); `get` reloads them from the database.
const PEER_IDLE_EVICT: Duration = Duration::from_secs(24 * 3600);
/// How often the idle entries are looked for.
const PEER_EVICT_EVERY: Duration = Duration::from_secs(600);
/// When the new-ID cap was last logged (ms): one line a minute.
static NEW_IDS_LOGGED: AtomicU64 = AtomicU64::new(0);
/// Doc 48 H-1: default of `QRD_MAX_PEERS`, the most rows the device table may
/// have before new IDs are refused: about 100 MB on disk and, since only
/// devices registered within a day stay in memory, at most about 140 MB there.
const PEER_ROWS_MAX_DEFAULT: u32 = 100_000;
/// Doc 48 H-1: how often rows that look made up are deleted
/// (`PeerMap::purge_unused`), and how old they must be.
/// Doc 49 R-3: 24 h and every 10 min, so a full table recovers about a day
/// after a flood stops (it was 72 h and hourly: about 77 h).
const PEER_PURGE_EVERY: Duration = Duration::from_secs(600);
const PEER_PURGE_AGE_HOURS: i64 = 24;

/// `QRD_MAX_PEERS`, or its default when unset or not a positive number.
fn peer_rows_max() -> u32 {
    static V: Lazy<u32> = Lazy::new(|| {
        let v = get_arg("QRD_MAX_PEERS");
        match v.trim().parse::<u32>() {
            Ok(n) if n > 0 => n,
            _ => {
                if !v.trim().is_empty() {
                    log::warn!(
                        "QRD_MAX_PEERS={v:?} is not a positive number, using {PEER_ROWS_MAX_DEFAULT}"
                    );
                }
                PEER_ROWS_MAX_DEFAULT
            }
        }
    });
    *V
}

/// Doc 48 H-1: the device table is full. A warning a minute, a server alarm
/// (pushed to the admins) an hour.
fn note_peers_full(rows: i64) {
    static LOGGED: AtomicU64 = AtomicU64::new(0);
    static ALARMED: AtomicU64 = AtomicU64::new(0);
    let now = hbb_common::get_time().max(0) as u64 / 1000;
    let max = peer_rows_max();
    if now >= LOGGED.load(Ordering::Relaxed) + 60 {
        LOGGED.store(now, Ordering::Relaxed);
        log::warn!(
            "device table full ({rows} rows, QRD_MAX_PEERS={max}): new IDs are refused (logged once a minute)"
        );
    }
    if now >= ALARMED.load(Ordering::Relaxed) + 3600 {
        ALARMED.store(now, Ordering::Relaxed);
        tokio::spawn(crate::qrd::peers_full_alarm(rows, max));
    }
}

/// `QRD_NEW_ID_PER_MIN`, or its default when unset or not a positive number.
fn new_id_per_min() -> u32 {
    let v = get_arg("QRD_NEW_ID_PER_MIN");
    match v.trim().parse::<u32>() {
        Ok(n) if n > 0 => n,
        _ => {
            if !v.trim().is_empty() {
                log::warn!(
                    "QRD_NEW_ID_PER_MIN={v:?} is not a positive number, using {NEW_ID_PER_MIN_DEFAULT}"
                );
            }
            NEW_ID_PER_MIN_DEFAULT
        }
    }
}

/// Doc 46 S-01 / doc 48 M-1: a device ID that may be registered: 6-64 bytes,
/// an ASCII letter or digit first, then `\w` or `-`, with `\w` read as the `regex` crate reads it (Unicode
/// letters, combining marks, digits, connector punctuation, ZWJ/ZWNJ). That is
/// the client's own custom-ID rule (`is_valid_custom_id`, `[\w-]`), so any ID
/// a client could take passes: one refused here gets UUID_MISMATCH and
/// silently takes a new random ID, losing its binding and name. Spaces,
/// control characters and other format characters (bidi overrides, zero-width
/// space) are not `\w`, so they stay out of the logs and the table.
///
/// 可以注册的设备 ID：6–64 字节，首字符是 ASCII 字母或数字，其余与客户端自定义
/// ID 的规则一致。规则必须与客户端相同：被拒的设备会悄悄换成随机 ID，丢掉绑定和
/// 名称。空格、控制字符和不可见字符进不了日志和数据表。
pub(crate) fn registrable_id(id: &str) -> bool {
    // Doc 49 R-6: the first character is an ASCII letter or digit, as in
    // every ID a client takes (custom: `^[a-zA-Z]`, generated: digits), so
    // no ID starts with something invisible (ZWJ, a combining mark).
    static ID_RE: Lazy<regex::Regex> =
        Lazy::new(|| regex::Regex::new(r"^[A-Za-z0-9][\w-]*$").expect("ID pattern"));
    (6..=64).contains(&id.len()) && ID_RE.is_match(id)
}

/// `s` cut to at most `max` characters (on a character boundary).
fn cut_chars(mut s: String, max: usize) -> String {
    if let Some((i, _)) = s.char_indices().nth(max) {
        s.truncate(i);
    }
    s
}

/// Whether a RegisterPk's uuid and key have shapes a client sends: a uuid of
/// 1..=`RK_UUID_MAX` bytes and an Ed25519 public key of exactly 32 bytes.
fn rk_fields_ok(uuid: &[u8], pk: &[u8]) -> bool {
    !uuid.is_empty() && uuid.len() <= RK_UUID_MAX && pk.len() == 32
}

/// `host[:port]` as clients resolve it (`check_port(.., RELAY_PORT)`): host in
/// lower case without a trailing dot (IP literals in canonical form), port
/// defaulting to `RELAY_PORT`. `None` for anything unparsable.
fn relay_endpoint(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    let default = config::RELAY_PORT as u16;
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after {
            "" => default,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (h, port)
    } else if s.matches(':').count() > 1 {
        // A bare IPv6 address: clients add the default port.
        (s, default)
    } else if let Some((h, p)) = s.split_once(':') {
        (h, p.parse().ok()?)
    } else {
        (s, default)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || port == 0 || host.contains(|c: char| c.is_whitespace() || c == '/') {
        return None;
    }
    let host = match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host,
    };
    Some((host, port))
}

/// b45: fallback relays for the requester at `addr_a` (picked with its
/// punch request), never the relay it is being sent to.
///
/// b45：给 `addr_a` 处请求方的备用中继（打洞请求时已选好），不含本次要它去的那台。
fn relay_alts_for(addr_a: SocketAddr, relay_server: &str) -> Vec<String> {
    let mut alts = crate::relays::take_alts(addr_a);
    alts.retain(|a| a != relay_server);
    alts
}

/// Whether `requested` names one of this server's relays (the configured list
/// or this host's own address), compared as normalised `host:port`. Guards
/// relay requests and failure reports against arbitrary third-party hosts.
///
/// `requested` 是否为本服务器的中继（按规范化的 host:port 比较），防止把请求引向任意第三方主机。
fn relay_is_ours(requested: &str, configured: &[String], local_ip: &str) -> bool {
    let Some(want) = relay_endpoint(requested) else {
        return false;
    };
    configured
        .iter()
        .map(String::as_str)
        .chain((!local_ip.is_empty()).then_some(local_ip))
        .filter_map(relay_endpoint)
        .any(|c| c == want)
}

/// An address for log lines: the last IPv4 octet / the IPv6 interface part hidden.
fn masked_ip(ip: IpAddr) -> String {
    match crate::switches::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.x", o[0], o[1], o[2])
        }
        IpAddr::V6(_) => crate::ratelimit::ip_key(ip),
    }
}

static IP_BLOCKER_SWEPT_MS: AtomicU64 = AtomicU64::new(0);

/// Doc 46 S-01: whether a full `IP_BLOCKER` sweep may run now (at most one a
/// second); claims the slot when it returns `true`.
fn ip_blocker_sweep_due() -> bool {
    let now = hbb_common::get_time().max(0) as u64;
    let last = IP_BLOCKER_SWEPT_MS.load(Ordering::Relaxed);
    now >= last + 1000
        && IP_BLOCKER_SWEPT_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Doc 46 S-01 follow-up: most sources `IP_BLOCKER` keeps. An entry stays
/// a day once it registered an ID, so spoofed UDP sources could otherwise
/// grow the map without end. Doc 48 H-2: with at most
/// `IP_BLOCKER_IDS_PER_DAY` hashed IDs each (8 bytes, whatever the ID's
/// length), a full map is about 120 MB at worst.
const IP_BLOCKER_MAX: usize = 50_000;
/// Doc 48 H-2: distinct IDs one source may register in a day (upstream: 300).
/// A whole office behind one address registers far fewer new devices a day.
const IP_BLOCKER_IDS_PER_DAY: usize = 100;

/// Doc 48 H-2: what `IP_BLOCKER` keeps of an ID: a 64-bit hash, keyed per
/// process, so an entry's size does not depend on the ID's length and the
/// IDs cannot be read back from memory.
fn ip_blocker_id_hash(id: &str) -> u64 {
    use std::hash::BuildHasher;
    static KEY: Lazy<std::collections::hash_map::RandomState> = Lazy::new(Default::default);
    KEY.hash_one(id)
}

/// The body of `check_ip_blocker`, on a given map so the tests need not
/// touch the shared one.
///
/// When the map is full even after a sweep, a source not in it is let
/// through without being recorded. Refusing instead would let whoever fills
/// the map with spoofed sources stop every new device from registering; the
/// global cap on new IDs a minute (`QRD_NEW_ID_PER_MIN`) still applies
/// (doc 46a §5, 388aa46; kept by design after doc 47 #7).
fn ip_blocker_admit(map: &mut IpBlockMap, ip: &str, id: &str, max: usize) -> bool {
    let now = Instant::now();
    // Doc 46 S-01: past 10 000 sources every new one used to sweep the
    // whole map, in the UDP loop; spoofed sources made that a sweep per
    // datagram. Once a second is enough to keep it bounded.
    if map.len() > 10_000.min(max) && !map.contains_key(ip) && ip_blocker_sweep_due() {
        map.retain(|_, (a, b)| ip_blocker_keep(a, b));
    }
    let h = ip_blocker_id_hash(id);
    if let Some(old) = map.get_mut(ip) {
        let counter = &mut old.0;
        if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
            counter.0 = 0;
        } else if counter.0 > 30 {
            return false;
        }
        counter.0 += 1;
        counter.1 = now;

        let counter = &mut old.1;
        if counter.1.elapsed().as_secs() > DAY_SECONDS {
            counter.0.clear();
        }
        if !counter.0.contains(&h) {
            if counter.0.len() >= IP_BLOCKER_IDS_PER_DAY {
                return false;
            }
            counter.0.insert(h);
            // Doc 48 H-2: only a new ID restarts the day, so a source that
            // keeps sending IDs it already has leaves after a minute.
            counter.1 = now;
        }
    } else if map.len() >= max {
        note_ip_blocker_full(max);
    } else {
        map.insert(
            ip.to_owned(),
            ((1, now), (std::collections::HashSet::from([h]), now)),
        );
    }
    true
}

/// Whether an `IP_BLOCKER` entry is still needed: its per-minute counter is
/// live, or it registered an ID within a day.
fn ip_blocker_keep(a: &(u32, Instant), b: &(std::collections::HashSet<u64>, Instant)) -> bool {
    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
        || (!b.0.is_empty() && b.1.elapsed().as_secs() <= DAY_SECONDS)
}

/// `IP_BLOCKER` is full: one warning a minute.
fn note_ip_blocker_full(max: usize) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = hbb_common::get_time().max(0) as u64 / 1000;
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60 {
        LAST.store(now, Ordering::Relaxed);
        log::warn!(
            "IP_BLOCKER full ({max} sources): new sources are not tracked (logged once a minute)"
        );
    }
}

/// Doc 46 S-04 (interim): a RelayResponse without an ID is the target's
/// plain "I am connecting to the relay" to a forwarded RequestRelay (b35-b58
/// clients send no ID there), and `may_answer` cannot tell who sent it. The
/// requester's `request_relay` reads nothing from it but `refuse_reason`, so
/// whatever such an answer could steer is cleared: a refusal text shown as the
/// connection error, a relay, private candidates, an IPv6 address.
///
/// 没有写明设备 ID 的中继应答，无法确认是谁发的，所以清掉其中所有能影响发起方
/// 的内容（拒绝理由、中继地址、候选地址、密钥等），只留会话编号。
fn strip_anonymous_relay_answer(rr: &mut RelayResponse) {
    rr.refuse_reason.clear();
    rr.relay_server.clear();
    rr.qrd_candidates.clear();
    rr.qrd_candidate_secret = Default::default();
    rr.socket_addr_v6 = Default::default();
    // Doc 48 L-2: nor a key or ID the requester might one day trust. The
    // uuid stays: it names the relay session both sides join.
    rr.union = None;
}

/// Doc 46 S-01: one line a minute at most while new IDs are refused.
fn note_new_ids_refused() {
    let now = hbb_common::get_time() as u64 / 1000;
    let last = NEW_IDS_LOGGED.load(Ordering::Relaxed);
    if now >= last + 60
        && NEW_IDS_LOGGED
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        log::warn!(
            "new device IDs refused: over QRD_NEW_ID_PER_MIN ({}) (logged once a minute)",
            new_id_per_min()
        );
    }
}

/// `Some(n)`: log this refusal now, mentioning `n` folded since the last
/// line from the same source. `None`: stay quiet.
fn relay_refusal_should_log(ip: IpAddr) -> Option<u32> {
    let now = Instant::now();
    let window = Duration::from_secs(RELAY_REFUSAL_LOG_SECS);
    let mut m = RELAY_REFUSAL_LOGGED
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if m.len() > 10_000 {
        m.retain(|_, (at, _)| now.saturating_duration_since(*at) < window);
    }
    match m.get_mut(&crate::ratelimit::ip_key(ip)) {
        Some((at, folded)) if now.saturating_duration_since(*at) < window => {
            *folded += 1;
            None
        }
        Some((at, folded)) => {
            let n = *folded;
            *at = now;
            *folded = 0;
            Some(n)
        }
        None => {
            m.insert(crate::ratelimit::ip_key(ip), (now, 0));
            Some(0)
        }
    }
}

/// `bytes` if it is a mangled IPv6 socket address worth forwarding: global
/// unicast (2000::/3), non-zero port, not refused by `netguard::blocked_v6`
/// (documentation, Teredo 2001::/32, ...), and not 6to4 (2002::/16) at all --
/// a tunnel endpoint is not a host to punch to. Anything else --
/// including IPv4, which never belongs in these fields -- becomes empty.
fn forwardable_v6(bytes: &hbb_common::bytes::Bytes) -> hbb_common::bytes::Bytes {
    if !IPV6_PUNCH.load(Ordering::SeqCst) || bytes.len() != 18 {
        return Default::default();
    }
    match AddrMangle::decode(bytes) {
        SocketAddr::V6(a)
            if a.port() != 0
                && (a.ip().segments()[0] & 0xe000) == 0x2000
                && a.ip().segments()[0] != 0x2002
                && !crate::netguard::blocked_v6(*a.ip()) =>
        {
            bytes.clone()
        }
        _ => Default::default(),
    }
}
// Per-IP budget for UDP TestNatResponse. A client sends ~10 probes per connect
// attempt; the reply is a handful of bytes, but it is still a reflector for a
// spoofed source, so cap it.
const UDP_NAT_TEST_BUDGET: u32 = 40;
const UDP_NAT_TEST_WINDOW_SECS: u64 = 10;
/// Sources kept at most: beyond it new ones are not tracked, and are answered
/// only within `UDP_NAT_TEST_OVERFLOW_PER_MIN`.
const UDP_NAT_TEST_SOURCES: usize = 20_000;
/// Doc 46 S-06: answers per minute, in all, to sources the full table cannot
/// take. Refusing them outright let spoofed sources keep every real new
/// client from its NAT test; one shared budget keeps those working, and the
/// reflection still bounded, while the table is full.
const UDP_NAT_TEST_OVERFLOW_PER_MIN: u32 = 6000;
static UDP_NAT_TEST_OVERFLOW: Lazy<crate::ratelimit::RateLimiter> = Lazy::new(|| {
    crate::ratelimit::RateLimiter::new(
        UDP_NAT_TEST_OVERFLOW_PER_MIN,
        std::time::Duration::from_secs(60),
    )
});
/// When expired sources were last removed.
static UDP_NAT_TEST_SWEPT: AtomicU64 = AtomicU64::new(0);
static UDP_NAT_TEST_LIMIT: Lazy<TokioMutex<HashMap<String, (u32, Instant)>>> =
    Lazy::new(|| TokioMutex::new(HashMap::new()));

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry {
    tm: Instant,
    from_ip: String,
    to_ip: String,
    to_id: String,
}
static PUNCH_REQS: Lazy<TokioMutex<std::collections::VecDeque<PunchReqEntry>>> =
    Lazy::new(|| TokioMutex::new(Default::default()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
/// Doc 29 (29b B2): the console's punch-request log keeps at most this many
/// entries, none older than a day.
const PUNCH_REQS_MAX: usize = 10_000;
const PUNCH_REQS_MAX_AGE: Duration = Duration::from_secs(86_400);

/// Appends to the punch-request log, dropping what is too old or too many.
fn push_punch_req(log: &mut std::collections::VecDeque<PunchReqEntry>, e: PunchReqEntry) {
    log.push_back(e);
    while log.len() > PUNCH_REQS_MAX
        || log
            .front()
            .is_some_and(|f| f.tm.elapsed() > PUNCH_REQS_MAX_AGE)
    {
        log.pop_front();
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
}

/// A same-account decision: the requesting device and its registered
/// key when the proof named one (p2), empty for a p1 / raw-token grant.
#[derive(Default, Debug, PartialEq)]
struct SameAccount {
    granted: bool,
    requester_id: String,
    requester_pk: Vec<u8>,
    /// The proof is good and names a device under a temporary limit (doc 66 §4): the request is
    /// to be refused altogether, whatever the target.
    limited: bool,
}

/// The ID / signalling server: registrations, punch-hole and relay requests
/// over UDP, TCP and WebSocket. Cloned per connection; shared state sits
/// behind the `Arc`s.
#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Pending>>>,
    /// Doc 76: devices registered over a TCP/WS connection, by that connection's address.
    tcp_regs: crate::tcpreg::TcpRegs,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    /// [`crate::noanswer::wait_time`], read at start.
    no_answer: Duration,
    /// [`crate::tcpreg::HEARTBEAT`]; shorter in tests.
    heartbeat: Duration,
    /// In place of `tcpreg::max()`, for tests.
    tcp_reg_max: Option<usize>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

/// The main UDP port. Without its socket the main loop serves everything else and goes on
/// trying to open it.
///
/// 主 UDP 端口。还没有 `socket` 时，主循环照常处理其他端口，同时不断重试打开它。
struct MainUdp {
    socket: Option<FramedSocket>,
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
    /// Told each time it is open.
    opened: Arc<tokio::sync::Notify>,
}

impl MainUdp {
    async fn new(bind_addr: Option<IpAddr>, port: i32, rmem: usize) -> Self {
        let mut udp = Self {
            socket: None,
            bind_addr,
            port,
            rmem,
            opened: Default::default(),
        };
        // Why it failed is said by `open`, which comes next.
        let first = create_udp_listener(bind_addr, port, rmem).await.ok();
        udp.set(first);
        udp
    }

    fn set(&mut self, socket: Option<FramedSocket>) {
        crate::selfcheck::set_signal_shut(socket.is_none());
        if socket.is_some() {
            self.opened.notify_one();
        }
        self.socket = socket;
    }

    /// A new socket for the port, as soon as it can be had. Apart from `self`, so that it can
    /// go on across the turns of the main loop.
    fn open(&self) -> impl std::future::Future<Output = FramedSocket> {
        let (bind_addr, port, rmem) = (self.bind_addr, self.port, self.rmem);
        async move {
            crate::common::open_port(&format!("udp {port} (registration)"), || {
                create_udp_listener(bind_addr, port, rmem)
            })
            .await
        }
    }

    /// The next datagram; never, without a socket.
    async fn next(&mut self) -> Option<ResultType<(BytesMut, SocketAddr)>> {
        match &mut self.socket {
            Some(s) => Some(s.next().await?.map(|(b, a)| (b, a.into()))),
            None => std::future::pending().await,
        }
    }
}

impl RendezvousServer {
    /// [`Self::start_with_bind`] on every address.
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    /// Runs QRDeskServer until a termination signal or a fatal error: opens the
    /// database (see `peer::db_open_mode`), loads or creates the server key, and
    /// serves signalling on `port` (UDP and TCP), the NAT test on `port - 1` (UDP and TCP),
    /// WebSocket on `port + 2` and the HTTP APIs (`api::serve`). `serial` is the
    /// configuration serial sent to clients; `rmem` the UDP receive buffer size.
    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        // legacy 1.8.0: before anything slow (database, migrations), so a SIGHUP or
        // SIGUSR1 during start-up neither kills the process nor gets lost.
        crate::api::install_signal_handlers();
        // Checked before get_server_sk, which creates the key file.
        let key_file_existed = std::path::Path::new("id_ed25519").exists();
        let (key, sk) = Self::get_server_sk(key);
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new(crate::peer::db_open_mode(key_file_existed)).await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut udp = MainUdp::new(bind_addr, port, rmem).await;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            tcp_regs: Default::default(),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
            }),
            no_answer: crate::noanswer::wait_time(),
            heartbeat: crate::tcpreg::HEARTBEAT,
            tcp_reg_max: None,
        };
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        if rs.relay_servers0.is_empty() {
            log::info!(
                "no relay on the command line (-r / RELAY-SERVERS): relays come from the \
                 console's relay list; while that is empty too, relay requests are forwarded \
                 with whatever relay the requester names"
            );
        }
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        // Doc 60: a second UDP port, so a client can tell whether its NAT keeps one
        // public port for every destination. Optional: until it is open that stays unknown.
        tokio::spawn(async move {
            let s = crate::common::open_port(&format!("udp {nat_port} (NAT test)"), || {
                create_udp_listener(bind_addr, nat_port, 0)
            })
            .await;
            log::info!("Listening on udp {nat_port}, extra port for NAT test");
            udp_nat_port_loop(s).await;
        });
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!(
            "Listening on {} {}",
            if udp.socket.is_some() {
                "tcp/udp"
            } else {
                "tcp"
            },
            listener.local_addr()?
        );
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);

        // LOCAL FORK: accounts + address book API.
        //
        // Port - 2 is exactly where the client looks for `api-server` when the
        // option is unset, so an existing client picks this up with no config.
        // Seed the default admin first, so a fresh database is usable without
        // SSH-ing in to create the first account.
        {
            let db = rs.pm.db.clone();
            if let Err(e) = crate::account::ensure_default_admin(&db).await {
                log::error!("failed to seed default account: {e}");
            }
            // The API reuses the rendezvous key pair for payload encryption and
            // response signatures -- clients already hold the matching public
            // key, so nothing new has to be distributed. Plain HTTP on port-2,
            // HTTPS on port+4 (legacy 1.8.0), see api::serve.
            let api_sk = rs.inner.sk.clone();
            let api_pm = rs.pm.clone();
            let web = WebMatch {
                rs: rs.clone(),
                key: key.clone(),
            };
            tokio::spawn(async move {
                crate::api::serve(db, api_pm, port, api_sk, web).await;
            });
        }
        // Doc 46 S-01: the in-memory device map used to only grow.
        {
            let pm = rs.pm.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(PEER_EVICT_EVERY).await;
                    let n = pm.evict_idle(PEER_IDLE_EVICT).await;
                    if n > 0 {
                        log::info!("dropped {n} idle device entries from memory");
                    }
                }
            });
        }
        // Doc 48 H-1: rows made up through spoofed RegisterPk go after a day,
        // so a full table (QRD_MAX_PEERS) heals once the flood stops.
        // Not in a cluster: the peer table is mirrored, a delete would reach
        // the other server, and a device registered only there has no trace
        // of use here. Doc 49 R-1: there the count is still redone each round
        // (mirrored rows do not go through `update_pk`).
        {
            let pm = rs.pm.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(PEER_PURGE_EVERY).await;
                    if crate::cluster::enabled() {
                        if let Err(e) = pm.recount().await {
                            log::warn!("counting device rows failed: {e}");
                        }
                        continue;
                    }
                    match pm.purge_unused(PEER_PURGE_AGE_HOURS, Duration::from_millis(REG_TIMEOUT as u64)).await {
                        Ok(0) => {}
                        Ok(n) => log::warn!(
                            "deleted {n} device rows never used (no account, no API call, older than {PEER_PURGE_AGE_HOURS} h, offline)"
                        ),
                        Err(e) => log::error!("purge of unused device rows failed: {e}"),
                    }
                }
            });
        }
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        if get_arg("UDP_PUNCH").to_uppercase() == "N" {
            UDP_PUNCH.store(false, Ordering::SeqCst);
        }
        if get_arg("QRD_IPV6_PUNCH").to_uppercase() == "N" {
            IPV6_PUNCH.store(false, Ordering::SeqCst);
        }
        log::info!(
            "QRD_IPV6_PUNCH={}",
            if IPV6_PUNCH.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        log::info!(
            "UDP_PUNCH={}",
            if UDP_PUNCH.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            let opened = udp.opened.clone();
            crate::selfcheck::signal_checked();
            tokio::spawn(async move {
                // It ends the process when nothing answers, which a port somebody else has
                // is no reason for.
                // 没有应答它会结束进程；端口暂时被别人占用不该如此，所以等端口打开后再开始。
                opened.notified().await;
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        // Doc 72 §1.4: who proved its key is written outside the signalling loop.
        // 设计 72 §1.4：谁证明过密钥，在信令循环之外写库。
        {
            let pm = rs.pm.clone();
            tokio::spawn(async move { pm.proofs.write_loop(pm.db.clone()).await });
            // Doc 72 §6.4: likewise the requests to replace a key.
            let pm = rs.pm.clone();
            tokio::spawn(async move { pm.proofs.rekey.write_loop(pm.db.clone()).await });
        }
        let flush_pm = rs.pm.clone();
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut udp,
                        &key,
                    )
                    .await
                {
                    // The loop opens it again.
                    LoopFailure::UdpSocket => udp.set(None),
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => {
                // What an admin has just changed is done and recorded first. At most 10 s.
                // 先让管理员刚提交的修改做完并记录，最多 10 秒。
                crate::admin::finish_writes(Duration::from_secs(10)).await;
                crate::web::relay::stop().await;
                // Doc 49 R-4: memory goes with the process; keep each device's
                // last registration as its "last seen". At most 5 s.
                match tokio::time::timeout(Duration::from_secs(5), flush_pm.flush_last_seen()).await {
                    Ok(Ok(n)) => log::info!("wrote back the last registration of {n} devices"),
                    Ok(Err(e)) => log::warn!("writing back last registrations failed: {e}"),
                    Err(_) => log::warn!("writing back last registrations timed out"),
                }
                res
            }
        )
    }

    /// The main loop: UDP datagrams, the three TCP listeners, the console
    /// listener and timer ticks, until one of them fails (the failure is returned
    /// so the caller can rebuild that socket).
    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        udp: &mut MainUdp,
        key: &str,
    ) -> LoopFailure {
        // b45: the relay lists come from `relays` (command line + console
        // list, health-checked there).
        let mut relay_rx = crate::relays::subscribe();
        self.apply_relays(&relay_rx.borrow().clone());
        let open_udp = udp.open();
        tokio::pin!(open_udp);
        loop {
            tokio::select! {
                s = &mut open_udp, if udp.socket.is_none() => udp.set(Some(s)),
                Ok(()) = relay_rx.changed() => {
                    let snap = relay_rx.borrow().clone();
                    self.apply_relays(&snap);
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => {
                            // Doc 76: a device registered over TCP/WS gets it on that connection.
                            // 文档 76：经 TCP/WS 注册的设备，消息走它的那条连接。
                            match self.tcp_regs.sender(addr) {
                                Some(tx) => {
                                    if let Ok(b) = msg.write_to_bytes() {
                                        if tx.try_send(Bytes::from(b)).is_err() {
                                            log::debug!("tcp registration {} busy, message dropped", addr);
                                        }
                                    }
                                }
                                None => if let Some(socket) = &mut udp.socket {
                                    allow_err!(socket.send(msg.as_ref(), addr).await);
                                }
                            }
                        }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                    }
                }
                res = udp.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            // Doc 43 SC-05: an answer that cannot be sent concerns one
                            // peer (a source port of 0, a firewall, no route). Only a
                            // failing receive means the socket itself is gone.
                            let Some(socket) = &mut udp.socket else { continue };
                            if let Err(err) = self.handle_udp(&bytes, addr, socket, key).await {
                                note_udp_send_error(&err);
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            let Ok(permit) = SIGNAL_GATE.try_admit(addr.ip()) else { continue };
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr, key, permit).await;
                        }
                        Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                            crate::conngate::accept_pause("listener2", &err).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr, key, None).await;
                        }
                        Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                            crate::conngate::accept_pause("console listener", &err).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            let Ok(permit) = SIGNAL_GATE.try_admit(addr.ip()) else { continue };
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true, permit).await;
                        }
                        Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                            crate::conngate::accept_pause("listener3", &err).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            let Ok(permit) = SIGNAL_GATE.try_admit(addr.ip()) else { continue };
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false, permit).await;
                        }
                       Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                           crate::conngate::accept_pause("listener", &err).await;
                       }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    /// One UDP rendezvous message from `addr`: registration, punch-hole and
    /// relay signalling, NAT probes.
    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        _key: &str,
    ) -> ResultType<()> {
        if addr.port() == 0 {
            return Ok(()); // nothing can be sent back there
        }
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered. Doc 46 S-01: an ID that could never have
                    // been registered is not stored (see the branches below).
                    if self.pm.may_register(&rp.id) {
                        log::trace!("New peer registered: {:?} {:?}", rp.id, addr);
                        self.update_addr(rp.id, addr, socket).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    } else if is_self_test(&rp.id) {
                        // Our own start-up check (test_hbbs) exits the
                        // process when nothing answers: answer it, store
                        // nothing (doc 46a, 47220e8; doc 47 #1).
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse::default());
                        socket.send(&msg_out, addr).await?;
                    } else {
                        // A device whose ID the client allowed but this
                        // server does not (see `registrable_id`): ask for its
                        // key, store nothing. Its RegisterPk then gets
                        // UUID_MISMATCH and the client takes a new random
                        // ID. Unanswered, it would just stay offline (doc 47
                        // #2). Nothing is stored, so this costs no memory.
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk: true,
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    let id = rk.id.clone();
                    let mut no_room = false;
                    let r = self.register_pk(rk, addr, Caller::Loop, &mut no_room).await;
                    if let Some((res, nonce)) = r {
                        if res == register_pk_response::Result::OK {
                            self.moved_to_udp(&id, addr).await;
                        }
                        let challenge = self.challenge_for(res, addr, &id);
                        send_rk_res(socket, addr, res, nonce, challenge, no_room).await?;
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(_)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // LOCAL FORK (UDP hole punching): the controlled side answers a PunchHole that
                    // carried `udp_port` from a fresh UDP socket, so `addr` here is its
                    // public UDP address. The reply never goes back over UDP: it is
                    // delivered on the requester's pending TCP punch connection, so
                    // this cannot be used to reflect traffic at a third party.
                    if UDP_PUNCH.load(Ordering::SeqCst) {
                        allow_err!(self.handle_udp_hole_sent(phs, addr).await);
                    }
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    // LOCAL FORK (UDP hole punching): the client's UDP NAT test (`test_udp_uat`).
                    if UDP_PUNCH.load(Ordering::SeqCst) && udp_nat_test_allowed(addr.ip()).await {
                        let mut msg_out = RendezvousMessage::new();
                        let mut res = TestNatResponse {
                            port: addr.port() as _,
                            // QRD (13 P4): the whole source address, so the
                            // client can offer its public UDP mapping in a
                            // session. Goes only back to that same address.
                            qrd_addr: AddrMangle::encode(try_into_v4(addr)).into(),
                            ..Default::default()
                        };
                        if self.inner.serial > tar.serial {
                            let mut cu = ConfigUpdate::new();
                            cu.serial = self.inner.serial;
                            cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                            res.cu = MessageField::from_option(Some(cu));
                        }
                        msg_out.set_test_nat_response(res);
                        socket.send(&msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::LocalAddr(_)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// One rendezvous message on a TCP or WebSocket connection. Returns `false`
    /// when the connection should be closed.
    #[inline]
    async fn handle_tcp(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // there maybe several attempt, so sink can be none
                    self.await_answer(addr, sink, &ph.id, false).await;
                    // Doc 43 SC-03: a wrong key gets its answer and no second try
                    // on this connection.
                    let wrong_key = !key.is_empty() && ph.licence_key != key;
                    allow_err!(self.handle_tcp_punch_hole_request(addr, ph, key, ws).await);
                    return !wrong_key;
                }
                Some(rendezvous_message::Union::RequestRelay(mut rf)) => {
                    // there maybe several attempt, so sink can be none
                    self.await_answer(addr, sink, &rf.id, true).await;
                    // LOCAL FORK (legacy 1.6.0): account IP blacklist (qrd.rs). Dropped
                    // silently; the requester just times out, as if offline.
                    if crate::qrd::ip_blocked_for(&rf.id, addr.ip()) {
                        log::warn!(
                            "relay request from {} to {} refused: blacklisted IP",
                            addr,
                            crate::qrd::log_safe(&rf.id, 32)
                        );
                        return true;
                    }
                    let peer = match self.check_request_relay(&mut rf, addr, key).await {
                        Ok(peer) => peer,
                        Err(reason) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_relay_response(RelayResponse {
                                refuse_reason: reason.to_owned(),
                                ..Default::default()
                            });
                            allow_err!(self.send_to_tcp_sync(msg_out, addr).await);
                            return true;
                        }
                    };
                    // Same account: no password; decided as for PunchHole.
                    // 同账号则免密，判定同 PunchHole 那条路。
                    let mut sa = SameAccount::default();
                    let mut limited = Self::temp_limited(addr.ip(), &rf.id, "relay request");
                    if !limited {
                        sa = self
                            .same_account_of(&rf.account_token, &rf.id, addr.ip())
                            .await;
                        limited = sa.limited;
                    }
                    if limited {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_relay_response(RelayResponse {
                            refuse_reason: crate::templimit::REFUSED.to_owned(),
                            ..Default::default()
                        });
                        allow_err!(self.send_to_tcp_sync(msg_out, addr).await);
                        return true;
                    }
                    // b50 (doc 17 §2.5): the relay this controller just gave
                    // up on; counted for alarm 2016, never forwarded.
                    let failed = std::mem::take(&mut rf.qrd_failed_relay);
                    self.note_relay_failure(&failed, addr);
                    {
                        let mut msg_out = RendezvousMessage::new();
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        rf.same_account = sa.granted;
                        // Always overwritten: the requester must not choose them.
                        rf.qrd_grant = self.qrd_grant(&sa, &rf.id);
                        rf.qrd_requester_id = sa.requester_id;
                        rf.qrd_requester_pk = sa.requester_pk.into();
                        // This message is forwarded as it is, so the token goes
                        // here: whoever holds it can use it, and the target has
                        // no need for it.
                        // 这个消息是**原样转发**给被控端的，所以令牌必须在这里清掉 ——
                        // 它是持有即可用的凭证，没有理由让被控端拿到。
                        rf.account_token = Default::default();
                        // Doc 29 P0-1: permissions are the target's own settings,
                        // never the requester's say.
                        rf.control_permissions = Default::default();
                        msg_out.set_request_relay(rf);
                        let peer_addr = peer.read().await.socket_addr;
                        self.tx.send(Data::Msg(msg_out.into(), peer_addr)).ok();
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    // Doc 76 review: a controller up to b80 that finds this set sends the
                    // account's access token to this server in the clear. No QRDesk device
                    // sets it; a hostile one could.
                    // 文档 76 审查：b80 及以前的控制端见到这个值，会把账号令牌明文发给本服务器。
                    // QRDesk 设备从不设它，恶意的设备可能会。
                    rr.feedback = 0;
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    if is_web_addr(addr_b) {
                        self.web_relay_answer(rr, addr_b).await;
                        return false;
                    }
                    rr.socket_addr = Default::default();
                    // legacy 1.9 (private-address direct connection): private candidates only, at most 4.
                    let (c, sec) = filter_candidates(&rr.qrd_candidates, &rr.qrd_candidate_secret);
                    rr.qrd_candidates = c;
                    rr.qrd_candidate_secret = sec;
                    rr.socket_addr_v6 = forwardable_v6(&rr.socket_addr_v6);
                    let id = rr.id();
                    if !self.may_answer(addr_b, id, addr).await {
                        return false;
                    }
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    } else {
                        strip_anonymous_relay_answer(&mut rr);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                // RegisterPk never gets here: `tcp_frame` handles it (doc 76).
                _ => {}
            }
        }
        false
    }

    /// A device's RegisterPk, from UDP or from a TCP/WS connection (doc 76 §4.1): every check
    /// and the database write, but no reply. Returns the result and the nonce to answer with,
    /// or `None` when the message is dropped without an answer. `no_room` is set if the key would
    /// have to be let in and the request was not kept (`RegisterPkResponse.qrd_key_no_room`).
    ///
    /// 设备的 RegisterPk，来自 UDP 或 TCP/WS 连接（文档 76 §4.1）：做全部检查并写库，但不回
    /// 应答。返回要回的结果和 nonce；返回 `None` 表示丢弃、不回应答。密钥需要放行、请求却没记下时，把
    /// `no_room` 置为真。
    async fn register_pk(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        caller: Caller,
        no_room: &mut bool,
    ) -> Option<(register_pk_response::Result, Bytes)> {
        // Doc 46 S-01: a uuid or key no client sends is dropped
        // without an answer, like an empty one.
        if !rk_fields_ok(&rk.uuid, &rk.pk) {
            return None;
        }
        // Echoed as is, but never more than a client sends.
        let nonce = if rk.qrd_nonce.len() <= 32 {
            rk.qrd_nonce.clone()
        } else {
            Bytes::new()
        };
        let ip = addr.ip().to_string();
        // Doc 46 S-01: checked before anything is stored or
        // logged. A legacy ID let through by doc 49 G5 may not
        // follow the rule, so IDs are still logged via `log_safe`.
        if !self.pm.may_register(&rk.id) {
            return Some((UUID_MISMATCH, nonce));
        }
        // Doc 72 §1.3: a device that can prove its key and sent no good challenge is handed one.
        // Nothing is looked up, stored or counted for it.
        // 设计 72 §1.3：能证明密钥、但没带有效挑战的设备，先给它一个挑战；不查库、不保存、不计数。
        let server_pk = self
            .inner
            .sk
            .as_ref()
            .map(|sk| crate::tls_pinned::public_key(sk));
        let server_pk = server_pk.as_ref().map(|k| &k[..]);
        let offer = self.pm.proofs.offer(&rk, addr, server_pk);
        if offer == Offer::Ask {
            return Some((NEED_PROOF, nonce));
        }
        if !self
            .check_ip_blocker(&crate::ratelimit::ip_key(addr.ip()), &rk.id)
            .await
        {
            return Some((TOO_FREQUENT, nonce));
        }
        // After the limit per source: checking signatures costs more than the rest.
        // 放在按来源限速之后：核对签名比其他步骤都费时。
        let proved = match (offer, server_pk) {
            (Offer::Check, Some(k)) => {
                if !self.pm.proofs.signatures_hold(&rk, k) {
                    return Some((NEED_PROOF, nonce));
                }
                true
            }
            _ => false,
        };
        // The old key only counts with its signature, which was just checked.
        let signed_by = if proved { rk.qrd_old_pk } else { Bytes::new() };
        let id = rk.id;
        let hostname = cut_chars(rk.hostname, RK_HOSTNAME_MAX);
        let platform = cut_chars(rk.platform, RK_PLATFORM_MAX);
        let found = match self.pm.find(&id, caller).await {
            Ok(p) => p,
            Err(e) => {
                // Doc 72 §1.5: not known to be new, so nothing is made for it.
                // 设计 72 §1.5：不能确定是新设备，所以什么都不建。
                log::warn!(
                    "device {} could not be looked up: {e}",
                    crate::qrd::log_safe(&id, 64)
                );
                return Some((SERVER_ERROR, nonce));
            }
        };
        let peer = match found {
            Some(p) => p,
            None => {
                // Doc 48 H-1: the device table has a ceiling, so
                // made-up IDs cannot fill memory or the disk.
                if self.pm.rows() >= peer_rows_max() as i64 {
                    note_peers_full(self.pm.rows());
                    return Some((TOO_FREQUENT, nonce));
                }
                if !NEW_IDS.allow("") {
                    note_new_ids_refused();
                    return Some((TOO_FREQUENT, nonce));
                }
                self.pm.fresh(&id).await
            }
        };
        let stored = |p: &Peer| (p.pk.clone(), p.uuid.clone(), p.info.ip.clone());
        let (mut old_pk, mut old_uuid, mut old_ip) = stored(&*peer.read().await);
        let request = <[u8; 32]>::try_from(&rk.pk[..])
            .ok()
            .filter(|_| proved)
            .map(|pk| crate::rekey::Ask {
                id: id.clone(),
                pk,
                uuid: rk.uuid.clone(),
                ip: ip.clone(),
                name: hostname.clone(),
                platform: platform.clone(),
                at: crate::qrd::now_secs(),
                n: 1,
                vouched: false,
            });
        // Doc 72 §6.4: "register again once" was said while exactly this key waited, and it signed
        // for itself just now: that is a release, whatever uuid and address it comes with.
        // 设计 72 §6.4：管理员点“允许重新登记一次”时，等待的正是这把密钥，而它刚刚又签了名：等同放行，不论
        // uuid 和地址。
        if let Some(a) = &request {
            let pm = &self.pm;
            if pm.proofs.change() && old_pk != rk.pk && pm.proofs.may_once_with(&id, &rk.pk) {
                pm.proofs.rekey.ask(a.clone());
                match crate::rekey::release(pm, &id, &rk.pk, None, &ip).await {
                    Ok(()) => {
                        (old_pk, old_uuid, old_ip) = stored(&*peer.read().await);
                    }
                    Err(crate::rekey::Refused::Db(e)) => {
                        log::warn!("release of {}: {e}", crate::qrd::log_safe(&id, 64));
                        return Some((SERVER_ERROR, nonce));
                    }
                    Err(_) => {}
                }
            }
        }
        // Doc 72 §6.3: with `QRD_REG_PROOF=change`, who may replace the key of a device that has
        // proved it. Otherwise this is always `AsBefore`.
        // 设计 72 §6.3：`QRD_REG_PROOF=change` 时，谁能换掉已证明过的设备密钥；其他情况总是 `AsBefore`。
        let judged = self.pm.proofs.judge(
            &id,
            (&old_pk, &old_uuid),
            (&rk.pk, &rk.uuid),
            proved,
            &signed_by,
            old_ip == ip,
        );
        match judged {
            KeyChange::AsBefore | KeyChange::Rotate => {}
            KeyChange::Mismatch => return Some((UUID_MISMATCH, nonce)),
            KeyChange::Wait(keep) => {
                if let (true, Some(a)) = (keep, request) {
                    // Nobody can release what is not on record, so its time to a new ID must not
                    // run: any other answer than "pending" does that.
                    // 没记下的请求谁也放行不了，不能让它倒计时换编号；只要不回“等待放行”就不会计时。
                    let asked = self.pm.proofs.rekey.ask(a);
                    if asked.ask_original {
                        self.ask_original(&id).await;
                    }
                    if !asked.kept {
                        *no_room = true;
                        return Some((TOO_FREQUENT, nonce));
                    }
                }
                return Some((KEY_PENDING, nonce));
            }
        }
        let rotate = judged == KeyChange::Rotate;
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() || rotate {
                (true, peer.info.ip != ip && rotate)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            crate::qrd::log_safe(&id, 64),
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        drop(peer);
                        return Some((self.not_by_old_rules(&id, &rk.pk, request), nonce));
                    }
                } else {
                    log::warn!("Peer {} uuid mismatch", crate::qrd::log_safe(&id, 64));
                    log::debug!(
                        "Peer {} uuid mismatch: #{} vs #{}",
                        crate::qrd::log_safe(&id, 64),
                        crate::peer::uuid_hint(&rk.uuid),
                        crate::peer::uuid_hint(&peer.uuid)
                    );
                    drop(peer);
                    return Some((self.not_by_old_rules(&id, &rk.pk, request), nonce));
                }
                let ip_changed = peer.info.ip != ip;
                // LOCAL FORK: a device whose uuid/pk/ip are all unchanged
                // still needs a write the first time it reports a hostname,
                // otherwise the device list stays a wall of nine-digit ids:
                // update_pk is skipped entirely when `changed` is false, and
                // pk almost never changes once a machine is registered.
                let label_changed = (!hostname.is_empty() && peer.info.hostname != hostname)
                    || (!platform.is_empty() && peer.info.platform != platform);
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed || label_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Some((TOO_FREQUENT, nonce));
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                // Doc 29 P2-B: only the console reads (and used to
                // prune) this; keep it bounded on its own.
                if lock.len() >= IP_CHANGES_MAX {
                    lock.retain(|_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR);
                }
                if lock.len() < IP_CHANGES_MAX {
                    lock.insert(
                        id.clone(),
                        (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                    );
                }
            }
        }
        let (id2, pk) = (id.clone(), rk.pk.clone());
        let how = match (rotate, self.pm.proofs.change()) {
            (true, _) => Store::Rotate,
            (_, true) => Store::IfSame,
            _ => Store::Plain,
        };
        if changed {
            let r = self
                .pm
                .update_pk(
                    id, peer, addr, rk.uuid, rk.pk, ip, hostname, platform, caller, how,
                )
                .await;
            // A failed write (e.g. a key change whose unbinding
            // could not be recorded) is refused, not acknowledged.
            if r != register_pk_response::Result::OK {
                return Some((r, nonce));
            }
        } else {
            // Doc 48 L-1: an entry reloaded from the database
            // (after eviction or a restart) is a placeholder with
            // no address; the device is online from now, not from
            // its next RegisterPeer.
            let mut w = peer.write().await;
            if w.socket_addr.port() == 0 {
                w.socket_addr = addr;
                w.last_reg_time = Instant::now();
            }
        }
        if !old_pk.is_empty() && old_pk != pk {
            self.pm.proofs.key_replaced(&id2, &old_pk, &pk, &signed_by);
        }
        if proved && old_pk == pk {
            // The original device is there and has its key: nobody else gets its ID.
            // 原设备还在，密钥也在：别人来要它的编号一律作废。
            self.pm.proofs.rekey.void(&id2);
            // Allowing another key was a mistake, then.
            // 那么允许别的密钥登记也是误会，一并收回。
            self.pm.proofs.used_once(&id2);
        }
        self.pm.proofs.registered(&id2, &pk, proved);
        self.pm.proofs.rekey.arrived(&id2);
        // `RegisterPk.account_token` is ignored: it arrives over plain
        // UDP without a device signature. Devices bind through the
        // signed heartbeat / `/api/qrd/bind`.
        Some((register_pk_response::Result::OK, nonce))
    }

    /// The rules from before `change` refuse the key `pk` for `id`. A device that already waits for a
    /// release goes on waiting: the administrator changed the rules meanwhile (`QRD_REG_PROOF`, the
    /// proofs cleared), and "mismatch" would make it take a new ID at once. Without a request on
    /// record, so always if `change` was never set, the answer is the one there always was.
    ///
    /// 按 `change` 之前的规则，`id` 不能用密钥 `pk`。已经在等待放行的设备继续等：是管理员中途改了规则
    /// （`QRD_REG_PROOF`，或清空了证明记录），回“不匹配”会让它立刻换编号。没有待放行请求时（从没设过
    /// `change` 就总是如此），应答与以前相同。
    fn not_by_old_rules(
        &self,
        id: &str,
        pk: &[u8],
        request: Option<crate::rekey::Ask>,
    ) -> register_pk_response::Result {
        let rekey = &self.pm.proofs.rekey;
        if !rekey.waits(id, pk) {
            return UUID_MISMATCH;
        }
        if let Some(a) = request {
            rekey.ask(a);
        }
        KEY_PENDING
    }

    /// Doc 72 §6.4: another key asks for the ID of device `id`. If that is online, it is asked to
    /// register again with a proof; when it does, the request is void. A device that cannot prove
    /// (older clients) just registers, and the console shows that it is still online.
    ///
    /// 设计 72 §6.4：有另一把密钥来要设备 `id` 的编号。它若在线，就请它带证明重新登记；它登记成功，请求
    /// 即作废。不会证明的旧客户端只是照常登记，管理台会显示它仍在线。
    async fn ask_original(&self, id: &str) {
        let within = Duration::from_millis(REG_TIMEOUT as u64);
        let Some(at) = crate::rekey::reachable(&self.pm, id, within).await else {
            return;
        };
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer_response(RegisterPeerResponse {
            request_pk: true,
            qrd_challenge: self.challenge_for(NEED_PROOF, at, id),
            ..Default::default()
        });
        // The main loop sends it: over UDP, or down the connection the device is registered on.
        self.tx.send(Data::Msg(msg.into(), at)).ok();
    }

    /// Doc 76: device `id` registered over UDP from `addr`. A TCP route it had ends, and it is
    /// reached here from now on, not from its next RegisterPeer.
    ///
    /// 文档 76：设备 `id` 从 `addr` 经 UDP 登记成功。它原有的 TCP 路由作废，从现在起就走这里，不必等
    /// 下一次 RegisterPeer。
    async fn moved_to_udp(&self, id: &str, addr: SocketAddr) {
        // First, so that a heartbeat still on its way cannot set the old address again.
        self.tcp_regs.drop_id_except(id, addr);
        if let Some(p) = self.pm.get_in_memory(id).await {
            let mut w = p.write().await;
            w.socket_addr = addr;
            w.last_reg_time = Instant::now();
        }
    }

    /// Doc 72 §1.3: the challenge that goes with every answer to a RegisterPk but OK, whatever
    /// the reason: a device whose key is not confirmed sends no RegisterPeer and would get none.
    ///
    /// 设计 72 §1.3：RegisterPk 的应答只要不是 OK 就带挑战，不管什么原因：密钥还没确认的设备不发
    /// RegisterPeer，否则永远拿不到挑战。
    fn challenge_for(
        &self,
        res: register_pk_response::Result,
        addr: SocketAddr,
        id: &str,
    ) -> Bytes {
        if res == register_pk_response::Result::OK || self.inner.sk.is_none() {
            return Bytes::new();
        }
        self.pm.proofs.challenge(addr, id)
    }

    /// A RegisterPeer heartbeat from device `id`: refreshes its address and
    /// registration time, or asks it to re-send its public key (RegisterPk) when
    /// the key is unknown or the source IP changed. The answer goes to
    /// `socket_addr` over UDP.
    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            // Doc 76: the device is reached over a TCP/WS connection. This message says no more
            // than an ID, which anybody behind the same address could send, and such a device
            // would not take its place back within seconds as one on UDP does. The device itself
            // answers `request_pk` with a RegisterPk, which moves it here once it is checked.
            // 文档 76：该设备正经 TCP/WS 连接在线。这条消息只有一个编号，同一出口后面的任何人都能
            // 发，而 TCP 设备不像 UDP 设备那样几秒内就会抢回来。真设备收到 `request_pk` 会发
            // RegisterPk，核对通过后再切过来。
            let on_tcp = self.tcp_regs.is_route(old.socket_addr, &id);
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change || on_tcp;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!(
                "IP change of {} from {} to {}",
                crate::qrd::log_safe(&id, 64),
                old,
                socket_addr
            );
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            qrd_challenge: self.challenge_for(NEED_PROOF, socket_addr, &id),
            ..Default::default()
        });
        socket.send(&msg_out, socket_addr).await
    }

    /// The target's answer to a punch-hole request (PunchHoleSent): forwarded to
    /// the requester, with the target's address and any private candidates.
    #[inline]
    async fn handle_hole_sent(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            addr_a,
            addr
        );
        if socket.is_none() && !self.may_answer(addr_a, &phs.id, addr).await {
            return Ok(());
        }
        let mut msg_out = RendezvousMessage::new();
        let (qrd_candidates, qrd_candidate_secret) = private_candidates(&phs);
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id.clone()).await,
            relay_server: phs.relay_server.clone(),
            qrd_relay_alts: relay_alts_for(addr_a, &phs.relay_server),
            qrd_candidates,
            qrd_candidate_secret,
            socket_addr_v6: forwardable_v6(&phs.socket_addr_v6),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    /// LOCAL FORK (UDP hole punching): `PunchHoleSent` received over UDP.
    async fn handle_udp_hole_sent(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        // Only answer a requester that is actually waiting on a TCP punch, and
        // for this device.
        if !self.may_answer(addr_a, &phs.id, addr).await {
            return Ok(());
        }
        // The datagram must come from the IP the peer registered from; otherwise
        // anyone who guessed a pending requester's address could steer it to
        // their own host (the session would still fail its key exchange, but
        // there is no reason to let it get that far).
        let registered = match self.pm.get_in_memory(&phs.id).await {
            Some(peer) => peer.read().await.socket_addr,
            None => return Ok(()),
        };
        if try_into_v4(registered).ip() != try_into_v4(addr).ip() {
            log::info!(
                "UDP punch hole sent for {} from {:?} ignored: registered from {:?}",
                phs.id,
                addr,
                registered
            );
            return Ok(());
        }
        log::debug!(
            "UDP punch: {} at {:?} -> requester {:?}",
            phs.id,
            addr,
            addr_a
        );
        let mut msg_out = RendezvousMessage::new();
        let (qrd_candidates, qrd_candidate_secret) = private_candidates(&phs);
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id.clone()).await,
            relay_server: phs.relay_server.clone(),
            qrd_relay_alts: relay_alts_for(addr_a, &phs.relay_server),
            is_udp: true,
            qrd_candidates,
            qrd_candidate_secret,
            socket_addr_v6: forwardable_v6(&phs.socket_addr_v6),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        self.send_to_tcp(msg_out, addr_a).await;
        Ok(())
    }

    /// The target's answer for a same-LAN or relayed connection (LocalAddr):
    /// forwarded to the requester.
    #[inline]
    async fn handle_local_addr(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            addr_a,
            addr
        );
        if socket.is_none() && !self.may_answer(addr_a, &la.id, addr).await {
            return Ok(());
        }
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            qrd_relay_alts: relay_alts_for(addr_a, &la.relay_server),
            relay_server: la.relay_server,
            socket_addr_v6: forwardable_v6(&la.socket_addr_v6),
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    /// LOCAL FORK: whether the requester and the target device are bound to the
    /// same account. If so, the forwarded PunchHole / FetchLocalAddr /
    /// RequestRelay carries `same_account` and the target may skip the password
    /// (see the authentication chain in the client's server/connection.rs).
    /// No token, a token that does not resolve, or a target bound to no
    /// account all answer "no": one more password prompt, never a wrong grant.
    ///
    /// 请求方与目标设备是否绑定同一个地址簿账号。为真时，转发给被控端的 PunchHole / FetchLocalAddr / RequestRelay 会带上
    /// `same_account`，被控端据此免密放行(见客户端 server/connection.rs 的鉴权链)。
    ///
    /// 三种情况一律判否，宁可多要一次密码也不放错人：
    ///   * 请求方没带令牌 —— 没登录，无从谈起同组
    ///   * 令牌无效或过期 —— 同上
    ///   * 目标设备没绑定账号 —— 它不属于任何组，谁都不该免密进
    #[cfg(test)]
    async fn same_account(&self, account_token: &str, target_id: &str) -> bool {
        self.same_account_with(
            account_token,
            target_id,
            tests::TEST_IP.parse().unwrap(),
            true,
        )
        .await
        .granted
    }

    /// `same_account` with the requesting device it was granted for; `ip` is
    /// the requester's address (failed proofs count against its budget).
    ///
    /// 同 `same_account`，并给出凭证所属的发起设备；失败次数计入来源 IP 的额度。
    async fn same_account_of(
        &self,
        account_token: &str,
        target_id: &str,
        ip: IpAddr,
    ) -> SameAccount {
        self.same_account_with(account_token, target_id, ip, crate::switches::rdv_p1())
            .await
    }

    /// `same_account_of` with `QRD_RDV_P1` given as `allow_p1`.
    ///
    /// A credential that does not resolve (a forged or replayed proof, a
    /// stale token) counts against the source's bad-token budget, the one
    /// ListPeers uses; once that is spent the answer is "no" without a
    /// database lookup or a log line.
    ///
    /// 判断能否同账号免密。必须全部成立：凭证有效、目标设备绑定同一账号、发起设备
    /// 自己也属于该账号且有密钥。凭证无效或账号不符都计入来源的错误额度，额度用完
    /// 直接答“否”，不查库也不写日志。数据库出错同样答“否”：最多多要一次密码。
    async fn same_account_with(
        &self,
        account_token: &str,
        target_id: &str,
        ip: IpAddr,
        allow_p1: bool,
    ) -> SameAccount {
        if account_token.is_empty() {
            return SameAccount::default();
        }
        if !crate::ratelimit::signalling_proof_pre(ip) {
            return SameAccount::default();
        }
        // A one-time proof bound to this target, or (while
        // QRD_RDV_RAW=Y) a raw rdv token -- api tokens too while
        // QRD_RDV_ONLY=N (legacy 1.7 clients). A busy database answers "no": a
        // password prompt, never a wrong grant.
        let Some(user) =
            crate::rdvproof::signalling_user(&self.pm.db, account_token, target_id).await
        else {
            crate::ratelimit::signalling_proof_failed(ip);
            return SameAccount::default();
        };
        // The mac checked out, so a p2 proof's `from` is authentic.
        let from = crate::rdvproof::parse(account_token).and_then(|p| p.from);
        if let Some(from) = &from {
            if self.device_limited(from, &user).await {
                return SameAccount {
                    limited: true,
                    ..Default::default()
                };
            }
        }
        let Ok(Some(peer)) = self.pm.db.get_peer(target_id).await else {
            return SameAccount::default();
        };
        // A target bound to no account has `peer.user` None and never matches.
        // 目标未绑定账号时 peer.user 是 None，下面的比较自然为假。
        if peer.user.as_deref() != Some(user.guid.as_slice()) {
            // Doc 29 (29b B5): probing which devices belong to an account
            // costs the source like a bad credential.
            crate::ratelimit::signalling_proof_failed(ip);
            // b50: say why (was silent); the bad-credential budget above
            // bounds how often a prober can make this line.
            log::info!(
                "same-account to {target_id} refused: the target is not bound to the requester's account{}",
                if peer.user.is_none() { " (not bound to any)" } else { "" }
            );
            return SameAccount::default();
        }
        // ...and a good credential is not a licence for unlimited grants.
        if !crate::ratelimit::SAME_ACCOUNT_GRANTS
            .allow(&crate::rdvproof::credential_key(account_token))
        {
            log::warn!(
                "same-account to {target_id} refused: grant rate of this credential exceeded"
            );
            return SameAccount::default();
        }
        let Some(from) = from else {
            // No requesting device named (p1 / raw token, clients before b35).
            if !allow_p1 {
                log::warn!(
                    "same-account to {target_id} refused: the proof does not name the requester"
                );
                return SameAccount::default();
            }
            return SameAccount {
                granted: true,
                ..Default::default()
            };
        };
        // The requester must itself be a device of that account with a key.
        match self.pm.db.get_peer(&from).await {
            Ok(Some(req))
                if req.user.as_deref() == Some(user.guid.as_slice()) && req.pk.len() == 32 =>
            {
                SameAccount {
                    granted: true,
                    requester_id: from,
                    requester_pk: req.pk,
                    limited: false,
                }
            }
            _ => {
                log::warn!(
                    "same-account to {target_id} refused: requester {from} is not a keyed device of the account"
                );
                SameAccount::default()
            }
        }
    }

    /// The signed same-account grant for `target` (doc 29 P0-1, see
    /// `hbb_common::qrd_grant`): empty unless the grant names the requesting
    /// device and its key, and this server has a signing key. Targets from b48
    /// skip the password only with a grant that verifies against their `key=`.
    ///
    /// 给目标设备的同账号授权，由服务器签名，写明发起设备及其公钥。b48 起的被控端
    /// 只认能用自己的 `key=` 验过的授权，信令链路上的人改不了。
    fn qrd_grant(&self, sa: &SameAccount, target: &str) -> Bytes {
        match &self.inner.sk {
            Some(sk)
                if sa.granted && !sa.requester_id.is_empty() && sa.requester_pk.len() == 32 =>
            {
                hbb_common::qrd_grant::sign_grant(
                    sk,
                    target,
                    &sa.requester_id,
                    &sa.requester_pk,
                    chrono::Utc::now().timestamp(),
                )
                .into()
            }
            _ => Bytes::new(),
        }
    }

    /// A controller's report (RequestRelay.qrd_failed_relay) that `failed`
    /// did not work for it. Only this server's relays count (the rest is
    /// ignored); two reports for one relay within 30 s raise alarm 2016.
    fn note_relay_failure(&self, failed: &str, addr: SocketAddr) {
        if failed.is_empty() || failed.len() > 255 {
            return;
        }
        if self.relay_servers0.is_empty()
            || !relay_is_ours(failed, &self.relay_servers0, &self.inner.local_ip)
        {
            return;
        }
        log::info!(
            "relay {} failed for {}",
            crate::qrd::cli_safe(failed),
            masked_ip(addr.ip())
        );
        if let Some(n) = crate::relays::note_failure(failed) {
            tokio::spawn(crate::qrd::relay_failing_alarm(
                crate::qrd::cli_safe(failed),
                n,
                addr.ip(),
            ));
        }
    }

    /// Whether a RequestRelay from `addr` may be forwarded: the licence key
    /// (when the client sends one -- clients up to b47 do not put it in this
    /// message, only in the one they send to the relay itself; with
    /// `QRD_RELAY_REQUIRE_KEY=Y` an empty one is refused too), the relay it
    /// names (see `relay_is_ours`; an empty one is filled with this server's)
    /// and the target's online state, as for PunchHoleRequest. `Ok`: the
    /// target; `Err`: the reason to send back.
    ///
    /// 转发中继请求前核对密钥、所指定的中继（只能是本服务器名单里的）和目标是否在线。
    async fn check_request_relay(
        &self,
        rf: &mut RequestRelay,
        addr: SocketAddr,
        key: &str,
    ) -> Result<LockPeer, &'static str> {
        let refuse = |reason: &'static str, what: &str| {
            if let Some(folded) = relay_refusal_should_log(addr.ip()) {
                let more = if folded > 0 {
                    format!(" (+{folded} more)")
                } else {
                    String::new()
                };
                log::info!(
                    "relay request from {} to {} refused: {what}{more}",
                    masked_ip(addr.ip()),
                    crate::qrd::log_safe(&rf.id, 32)
                );
            }
            Err(reason)
        };
        if !key.is_empty() && !rf.licence_key.is_empty() && rf.licence_key != key {
            return refuse(RELAY_REFUSED_KEY, "invalid key");
        }
        if !key.is_empty() && rf.licence_key.is_empty() && crate::switches::relay_require_key() {
            return refuse(RELAY_REFUSED_KEY, "no key (QRD_RELAY_REQUIRE_KEY=Y)");
        }
        let peer_addr = match self.pm.get_in_memory(&rf.id).await {
            Some(peer) => {
                let (elapsed, peer_addr) = {
                    let r = peer.read().await;
                    (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
                };
                if elapsed >= REG_TIMEOUT {
                    return refuse(RELAY_REFUSED_OFFLINE, "target offline");
                }
                (peer, peer_addr)
            }
            None => return refuse(RELAY_REFUSED_OFFLINE, "target offline"),
        };
        if rf.relay_server.trim().is_empty() {
            rf.relay_server = self.get_relay_server(addr.ip(), peer_addr.1.ip());
        } else if !self.relay_servers0.is_empty()
            && !relay_is_ours(&rf.relay_server, &self.relay_servers0, &self.inner.local_ip)
        {
            let what = format!(
                "relay {:?} is not one of this server's",
                crate::qrd::cli_safe(&rf.relay_server.chars().take(80).collect::<String>())
            );
            return refuse(RELAY_REFUSED_FOREIGN, &what);
        }
        Ok(peer_addr.0)
    }

    /// Whether a temporary limit (doc 66 §4) on the source `from` or on the device `target`
    /// stops a request; notes it if so. That the request *comes* from a limited device is only
    /// known once its proof has been checked: [`SameAccount::limited`].
    ///
    /// 来源 `from` 或目标设备 `target` 的临时限制（设计 66 §4）是否拦下请求，拦下时记日志。请求是不是
    /// *来自*受限设备，要等核对过证明才知道，见 [`SameAccount::limited`]。
    fn temp_limited(from: IpAddr, target: &str, what: &str) -> bool {
        use crate::templimit as limit;
        if limit::refuse_source(from, what) {
            return true;
        }
        let Some(h) = limit::device(target) else {
            return false;
        };
        limit::note(&h, &crate::ratelimit::ip_key(from), what);
        true
    }

    /// Whether `from`, whom a proof of `user` names as the requesting device, is under a
    /// temporary limit. Only a device of that very account counts: the proof says nothing about
    /// others. A device that is not signed in is not recognised here, and nobody is taken for it
    /// because of an address they share.
    ///
    /// `user` 的证明所写明的发起设备 `from` 是否受临时限制。只认确实属于该账号的设备，证明管不到别人的
    /// 设备。没有登录账号的设备在这里认不出来，也不会因为地址相同而把别人当成它。
    async fn device_limited(&self, from: &str, user: &crate::database::User) -> bool {
        use crate::templimit as limit;
        let Some(h) = limit::device(from) else {
            return false;
        };
        let peer = self.pm.db.get_peer(from).await;
        let known = matches!(peer, Ok(Some(p)) if p.user.as_deref() == Some(user.guid.as_slice()));
        if known {
            limit::note(&h, from, "connection of the device");
        }
        known
    }

    /// A controller asks to reach `ph.id`: checks the licence key, online
    /// state and any same-account grant, then either answers directly (offline,
    /// unknown ID, ...) or forwards the request to the target. Returns the answer
    /// for the requester, if any, and the target's address to forward to.
    ///
    /// 处理“我要连某设备”：核对密钥、在线状态和同账号资格，再直接答复或转发给目标。
    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<SocketAddr>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            if let Some(folded) = relay_refusal_should_log(addr.ip()) {
                log::warn!(
                    "Authentication failed from {} for peer {} - invalid key (+{} more)",
                    addr,
                    crate::qrd::log_safe(&ph.id, 32),
                    folded
                );
            }
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        let temp_refusal = || {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                other_failure: crate::templimit::REFUSED.to_owned(),
                ..Default::default()
            });
            Ok((msg_out, None))
        };
        if Self::temp_limited(addr.ip(), &ph.id, "connection") {
            return temp_refusal();
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            let (elapsed, peer_addr) = {
                let r = peer.read().await;
                (r.last_reg_time.elapsed().as_millis() as i64, r.socket_addr)
            };
            // LOCAL FORK (legacy 1.6.0): a blacklisted source IP sees the device as
            // offline, so the request is never forwarded.
            if elapsed >= REG_TIMEOUT || crate::qrd::ip_blocked_for(&id, addr.ip()) {
                if elapsed < REG_TIMEOUT {
                    log::warn!("punch hole from {} to {} refused: blacklisted IP", addr, id);
                }
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }

            // record punch hole request (from addr -> peer id/peer_addr)
            {
                let from_ip = try_into_v4(addr).ip().to_string();
                let to_ip = try_into_v4(peer_addr).ip().to_string();
                let to_id_clone = id.clone();
                let mut lock = PUNCH_REQS.lock().await;
                let mut dup = false;
                for e in lock.iter().rev().take(30) {
                    // only check recent tail subset for speed
                    if e.from_ip == from_ip && e.to_id == to_id_clone {
                        if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC {
                            dup = true;
                        }
                        break;
                    }
                }
                if !dup {
                    push_punch_req(
                        &mut lock,
                        PunchReqEntry {
                            tm: Instant::now(),
                            from_ip,
                            to_ip,
                            to_id: to_id_clone,
                        },
                    );
                }
            }

            // Doc 76 §4.3: a device registered over TCP/WS does no UDP, so relay only.
            // 文档 76 §4.3：经 TCP/WS 注册的设备不走 UDP，只能中继。
            if self.tcp_regs.contains(peer_addr) {
                ph.force_relay = true;
            }
            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            // b45 (doc 17 §2.4): the relay both ends reach fastest, when both measured.
            let ctl_rtt: Vec<(i64, u32)> = ph
                .qrd_relay_rtt
                .iter()
                .take(crate::relays::RTT_MAX)
                .filter(|x| x.ms < 60_000)
                .map(|x| (x.id, x.ms))
                .collect();
            match crate::relays::pick(&ctl_rtt, &crate::relays::device_rtt(&id)) {
                Some(p) => {
                    log::info!(
                        "relay pick for {}: {} {}, alts={:?}",
                        id,
                        p.addr,
                        p.detail,
                        p.alts
                    );
                    relay_server = p.addr;
                    crate::relays::remember_alts(addr, p.alts);
                }
                None => crate::relays::remember_alts(addr, Vec::new()),
            }
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            let same_intranet: bool = !ws
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            // IPv6 P2P: not over WebSocket (no UDP there), not when relay is forced.
            let socket_addr_v6 = if ws || ph.force_relay {
                Default::default()
            } else {
                forwardable_v6(&ph.socket_addr_v6)
            };
            // Decided before the message is built: both branches (FetchLocalAddr
            // on the same LAN, PunchHole otherwise) carry it.
            // 同账号判定要在构造转发消息之前做：两条分支(局域网 FetchLocalAddr /
            // 广域网 PunchHole)都要带上它。
            let sa = self
                .same_account_of(&ph.account_token, &id, addr.ip())
                .await;
            if sa.limited {
                return temp_refusal();
            }
            let same_account = sa.granted;
            let qrd_grant = self.qrd_grant(&sa, &id);
            if same_account {
                log::info!(
                    "same-account access to {} from {}, password not required",
                    id,
                    addr
                );
            }
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    same_account,
                    qrd_requester_id: sa.requester_id,
                    qrd_requester_pk: sa.requester_pk.into(),
                    qrd_grant,
                    socket_addr_v6,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                // LOCAL FORK (UDP hole punching): pass the requester's public UDP port through,
                // so the peer answers from a UDP socket instead of a TCP one.
                // Not over WebSocket: those clients cannot do UDP at all.
                let udp_port = if UDP_PUNCH.load(Ordering::SeqCst) && !ws && !ph.force_relay {
                    ph.udp_port
                } else {
                    0
                };
                if udp_port > 0 {
                    log::debug!(
                        "UDP punch requested: {} from {:?} udp port {}",
                        id,
                        addr,
                        udp_port
                    );
                }
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    same_account,
                    qrd_requester_id: sa.requester_id,
                    qrd_requester_pk: sa.requester_pk.into(),
                    qrd_grant,
                    udp_port,
                    force_relay: ph.force_relay,
                    socket_addr_v6,
                    ..Default::default()
                });
            }
            Ok((msg_out, Some(peer_addr)))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    /// LOCAL FORK: enumerate registered devices for the "accessible devices" panel.
    ///
    /// **This handler is key-gated on purpose.** `handle_online_request` next to it
    /// is not -- upstream never needs to be, because it only confirms the state of
    /// ids the caller already knows. Enumeration is different: without the check,
    /// anyone able to reach this port could harvest every device id and IP on the
    /// server. Do not "simplify" this by dropping the key comparison.
    #[inline]
    async fn handle_list_peers_request(
        &mut self,
        stream: &mut FramedStream,
        addr: SocketAddr,
        lp: ListPeersRequest,
        key: &str,
    ) -> ResultType<()> {
        const MAX_PEERS: i64 = 500;

        let mut msg_out = RendezvousMessage::new();
        if !key.is_empty() && lp.licence_key != key {
            // Doc 46 S-02: folded per source like the other key refusals,
            // and the ID (the caller's text) made safe to print.
            if let Some(folded) = relay_refusal_should_log(addr.ip()) {
                log::warn!(
                    "list_peers refused from {} for id {} - invalid key (+{} more)",
                    addr,
                    crate::qrd::log_safe(&lp.id, 32),
                    folded
                );
            }
            msg_out.set_list_peers_response(ListPeersResponse {
                error: "invalid key".to_owned(),
                ..Default::default()
            });
            return stream.send(&msg_out).await;
        }
        // legacy 1.8.0 (rate limits): at most LISTPEERS_PER_MIN per credential that
        // resolves; no token, or one that does not resolve, is counted against
        // the source IP -- checked before the database is asked.
        let limited = |msg_out: &mut RendezvousMessage| {
            log::warn!("list_peers from {} rate limited", addr);
            msg_out.set_list_peers_response(ListPeersResponse {
                error: "rate_limited".to_owned(),
                ..Default::default()
            });
        };
        // One-time proofs differ on every request; limits count the token.
        let cred_key = crate::rdvproof::credential_key(&lp.account_token);
        if !crate::ratelimit::listpeers_pre(&cred_key, addr.ip()) {
            limited(&mut msg_out);
            return stream.send(&msg_out).await;
        }
        // With a valid account token the answer is narrowed to that account's
        // devices. Without one it stays the full roster -- the behaviour before
        // accounts existed, so a client that has not signed in is not suddenly
        // shown an empty list -- unless QRD_LISTPEERS_TOKEN=Y, which
        // answers `login_required` and no peers instead.
        let owner = if lp.account_token.is_empty() {
            None
        } else {
            // One-time proofs for ListPeers name the target "*list".
            let owner = match crate::rdvproof::signalling_lookup(
                &self.pm.db,
                &lp.account_token,
                crate::rdvproof::LIST_TARGET,
            )
            .await
            {
                Ok(u) => u.map(|u| u.guid),
                Err(()) => {
                    // A database that cannot answer gets an empty list,
                    // never the full one.
                    log::warn!("list_peers from {}: database busy", addr);
                    msg_out.set_list_peers_response(ListPeersResponse::default());
                    return stream.send(&msg_out).await;
                }
            };
            if !crate::ratelimit::listpeers_post(&cred_key, owner.is_some(), addr.ip()) {
                limited(&mut msg_out);
                return stream.send(&msg_out).await;
            }
            if owner.is_none() {
                log::warn!("list_peers from {} presented an unusable token", addr);
                // Fall back to the unfiltered view rather than erroring: an
                // expired token should degrade to "not signed in", not break
                // the panel.
            }
            owner
        };
        if owner.is_none() && crate::switches::listpeers_token() {
            msg_out.set_list_peers_response(ListPeersResponse {
                error: "login_required".to_owned(),
                ..Default::default()
            });
            return stream.send(&msg_out).await;
        }
        let peers = match &owner {
            Some(guid) => {
                self.pm
                    .list_briefs_of_user(guid, &lp.id, MAX_PEERS, REG_TIMEOUT)
                    .await
            }
            None => self.pm.list_briefs(&lp.id, MAX_PEERS, REG_TIMEOUT).await,
        };
        log::debug!(
            "list_peers for {} from {}: {} peers ({})",
            lp.id,
            addr,
            peers.len(),
            if owner.is_some() { "account" } else { "all" }
        );
        msg_out.set_list_peers_response(ListPeersResponse {
            peers,
            account_scoped: owner.is_some(),
            ..Default::default()
        });
        stream.send(&msg_out).await
    }

    /// Which of `peers` are online, as a bitmap (one bit per ID, in order).
    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
        ip: IpAddr,
    ) -> ResultType<()> {
        let mut states = BytesMut::zeroed(peers.len().div_ceil(8));
        // Doc 29 (29b B4): unauthenticated, so bounded: 500 IDs per request,
        // and per source a request rate and an ID budget. Past them the
        // answer is "offline", never an error older clients would show.
        let answered = if crate::ratelimit::online_allowed(ip, peers.len()) {
            peers.len().min(crate::ratelimit::ONLINE_MAX_IDS)
        } else {
            0
        };
        for (i, peer_id) in peers.iter().enumerate().take(answered) {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let elapsed = peer.read().await.last_reg_time.elapsed().as_millis() as i64;
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if elapsed < REG_TIMEOUT {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let mut tcp = self.take_sink(addr).await;
        tokio::spawn(async move {
            Self::send_to_sink(&mut tcp, msg).await;
        });
    }

    /// Writes `msg` to a TCP or WebSocket client sink, if there is one; send
    /// errors are logged and dropped.
    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            if let Ok(bytes) = msg.write_to_bytes() {
                match sink {
                    Sink::TcpStream(s) => {
                        allow_err!(s.send(Bytes::from(bytes)).await);
                    }
                    Sink::Ws(ws) => {
                        allow_err!(ws.send(tungstenite::Message::Binary(bytes.into())).await);
                    }
                    // Answered by `web_relay_answer` alone.
                    Sink::Web(_) => {}
                }
            }
        }
    }

    /// Answers the client waiting on the TCP/WS connection from `addr`; its
    /// sink is taken out of `tcp_punch`, so it gets one answer only.
    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let mut sink = self.take_sink(addr).await;
        Self::send_to_sink(&mut sink, msg).await;
        Ok(())
    }

    /// Files the requester at `addr` as waiting for `target`; a later attempt on
    /// the same connection (`sink` already taken) only changes what it waits for.
    async fn await_answer(
        &self,
        addr: SocketAddr,
        sink: &mut Option<Sink>,
        target: &str,
        relay: bool,
    ) {
        let mut m = self.tcp_punch.lock().await;
        if let Some(sink) = sink.take() {
            m.insert(
                try_into_v4(addr),
                Pending {
                    sink,
                    target: target.to_owned(),
                    relay,
                    asked: None,
                },
            );
        } else if let Some(p) = m.get_mut(&try_into_v4(addr)) {
            // Another device, or a relay instead of a hole: the question is no longer the same.
            // Repeating it does not start the time again.
            // 换了设备，或改要中继：已经不是原来那一问。重复同一问不重新计时。
            if relay || p.target != target {
                p.asked = None;
            }
            p.target = target.to_owned();
            p.relay = relay;
        }
    }

    /// The request of `addr` has gone out to `target`: if no answer comes in time, the server
    /// gives one (doc 70 §3). Only for PunchHoleRequest. A refused relay request makes the
    /// controller give up, while a silent one lets it try again, and browser sessions have a
    /// timeout of their own.
    ///
    /// `addr` 的请求已转给 `target`；到时没有应答就由服务器代答（文档 70 §3）。只用于
    /// PunchHoleRequest：中继请求被拒会让控制端立刻放弃，不答它反而会重试；浏览器会话有自己的超时。
    async fn time_answer(&self, addr: SocketAddr, target: &str, asked_at: Instant) {
        if self.no_answer.is_zero() {
            return;
        }
        let key = try_into_v4(addr);
        let mut m = self.tcp_punch.lock().await;
        let Some(p) = m.get_mut(&key) else {
            return; // answered already
        };
        if p.asked.is_some() || p.relay || p.target != target || matches!(p.sink, Sink::Web(_)) {
            return;
        }
        let serial = ASKED_SERIAL.fetch_add(1, Ordering::Relaxed);
        let (rs, wait) = (self.clone(), self.no_answer);
        let timer = tokio::spawn(async move {
            tokio::time::sleep(wait.saturating_sub(asked_at.elapsed())).await;
            rs.answer_for_silent(key, serial).await;
        });
        p.asked = Some(Asked {
            serial,
            at: asked_at,
            timer: Some(timer),
        });
    }

    /// Time is up for question `serial` of the requester at `key`. The wait is taken out under
    /// the lock the device's answer needs too, so the requester gets one of the two.
    ///
    /// `key` 处请求方的第 `serial` 问到时。取出等待时持有的锁，设备的应答也要用，所以两者只会送出一个。
    async fn answer_for_silent(&self, key: SocketAddr, serial: u64) {
        let (sink, target, asked_at) = {
            let mut m = self.tcp_punch.lock().await;
            let Some(asked) = m.get_mut(&key).and_then(|p| p.asked.as_mut()) else {
                return;
            };
            if asked.serial != serial {
                return;
            }
            // This task: not to be ended by dropping the wait.
            // 就是本任务，不能因为丢弃等待而把自己结束。
            asked.timer = None;
            let at = asked.at;
            let Some(p) = m.remove(&key) else {
                return;
            };
            (p.sink, p.target, at)
        };
        let last_reg = match self.pm.get_in_memory(&target).await {
            Some(p) => p.read().await.last_reg_time,
            None => asked_at,
        };
        let text = crate::noanswer::note(&target, asked_at, last_reg, &masked_ip(key.ip()));
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_punch_hole_response(PunchHoleResponse {
            // For clients that read only this; unset it would say ID_NOT_EXIST.
            // 给只看这一项的客户端；不设就是 ID_NOT_EXIST（ID 不存在）。
            failure: punch_hole_response::Failure::OFFLINE.into(),
            other_failure: text.to_owned(),
            ..Default::default()
        });
        Self::send_to_sink(&mut Some(sink), msg_out).await;
    }

    /// Taken out: a requester gets one answer.
    async fn take_sink(&self, addr: SocketAddr) -> Option<Sink> {
        self.tcp_punch
            .lock()
            .await
            .remove(&try_into_v4(addr))
            .map(|p| p.sink)
    }

    /// Whether the requester at `to` waits for an answer from device `id`. `id` is
    /// what the sender claims, so this does not prove who it is (the session's key
    /// exchange does); it keeps one device from answering for another's request.
    /// Still open (doc 46 S-03, S-04; doc 46a "later"): over TCP the sender's
    /// address is not compared with `id`'s registration, and an answer with
    /// no ID passes while the requester waits for a relay (b35-b58 send none;
    /// `strip_anonymous_relay_answer` removes what it could steer).
    ///
    /// 应答者声称的设备 ID，必须是发起方正在等的那一台。这里只防止一台设备替别人
    /// 应答，并不能证明身份，身份由会话的密钥交换证明。
    async fn may_answer(&self, to: SocketAddr, id: &str, from: SocketAddr) -> bool {
        let m = self.tcp_punch.lock().await;
        let ok = match m.get(&try_into_v4(to)) {
            // A browser session is relayed only: no punch, no LAN address.
            Some(Pending {
                sink: Sink::Web(_), ..
            }) => false,
            Some(p) => p.target == id || (id.is_empty() && p.relay),
            None => false,
        };
        if !ok {
            log::debug!("answer from {:?} for {:?}: not what it waits for", from, to);
        }
        ok
    }

    /// [`Self::handle_punch_hole_request`] for a request that came over TCP.
    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let target = ph.id.clone();
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(to) = to_addr {
            let asked_at = Instant::now();
            self.tx.send(Data::Msg(msg.into(), to))?;
            self.time_answer(addr, &target, asked_at).await;
        } else {
            self.send_to_tcp_sync(msg, addr).await?;
        }
        Ok(())
    }

    /// Throttle for key registrations (RegisterPk) from `ip`: `false` once it
    /// sent more than 30 within `IP_BLOCK_DUR`, or registers a new `id` after
    /// `IP_BLOCKER_IDS_PER_DAY` distinct IDs in a day.
    /// `ip` is the source's rate-limit key (`ratelimit::ip_key`: an IPv6
    /// source counts by its /64, which one subscriber can rotate through).
    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        ip_blocker_admit(&mut lock, ip, id, IP_BLOCKER_MAX)
    }

    /// Command-line relays (`-r`, the `rs` console command): handed to
    /// `relays`, which merges them with the console's list.
    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        crate::relays::set_cli(rs);
        self.apply_relays(&crate::relays::snapshot());
    }

    fn apply_relays(&mut self, snap: &crate::relays::Snapshot) {
        self.relay_servers0 = Arc::new(snap.effective.clone());
        self.relay_servers = Arc::new(snap.online.clone());
    }

    /// The relay for a new session: round-robin over the online relays ("" when
    /// none is configured). The two peers' addresses are not used.
    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    /// The runtime console (loopback TCP on the NAT-test port): one text
    /// command in, its text answer out.
    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>"
                )
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|_, (a, b)| ip_blocker_keep(a, b));
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg {
                    lock.clear();
                } else {
                    let start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds
                        .next()
                        .and_then(|x| x.parse::<usize>().ok())
                        .unwrap_or(10);
                    if page_size == 0 {
                        page_size = 10;
                    }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(
                            res,
                            "{} {} -> {}@{}",
                            event_iso, e.from_ip, e.to_id, e.to_ip
                        );
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    /// A connection on the NAT-test port: from loopback, one console command;
    /// otherwise one TestNat, Online or ListPeers request.
    async fn handle_listener2(
        &self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        permit: Option<crate::conngate::Permit>,
    ) {
        let mut rs = self.clone();
        // Needed by the ListPeers handler below, which must verify it.
        let key = key.to_owned();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() && crate::common::runtime_console_enabled() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        stream.write_all(res.as_bytes()).await.ok();
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream
            .codec_mut()
            .set_max_packet_length(crate::conngate::SIGNAL_MAX_FRAME);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(
                                rs.handle_online_request(&mut stream, or.peers, addr.ip())
                                    .await
                            );
                        }
                        Some(rendezvous_message::Union::ListPeersRequest(lp)) => {
                            allow_err!(
                                rs.handle_list_peers_request(&mut stream, addr, lp, &key)
                                    .await
                            );
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    /// A connection on the signalling (or WebSocket, `ws`) port, served in its
    /// own task.
    async fn handle_listener(
        &self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        permit: Option<crate::conngate::Permit>,
    ) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// One frame on a signalling connection (doc 76): RegisterPk and, once registered, the
    /// heartbeat echo are handled here, everything else by `handle_tcp`. A registered
    /// connection carries nothing else, so other messages on it are ignored. `false` closes
    /// the connection.
    ///
    /// 信令连接上的一帧（文档 76）：RegisterPk 和注册后的心跳回送在这里处理，其余交给
    /// `handle_tcp`。已注册的连接不承载别的消息，收到就忽略。返回 `false` 即关闭连接。
    async fn tcp_frame(
        &mut self,
        bytes: &[u8],
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        reg: &mut Option<(String, crate::tcpreg::Admitted)>,
        asked: &mut u32,
    ) -> bool {
        if let Some((id, a)) = reg.as_ref() {
            if bytes.is_empty() {
                let (id, gen) = (id.clone(), a.gen);
                return self.tcp_reg_seen(&id, addr, gen).await;
            }
        }
        let parsed = RendezvousMessage::parse_from_bytes(bytes)
            .ok()
            .and_then(|m| m.union);
        match parsed {
            Some(rendezvous_message::Union::RegisterPk(rk)) => {
                self.tcp_register(rk, sink, addr, ws, reg, asked).await
            }
            _ if reg.is_some() => true,
            _ => self.handle_tcp(bytes, sink, addr, key, ws).await,
        }
    }

    /// RegisterPk over TCP/WS (doc 76 §4.1): the same checks as over UDP; on success the
    /// connection becomes the device's route. Whether to keep the connection open.
    ///
    /// Doc 72: `NEED_PROOF` keeps the connection open, since the challenge is made for its
    /// address and the device answers here; `asked` counts these, so that it cannot go on for
    /// ever. A device already registered here stays so while the database does not answer.
    ///
    /// 经 TCP/WS 的 RegisterPk（文档 76 §4.1）：检查与 UDP 相同；成功后本连接成为该设备的
    /// 路由。返回是否保持连接。
    /// 设计 72：回 `NEED_PROOF` 时不断开，因为挑战是按本连接的地址算的，设备要在这里回答；`asked`
    /// 计次数（登记成功后重新计），不会没完没了。已在本连接上登记的设备，数据库不应答时保持不断。
    async fn tcp_register(
        &mut self,
        rk: RegisterPk,
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        ws: bool,
        reg: &mut Option<(String, crate::tcpreg::Admitted)>,
        asked: &mut u32,
    ) -> bool {
        // The connection already waits for a punch answer: nothing to answer on.
        if sink.is_none() {
            return false;
        }
        // "Change ID" of the settings page: the new ID and the old one, without a key. This
        // server does not do that; without this answer the client only says "unknown error".
        // 设置页的“更改 ID”：只有新旧两个编号，没有公钥。本服务端不支持；不回这个应答，客户端只会
        // 显示“未知错误”。
        if rk.pk.is_empty() || !rk.old_id.is_empty() {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_register_pk_response(RegisterPkResponse {
                result: register_pk_response::Result::NOT_SUPPORT.into(),
                ..Default::default()
            });
            Self::send_to_sink(sink, msg_out).await;
            return false;
        }
        let id = rk.id.clone();
        let max = self.tcp_reg_max.unwrap_or_else(crate::tcpreg::max);
        let per_source = crate::tcpreg::per_source();
        let shared = crate::common::trusted_proxies()
            .iter()
            .any(|n| n.contains(addr.ip()));
        // Before anything is written: a device there is no room for keeps its old route, and
        // does not show as online at a connection about to close.
        // 先于任何写入：没有名额的设备保留原来的路由，也不会显示成在一条马上要关的连接上在线。
        if !self.tcp_regs.has_room(addr, &id, max, per_source, shared) {
            note_tcp_regs_full(self.tcp_regs.len());
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_register_pk_response(RegisterPkResponse {
                result: TOO_FREQUENT.into(),
                qrd_nonce: if rk.qrd_nonce.len() <= 32 {
                    rk.qrd_nonce
                } else {
                    Bytes::new()
                },
                qrd_challenge: self.challenge_for(TOO_FREQUENT, addr, &id),
                ..Default::default()
            });
            Self::send_to_sink(sink, msg_out).await;
            return false;
        }
        let before = match self.pm.get_in_memory(&id).await {
            Some(p) => {
                let r = p.read().await;
                Some((r.socket_addr, r.last_reg_time))
            }
            None => None,
        };
        let mut no_room = false;
        let r = self.register_pk(rk, addr, Caller::Task, &mut no_room).await;
        let Some((mut res, nonce)) = r else {
            return false;
        };
        if res == register_pk_response::Result::OK {
            if reg.as_ref().map(|(i, _)| *i != id).unwrap_or(true) {
                if let Some((other, old)) = reg.take() {
                    self.tcp_reg_closed(&other, addr, old.gen).await;
                }
                match self.tcp_regs.admit(addr, &id, max, per_source, shared) {
                    Some(a) => {
                        log::info!(
                            "{} registered over {} from {}",
                            crate::qrd::log_safe(&id, 64),
                            if ws { "WebSocket" } else { "TCP" },
                            try_into_v4(addr)
                        );
                        *reg = Some((id.clone(), a));
                    }
                    None => {
                        // Others took the last places meanwhile.
                        note_tcp_regs_full(self.tcp_regs.len());
                        res = TOO_FREQUENT;
                        self.not_reached_at(&id, addr, before).await;
                    }
                }
            }
            if let Some((_, a)) = reg.as_ref() {
                self.tcp_reg_seen(&id, addr, a.gen).await;
            }
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_pk_response(RegisterPkResponse {
            result: res.into(),
            qrd_nonce: nonce,
            keep_alive: crate::tcpreg::KEEP_ALIVE_SECS,
            qrd_challenge: self.challenge_for(res, addr, &id),
            qrd_key_no_room: no_room,
            ..Default::default()
        });
        let sent = match msg_out.write_to_bytes() {
            Ok(b) => sink_send(sink, b).await,
            Err(_) => false,
        };
        sent && match res {
            register_pk_response::Result::OK => {
                // A device that stays for days may register again and again.
                // 设备可能连着好几天，其间多次重新登记，不能一直累计。
                *asked = 0;
                true
            }
            NEED_PROOF => {
                *asked += 1;
                *asked <= crate::regproof::TCP_ASKS
            }
            SERVER_ERROR => reg.is_some(),
            _ => false,
        }
    }

    /// The device registered at `addr` was heard from: online, reached at `addr`.
    /// Whether the connection may stay: not when another one took its place, nor when the
    /// device is gone from the table or its key was cleared (by the cluster mirror): connecting
    /// again, it registers its key. It stays when that cannot be told (doc 72 §1.5).
    ///
    /// 返回连接能否保留。被另一条连接取代、设备已从表里删除、公钥被清空（集群镜像）时都不留：设备重连
    /// 后会重新登记公钥。查不出来时（设计 72 §1.5）保留。
    async fn tcp_reg_seen(&mut self, id: &str, addr: SocketAddr, gen: u64) -> bool {
        // Memory first: a heartbeat of a device that is there needs no database.
        let found = match self.pm.get_in_memory(id).await {
            Some(p) => Ok(Some(p)),
            None => self.pm.find(id, Caller::Task).await,
        };
        match found {
            Ok(Some(p)) => {
                let mut w = p.write().await;
                // Or its key was released to another machine (doc 72 §6.4): this is the old one.
                if w.pk.is_empty()
                    || !self.tcp_regs.holds(addr, gen)
                    || self.pm.proofs.rekey.is_cut(id)
                {
                    return false;
                }
                w.socket_addr = addr;
                w.last_reg_time = Instant::now();
                true
            }
            Ok(None) => false,
            Err(_) => true,
        }
    }

    /// Device `id` was just filed at `addr`, but may not stay there: back to where it was, or
    /// offline.
    async fn not_reached_at(
        &self,
        id: &str,
        addr: SocketAddr,
        before: Option<(SocketAddr, Instant)>,
    ) {
        if let Some(p) = self.pm.get_in_memory(id).await {
            let mut w = p.write().await;
            if w.socket_addr == addr {
                (w.socket_addr, w.last_reg_time) = before.unwrap_or_else(|| {
                    let none = Peer::default();
                    (none.socket_addr, none.last_reg_time)
                });
            }
        }
    }

    /// The registered connection at `addr` closed. If it was still the device's route, the
    /// device is offline now rather than after `REG_TIMEOUT`.
    ///
    /// `addr` 上已注册的连接关闭了。若它仍是该设备的路由，设备立即显示离线，不必等
    /// `REG_TIMEOUT`。
    async fn tcp_reg_closed(&mut self, id: &str, addr: SocketAddr, gen: u64) {
        if !self.tcp_regs.remove(addr, gen) {
            return;
        }
        log::info!(
            "{} TCP/WS registration from {} closed",
            crate::qrd::log_safe(id, 64),
            try_into_v4(addr)
        );
        if let Some(p) = self.pm.get_in_memory(id).await {
            let mut w = p.write().await;
            if try_into_v4(w.socket_addr) == try_into_v4(addr) {
                let gone = Duration::from_millis(REG_TIMEOUT as u64 + 1000);
                if let Some(t) = Instant::now().checked_sub(gone) {
                    w.last_reg_time = t;
                }
            }
        }
    }

    /// One signalling connection on the TCP or WebSocket port: WebSocket
    /// handshake (taking the client address from a trusted proxy's headers),
    /// then the message loop until the client goes away.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let mut sink;
        let mut reader;
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            // Doc 29 (P2-C): X-Real-IP / X-Forwarded-For are believed only
            // from a reverse proxy listed in TRUSTED_PROXIES, as on the relay
            // and API ports; anyone reaching this port directly would
            // otherwise choose the address the rate limits and logs see.
            let trusted = crate::common::trusted_proxies();
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                // The last one: those before it may be the client's.
                let h = |k: &str| headers.get_all(k).iter().next_back().map(|v| v.as_bytes());
                let ip = crate::common::ws_client_ip(
                    addr.ip(),
                    h("X-Real-IP"),
                    h("X-Forwarded-For"),
                    &trusted,
                );
                if ip != addr.ip() {
                    // The proxy connection's own port, not 0: `tcp_punch` is keyed
                    // by address, so two clients behind one public address would
                    // otherwise overwrite each other's wait and get the wrong answer
                    // (doc 63, step W2).
                    // 保留代理这条连接的端口，不写 0：等待表按地址记，否则同一公网地址后面的
                    // 两个客户端会互相覆盖，应答送错人。
                    addr = SocketAddr::new(ip, addr.port());
                }
                Ok(response)
            };
            let ws_stream = timeout(
                crate::conngate::WS_HANDSHAKE_MS,
                tokio_tungstenite::accept_hdr_async_with_config(
                    stream,
                    callback,
                    Some(crate::conngate::ws_config_signal()),
                ),
            )
            .await??;
            let (a, b) = ws_stream.split();
            sink = Some(Sink::Ws(a));
            reader = SigReader::Ws(b);
        } else {
            let mut codec = BytesCodec::new();
            codec.set_max_packet_length(crate::conngate::SIGNAL_MAX_FRAME);
            let (a, b) = Framed::new(stream, codec).split();
            sink = Some(Sink::TcpStream(a));
            reader = SigReader::Tcp(b);
        }
        // Doc 76: set once a device registered on this connection. Until then a frame must
        // come within 30 s; after, the server sends a heartbeat every `tcpreg::HEARTBEAT`, the
        // client echoes it, and three silent periods close the connection.
        // 文档 76：本连接上有设备注册后才有值。之前每帧最多等 30 秒；之后服务端每
        // `tcpreg::HEARTBEAT` 发一次心跳，客户端回送，连续三个间隔没有回音就断开。
        let mut reg: Option<(String, crate::tcpreg::Admitted)> = None;
        let mut asked = 0;
        let mut last_read = Instant::now();
        let mut beat = interval(self.heartbeat);
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let limit = if reg.is_some() {
                self.heartbeat * 3
            } else {
                Duration::from_millis(30_000)
            };
            let left = limit.saturating_sub(last_read.elapsed());
            let registered = reg.is_some();
            tokio::select! {
                r = tokio::time::timeout(left, reader.next()) => {
                    let Ok(Some(bytes)) = r else { break };
                    last_read = Instant::now();
                    if !self
                        .tcp_frame(&bytes, &mut sink, addr, key, ws, &mut reg, &mut asked)
                        .await
                    {
                        break;
                    }
                }
                m = next_queued(&mut reg) => {
                    // `None`: the route was replaced or dropped.
                    let Some(m) = m else { break };
                    if !sink_send(&mut sink, m.to_vec()).await {
                        break;
                    }
                }
                _ = beat.tick(), if registered => {
                    if !sink_send(&mut sink, Vec::new()).await {
                        break;
                    }
                }
            }
        }
        if let Some((id, a)) = reg.take() {
            self.tcp_reg_closed(&id, addr, a.gen).await;
        }
        if sink.is_none() {
            self.tcp_punch.lock().await.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    /// The signed `IdPk` (device ID and public key) a client verifies against
    /// the server key; empty when the client sent no version, the server has no
    /// signing key, or the ID is unknown.
    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            // Also called by the signalling loop; a device just heard from is in memory.
            match self.pm.get_as(&id, Caller::Loop).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    /// Interprets the `-k` option: a base64 secret key is used as is; empty, `-`
    /// or `_` loads (or creates) `id_ed25519`. Returns the public key clients
    /// must present (empty when `key` was empty: no key check) and the signing
    /// key, if any.
    #[inline]
    fn get_server_sk(key: &str) -> (String, Option<sign::SecretKey>) {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                log::warn!(
                    "-k carries the server's private key: any local user can read it in \
                     the process list; use -k _ (id_ed25519 in the working directory)"
                );
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0);
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        (key, out_sk)
    }

    /// Whether `addr` falls inside the configured LAN mask (`--mask`).
    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

// ------------------------------------------------------------------ browser sessions

/// What the target's RelayResponse told a waiting browser session.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct WebAnswer {
    pub uuid: String,
    /// As the device named it: it may be the device's own setting, so the
    /// caller checks it against the relay list before connecting.
    pub relay_server: String,
    /// The server-signed `IdPk` of the target.
    pub pk: Bytes,
    pub refuse_reason: String,
}

/// Why no answer came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WebMatchError {
    Offline,
    Timeout,
    /// By a temporary limit (doc 66 §4).
    Refused,
}

/// The wait table keys of browser sessions: 240.0.0.0/4 is reserved, so no real
/// client can have such an address (doc 63 §3.5).
///
/// 网页会话在等待表里的键取自保留网段 240.0.0.0/4，不会与真实客户端相同。
fn is_web_addr(addr: SocketAddr) -> bool {
    matches!(try_into_v4(addr), SocketAddr::V4(a) if a.ip().octets()[0] >= 240)
}

/// A random address of that network, except the broadcast address.
///
/// 该网段内的随机地址，不取广播地址。
fn random_web_addr() -> SocketAddr {
    let b = sodiumoxide::randombytes::randombytes(6);
    let last = if b[3] == 255 { 254 } else { b[3] };
    let port = u16::from_le_bytes([b[4], b[5]]).max(1);
    SocketAddr::new(Ipv4Addr::new(240 | b[0], b[1], b[2], last).into(), port)
}

/// How a browser session reaches a device: the matchmaking of `handle_punch_hole_request` is not
/// used, because it judges the source address (blacklist, same LAN), and that is made up here.
///
/// 网页会话的撮合入口。不套用原生客户端那个函数：它按来源地址查黑名单、判断是否同一局域网，
/// 而这里的来源地址是假的。
#[derive(Clone)]
pub(crate) struct WebMatch {
    rs: RendezvousServer,
    key: String,
}

#[cfg(test)]
impl WebMatch {
    /// A server without sockets on `db`, for tests of the entrance.
    pub(crate) fn for_test(db: crate::database::Database) -> Self {
        WebMatch {
            rs: tests::server_on(db),
            key: "test-key".to_owned(),
        }
    }
}

/// Removes the wait when the session gives up or its task is dropped.
struct WebWait {
    table: Arc<Mutex<HashMap<SocketAddr, Pending>>>,
    addr: SocketAddr,
}

impl Drop for WebWait {
    fn drop(&mut self) {
        let (table, addr) = (self.table.clone(), self.addr);
        tokio::spawn(async move {
            table.lock().await.remove(&addr);
        });
    }
}

impl WebMatch {
    /// The key both relay legs present.
    pub(crate) fn licence_key(&self) -> &str {
        &self.key
    }

    /// Whether `named` is the relay `listed` (or this host's own address, which
    /// devices on the server's LAN are given), compared as clients resolve it.
    ///
    /// `named` 是不是名单 `listed` 里的中继，或本机自己的地址（服务端局域网内的设备拿到的是它）；按
    /// 客户端解析地址的方式比较。
    pub(crate) fn relay_listed(&self, named: &str, listed: &[String]) -> bool {
        relay_is_ours(named, listed, &self.rs.inner.local_ip)
    }

    /// `host, port` as a client reads a relay address.
    pub(crate) fn endpoint(relay: &str) -> Option<(String, u16)> {
        relay_endpoint(relay)
    }

    /// Asks `target` to meet a browser session at `relay` and waits for its
    /// answer. `real_ip` is the browser's address, for the account's blacklist;
    /// `ticket` goes to the device unread. The request is repeated, as UDP may lose it; the device
    /// may then answer twice, and the first answer counts.
    ///
    /// 请 `target` 到 `relay` 与网页会话会合，并等它应答。`real_ip` 是浏览器的真实地址，用来查账号
    /// 黑名单。UDP 可能丢包，所以会重发；设备若答两次，只取第一次。
    pub(crate) async fn call(
        &self,
        target: &str,
        relay: &str,
        real_ip: IpAddr,
        ticket: Vec<u8>,
        wait: Duration,
    ) -> Result<WebAnswer, WebMatchError> {
        let rs = &self.rs;
        if RendezvousServer::temp_limited(real_ip, target, "browser session") {
            return Err(WebMatchError::Refused);
        }
        let peer = rs.pm.get(target).await.ok_or(WebMatchError::Offline)?;
        let (elapsed, peer_addr, has_pk) = {
            let r = peer.read().await;
            let elapsed = r.last_reg_time.elapsed().as_millis() as i64;
            (elapsed, r.socket_addr, !r.pk.is_empty())
        };
        // A blacklisted address sees the device as offline, as native clients do.
        if elapsed >= REG_TIMEOUT || !has_pk || crate::qrd::ip_blocked_for(target, real_ip) {
            return Err(WebMatchError::Offline);
        }
        // As for native clients (rustdesk-server issue 24): a device on the
        // server's LAN may not reach the relay's public address.
        let relay = if rs.is_lan(peer_addr) && !rs.inner.local_ip.is_empty() {
            rs.inner.local_ip.clone()
        } else {
            relay.to_owned()
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let addr = {
            let mut m = rs.tcp_punch.lock().await;
            let addr = loop {
                let a = random_web_addr();
                if !m.contains_key(&a) {
                    break a;
                }
            };
            m.insert(
                addr,
                Pending {
                    sink: Sink::Web(tx),
                    target: target.to_owned(),
                    relay: false,
                    asked: None,
                },
            );
            addr
        };
        let _wait = WebWait {
            table: rs.tcp_punch.clone(),
            addr,
        };
        let mut msg = RendezvousMessage::new();
        // No LAN or IPv6 candidates, no UDP port and none of the same-account
        // fields: the ticket is all this session has.
        msg.set_punch_hole(PunchHole {
            socket_addr: AddrMangle::encode(addr).into(),
            relay_server: relay,
            nat_type: NatType::SYMMETRIC.into(),
            force_relay: true,
            qrd_web_ticket: ticket.into(),
            ..Default::default()
        });
        let end = tokio::time::Instant::now() + wait;
        loop {
            // The address may be a new one by the time it is asked again.
            let to = peer.read().await.socket_addr;
            let m = Data::Msg(Box::new(msg.clone()), to);
            rs.tx.send(m).map_err(|_| WebMatchError::Offline)?;
            let next = (tokio::time::Instant::now() + WEB_RESEND).min(end);
            match tokio::time::timeout_at(next, &mut rx).await {
                Ok(Ok(a)) => return Ok(a),
                Ok(Err(_)) => return Err(WebMatchError::Timeout),
                Err(_) if next >= end => return Err(WebMatchError::Timeout),
                Err(_) => {}
            }
        }
    }
}

/// A PunchHole of a browser session is repeated after this long without an answer.
const WEB_RESEND: Duration = Duration::from_secs(4);

impl RendezvousServer {
    /// The target's answer to a browser session. It must name the device that
    /// was asked; the relay it names is passed on untouched (the native branch may
    /// rewrite or pick it again, and the two legs would then miss each other).
    ///
    /// 被控端对网页会话的应答：必须写明是被请求的那台设备。它说的中继原样交出，不像原生分支那样
    /// 改写或重新选，否则两端会连到不同的中继。
    async fn web_relay_answer(&mut self, rr: RelayResponse, to: SocketAddr) {
        let id = rr.id().to_owned();
        let sink = {
            let mut m = self.tcp_punch.lock().await;
            match m.get(&to) {
                Some(p) if !id.is_empty() && p.target == id => m.remove(&to).map(|p| p.sink),
                _ => None,
            }
        };
        let Some(Sink::Web(tx)) = sink else {
            log::debug!("relay answer for a browser session: nobody waits for it");
            return;
        };
        let pk = self.get_pk("web", id).await;
        // The session may just have ended.
        let _ = tx.send(WebAnswer {
            uuid: rr.uuid,
            relay_server: rr.relay_server,
            pk,
            refuse_reason: rr.refuse_reason,
        });
    }
}

// temp solution to solve udp socket failure
/// The ID test_hbbs registers with: not a registrable ID, so it is answered
/// on its own. It carries a number drawn at start (doc 47 #1), so only this
/// process knows it and nobody else gets this answer; the source address is
/// not checked, because with `BIND` or `TEST_HBBS` the self-test comes from a
/// non-loopback address.
static SELF_TEST_ID: Lazy<String> = Lazy::new(|| {
    let n: String = sodiumoxide::randombytes::randombytes(8)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("(:test_hbbs:{n})")
});

fn is_self_test(id: &str) -> bool {
    id == SELF_TEST_ID.as_str()
}

async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: SELF_TEST_ID.clone(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();
    crate::selfcheck::signal_checked();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
                 crate::selfcheck::signal_answered();
              }
          }
        }
    }
}

/// An answer over UDP failed: one log line a minute, whoever caused it.
fn note_udp_send_error(err: &hbb_common::anyhow::Error) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = hbb_common::get_time() as u64 / 1000;
    let last = LAST.load(Ordering::Relaxed);
    if now >= last + 60 {
        LAST.store(now, Ordering::Relaxed);
        log::warn!("udp answer not sent: {err} (logged once a minute)");
    }
}

/// The read half of a signalling connection (doc 76): binary frames as bytes; `None` when the
/// connection ends. Other WebSocket messages (ping, text) are skipped.
enum SigReader {
    Tcp(hbb_common::futures_util::stream::SplitStream<Framed<TcpStream, BytesCodec>>),
    Ws(
        hbb_common::futures_util::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<TcpStream>,
        >,
    ),
}

impl SigReader {
    async fn next(&mut self) -> Option<Vec<u8>> {
        match self {
            SigReader::Tcp(b) => match b.next().await {
                Some(Ok(bytes)) => Some(bytes.to_vec()),
                _ => None,
            },
            SigReader::Ws(b) => loop {
                match b.next().await {
                    Some(Ok(tungstenite::Message::Binary(bytes))) => return Some(bytes.to_vec()),
                    Some(Ok(_)) => continue,
                    _ => return None,
                }
            },
        }
    }
}

/// The next message queued for a registered connection; never ready while unregistered.
async fn next_queued(reg: &mut Option<(String, crate::tcpreg::Admitted)>) -> Option<Bytes> {
    match reg {
        Some((_, a)) => a.rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Writes one frame to a TCP/WS client within 10 s; whether it went out.
async fn sink_send(sink: &mut Option<Sink>, bytes: Vec<u8>) -> bool {
    match sink.as_mut() {
        Some(Sink::TcpStream(s)) => matches!(
            timeout(10_000, s.send(Bytes::from(bytes))).await,
            Ok(Ok(()))
        ),
        Some(Sink::Ws(ws)) => matches!(
            timeout(10_000, ws.send(tungstenite::Message::Binary(bytes.into()))).await,
            Ok(Ok(()))
        ),
        _ => false,
    }
}

/// Logged at most once a minute: the TCP/WS registration table is full (doc 76 §4.4).
fn note_tcp_regs_full(n: usize) {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last
        .map(|t| t.elapsed() >= Duration::from_secs(60))
        .unwrap_or(true)
    {
        *last = Some(Instant::now());
        log::warn!(
            "TCP/WS registration refused: {} held, limits QRD_TCP_REG_MAX / QRD_TCP_REG_PER_SOURCE",
            n
        );
    }
}

#[inline]
/// Sends a `RegisterPkResponse` with `res`, the request's nonce and a challenge
/// to `addr` over UDP.
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
    nonce: Bytes,
    challenge: Bytes,
    no_room: bool,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        qrd_nonce: nonce,
        qrd_challenge: challenge,
        qrd_key_no_room: no_room,
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

/// The UDP rendezvous socket: on `bind_addr` if given, else dual-stack `[::]`,
/// falling back to `0.0.0.0` where IPv6 is unavailable.
async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

/// Doc 60: UDP on the NAT-test port. It answers `TestNatRequest` with the address it
/// came from and nothing else; the per-source budget is the main port's, so asking both
/// ports gives nobody more answers.
///
/// 文档 60：NAT 检测端口上的 UDP。只应答 `TestNatRequest`（告知来源地址），其余一律不理；
/// 每个来源的次数限制与主端口共用，问两个端口不会多得应答。
async fn udp_nat_port_loop(mut socket: FramedSocket) {
    loop {
        match socket.next().await {
            Some(Ok((bytes, addr))) => {
                let addr: SocketAddr = addr.into();
                let Some(msg) = nat_port_answer(&bytes, addr).await else {
                    continue;
                };
                if let Err(err) = socket.send(&msg, addr).await {
                    note_udp_send_error(&err);
                }
            }
            Some(Err(err)) => {
                log::error!("udp (NAT test port) failure: {err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            None => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

/// The answer to one datagram on the UDP NAT-test port, if it gets one.
///
/// 对 UDP NAT 检测端口上一个数据报的应答；不该应答的返回 `None`（UDP 打洞关闭、不是 NAT 检测、
/// 超出次数）。
async fn nat_port_answer(bytes: &[u8], addr: SocketAddr) -> Option<RendezvousMessage> {
    if addr.port() == 0 || !UDP_PUNCH.load(Ordering::SeqCst) {
        return None; // nothing can be sent to port 0
    }
    let msg = RendezvousMessage::parse_from_bytes(bytes).ok()?;
    let Some(rendezvous_message::Union::TestNatRequest(_)) = msg.union else {
        return None;
    };
    if !udp_nat_test_allowed(addr.ip()).await {
        return None;
    }
    let mut out = RendezvousMessage::new();
    out.set_test_nat_response(TestNatResponse {
        port: addr.port() as _,
        qrd_addr: AddrMangle::encode(try_into_v4(addr)).into(),
        ..Default::default()
    });
    Some(out)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

/// legacy 1.9: the private addresses a peer says it is listening
/// on, passed to the requester with their secret. Only RFC 1918 and CGNAT
/// (100.64/10, used by Tailscale and similar) IPv4 addresses, at most 4:
/// anything else would let a peer point controllers at arbitrary hosts.
pub(crate) const MAX_CANDIDATES: usize = 4;

/// Whether `ip` may be passed on as a private-address candidate (see
/// [`MAX_CANDIDATES`]): RFC 1918 or CGNAT IPv4 only.
pub(crate) fn is_private_candidate(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(_) => false,
    }
}

fn private_candidates(
    phs: &PunchHoleSent,
) -> (Vec<hbb_common::bytes::Bytes>, hbb_common::bytes::Bytes) {
    filter_candidates(&phs.qrd_candidates, &phs.qrd_candidate_secret)
}

/// The same filter for any message carrying candidates (PunchHoleSent,
/// RelayResponse).
fn filter_candidates(
    cands: &[hbb_common::bytes::Bytes],
    secret: &hbb_common::bytes::Bytes,
) -> (Vec<hbb_common::bytes::Bytes>, hbb_common::bytes::Bytes) {
    if secret.len() != 16 {
        return (Vec::new(), hbb_common::bytes::Bytes::new());
    }
    let list: Vec<hbb_common::bytes::Bytes> = cands
        .iter()
        .filter(|c| {
            let a = AddrMangle::decode(c);
            a.port() != 0 && is_private_candidate(a.ip())
        })
        .take(MAX_CANDIDATES)
        .cloned()
        .collect();
    if list.is_empty() {
        return (Vec::new(), hbb_common::bytes::Bytes::new());
    }
    (list, secret.clone())
}

/// LOCAL FORK (UDP hole punching): per-IP budget for UDP `TestNatResponse`.
/// Doc 43 SC-04: this runs in the main loop for every packet, so an IPv6 source
/// counts by its /64 and the table is swept at most once a second.
async fn udp_nat_test_allowed(ip: IpAddr) -> bool {
    let key = crate::ratelimit::ip_key(ip);
    let mut lock = UDP_NAT_TEST_LIMIT.lock().await;
    if lock.len() > 10_000 {
        let now = hbb_common::get_time() as u64 / 1000;
        if UDP_NAT_TEST_SWEPT.swap(now, Ordering::Relaxed) != now {
            lock.retain(|_, (_, tm)| tm.elapsed().as_secs() <= UDP_NAT_TEST_WINDOW_SECS);
        }
    }
    nat_test_count(&mut lock, key, UDP_NAT_TEST_SOURCES, &UDP_NAT_TEST_OVERFLOW)
}

/// One NAT test from `key` against `table` (at most `max` sources): within
/// its own budget when tracked, else (table full, doc 46 S-06) within the
/// shared `overflow` bucket.
fn nat_test_count(
    table: &mut HashMap<String, (u32, Instant)>,
    key: String,
    max: usize,
    overflow: &crate::ratelimit::RateLimiter,
) -> bool {
    let lock = table;
    if lock.len() >= max && !lock.contains_key(&key) {
        return overflow.allow("");
    }
    let e = lock.entry(key).or_insert((0, Instant::now()));
    if e.1.elapsed().as_secs() > UDP_NAT_TEST_WINDOW_SECS {
        *e = (0, Instant::now());
    }
    e.0 += 1;
    e.0 <= UDP_NAT_TEST_BUDGET
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(qrd_client_src)]
    mod rekey_e2e;

    /// Requester address of the same-account tests (its own bad-proof budget).
    pub(super) const TEST_IP: &str = "198.51.100.77";

    fn ip() -> IpAddr {
        TEST_IP.parse().unwrap()
    }

    #[test]
    fn only_global_unicast_v6_is_forwarded() {
        let enc =
            |s: &str| -> hbb_common::bytes::Bytes { AddrMangle::encode(s.parse().unwrap()).into() };
        assert_eq!(forwardable_v6(&enc("[2408:8207:1:2::3]:40000")).len(), 18);
        assert_eq!(forwardable_v6(&enc("[240e:1:2:3::4]:1")).len(), 18);
        for bad in [
            "[2408:8207:1:2::3]:0",                         // no port
            "[fe80::1]:40000",                              // link-local
            "[fd00::1]:40000",                              // unique local
            "[::1]:40000",                                  // loopback
            "[ff02::1]:40000",                              // multicast
            "[2001:db8::1]:40000",                          // documentation
            "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:40000", // Teredo 2001::/32
            "[2002:c000:0204::1]:40000",                    // 6to4 of a public IPv4
            "[2002:c0a8:0101::1]:40000",                    // 6to4 of 192.168.1.1
            "[::ffff:1.2.3.4]:40000",                       // v4-mapped
            "1.2.3.4:40000",                                // IPv4 never belongs here
        ] {
            assert!(forwardable_v6(&enc(bad)).is_empty(), "{bad}");
        }
        assert!(forwardable_v6(&Default::default()).is_empty());
        assert!(forwardable_v6(&hbb_common::bytes::Bytes::from(vec![1u8; 17])).is_empty());
    }

    #[test]
    fn candidates_are_private_and_capped() {
        let enc =
            |s: &str| -> hbb_common::bytes::Bytes { AddrMangle::encode(s.parse().unwrap()).into() };
        let mut phs = PunchHoleSent {
            qrd_candidates: vec![
                enc("192.168.1.81:50001"),
                enc("8.8.8.8:50001"), // public: dropped
                enc("10.7.7.21:50001"),
                enc("100.100.1.2:50001"), // CGNAT / Tailscale: kept
                enc("127.0.0.1:50001"),   // loopback: dropped
                enc("169.254.1.1:50001"), // link-local: dropped
                enc("172.16.0.5:50001"),
                enc("172.20.0.6:50001"), // fifth private: over the cap
            ],
            qrd_candidate_secret: vec![7u8; 16].into(),
            ..Default::default()
        };
        let (list, secret) = private_candidates(&phs);
        let got: Vec<String> = list
            .iter()
            .map(|b| AddrMangle::decode(b).to_string())
            .collect();
        assert_eq!(
            got,
            vec![
                "192.168.1.81:50001",
                "10.7.7.21:50001",
                "100.100.1.2:50001",
                "172.16.0.5:50001"
            ]
        );
        assert_eq!(secret.len(), 16);
        // Without a proper secret nothing is passed on.
        phs.qrd_candidate_secret = vec![1u8; 8].into();
        assert!(private_candidates(&phs).0.is_empty());
    }

    #[test]
    fn ip_blocker_bounded() {
        let mut m = IpBlockMap::new();
        for i in 0..3 {
            assert!(ip_blocker_admit(&mut m, &format!("ip{i}"), "id", 3));
        }
        // Full: a new source passes but is not stored.
        assert!(ip_blocker_admit(&mut m, "ip9", "id", 3));
        assert_eq!(m.len(), 3);
        assert!(!m.contains_key("ip9"));
        // A known source is still counted and blocked past 30 a window
        // (its first message counts as the first).
        for _ in 0..30 {
            assert!(ip_blocker_admit(&mut m, "ip0", "id", 3));
        }
        assert!(!ip_blocker_admit(&mut m, "ip0", "id", 3));
    }

    /// Doc 48 H-2: a source registers at most `IP_BLOCKER_IDS_PER_DAY`
    /// distinct IDs a day; IDs it already has still pass; only hashes are
    /// kept, so a long ID costs what a short one does.
    #[test]
    fn ip_blocker_ids_per_day() {
        let mut m = IpBlockMap::new();
        let long = "x".repeat(60);
        for i in 0..IP_BLOCKER_IDS_PER_DAY {
            // A fresh window each time, so the per-minute counter stays out
            // of the way.
            if let Some(e) = m.get_mut("src") {
                e.0 .0 = 0;
            }
            assert!(
                ip_blocker_admit(&mut m, "src", &format!("{long}{i}"), 10),
                "{i}"
            );
        }
        m.get_mut("src").unwrap().0 .0 = 0;
        assert!(!ip_blocker_admit(&mut m, "src", "another1", 10));
        assert!(ip_blocker_admit(&mut m, "src", &format!("{long}7"), 10));
        assert_eq!(m["src"].1 .0.len(), IP_BLOCKER_IDS_PER_DAY);
        // A source whose minute is over and that registered nothing new in a
        // day is swept; one that registered an ID today is kept.
        let old = Instant::now() - Duration::from_secs(IP_BLOCK_DUR + 5);
        let e = m.get_mut("src").unwrap();
        e.0 .1 = old;
        assert!(ip_blocker_keep(&e.0, &e.1));
        assert!(!ip_blocker_keep(&(0, old), &(Default::default(), old)));
    }

    #[test]
    fn forwardable_v6_boundaries() {
        let enc =
            |s: &str| -> hbb_common::bytes::Bytes { AddrMangle::encode(s.parse().unwrap()).into() };
        // Edges of 2000::/3 and of the Teredo / documentation prefixes.
        for good in [
            "[2000::1]:1",
            "[3fff:ffff::1]:65535",
            "[2001:1::1]:40000",   // next to Teredo 2001:0::/32
            "[2001:db9::1]:40000", // next to documentation 2001:db8::/32
            "[2003::1]:40000",     // next to 6to4
        ] {
            assert_eq!(forwardable_v6(&enc(good)).len(), 18, "{good}");
        }
        for bad in [
            "[1fff:ffff::1]:40000", // below 2000::/3
            "[4000::1]:40000",      // above 2000::/3
            "[2001::1]:40000",      // Teredo 2001:0::/32
            "[2002::1]:40000",      // 6to4 of 0.0.0.0
            // 6to4 of a public IPv4: netguard alone lets it through (it judges
            // the embedded 8.8.8.8), the forwarding filter refuses all 6to4.
            "[2002:808:808::1]:40000",
            "[64:ff9b::808:808]:40000", // NAT64: outside 2000::/3
        ] {
            assert!(forwardable_v6(&enc(bad)).is_empty(), "{bad}");
        }
        assert!(!crate::netguard::blocked_v6(
            "2002:808:808::1".parse().unwrap()
        ));
        // An 18-byte blob that does not decode as IPv6 is dropped.
        assert!(forwardable_v6(&hbb_common::bytes::Bytes::from(vec![0u8; 18])).is_empty());
    }

    // ------------------------------------------------------------ RegisterPk / same_account

    async fn test_server() -> (tempfile::TempDir, RendezvousServer) {
        sodiumoxide::init().ok();
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = crate::database::Database::open(
            url.to_str().unwrap(),
            crate::database::OpenMode::Create,
        )
        .await
        .unwrap();
        (dir, server_on(db))
    }

    pub(super) fn server_on(db: crate::database::Database) -> RendezvousServer {
        let (tx, _rx) = mpsc::unbounded_channel::<Data>();
        RendezvousServer {
            tcp_punch: Default::default(),
            tcp_regs: Default::default(),
            pm: PeerMap::from_db(db),
            tx,
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Default::default(),
            inner: Arc::new(Inner {
                serial: 0,
                version: String::new(),
                software_url: String::new(),
                mask: None,
                local_ip: String::new(),
                sk: None,
            }),
            no_answer: Duration::from_millis(5500),
            heartbeat: crate::tcpreg::HEARTBEAT,
            tcp_reg_max: None,
        }
    }

    /// The server's socket and a client socket on loopback.
    struct Udp {
        server: FramedSocket,
        client: FramedSocket,
        addr: SocketAddr,
    }

    async fn udp() -> Udp {
        let server = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let client = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let addr = client.local_addr().unwrap();
        Udp {
            server,
            client,
            addr,
        }
    }

    /// Send one RegisterPk through `handle_udp`; the result code the client
    /// got, or `None` if no answer came.
    /// The tests register from the same two addresses and at once: together they would reach the
    /// limit per source, which has tests of its own.
    async fn forget_loopback() {
        for ip in ["::1", "127.0.0.1"] {
            let key = crate::ratelimit::ip_key(ip.parse().unwrap());
            IP_BLOCKER.lock().await.remove(&key);
        }
    }

    async fn register(
        rs: &mut RendezvousServer,
        u: &mut Udp,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
    ) -> Option<register_pk_response::Result> {
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: id.to_owned(),
            uuid: uuid.to_vec().into(),
            pk: pk.to_vec().into(),
            qrd_nonce: uuid.to_vec().into(),
            ..Default::default()
        });
        forget_loopback().await;
        let bytes = BytesMut::from(&m.write_to_bytes().unwrap()[..]);
        rs.handle_udp(&bytes, u.addr, &mut u.server, "")
            .await
            .unwrap();
        let (b, _) = u.client.next_timeout(300).await?.unwrap();
        match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                assert_eq!(r.qrd_nonce, uuid, "the nonce comes back");
                Some(r.result.enum_value_or_default())
            }
            other => panic!("unexpected answer {other:?}"),
        }
    }

    /// Forget the per-peer RegisterPk rate counter (3 per 6 s).
    async fn reset_rate(rs: &RendezvousServer, id: &str) {
        if let Some(p) = rs.pm.get_in_memory(id).await {
            p.write().await.reg_pk = (0, get_expired_time());
        }
    }

    async fn pk_now(rs: &RendezvousServer, id: &str) -> (Vec<u8>, Vec<u8>) {
        let mem = rs
            .pm
            .get_in_memory(id)
            .await
            .unwrap()
            .read()
            .await
            .pk
            .to_vec();
        let db = rs.pm.db.get_peer(id).await.unwrap().unwrap().pk;
        (mem, db)
    }

    /// Doc 46 S-01: IDs, uuids and keys of shapes no client sends are turned
    /// away before anything is stored; long labels are cut.
    #[hbb_common::tokio::test]
    async fn register_pk_checks_shapes_first() {
        use register_pk_response::Result::*;
        let (_d, mut rs) = test_server().await;
        let mut u = udp().await;
        let pk = [4u8; 32];
        for bad in [
            "12345",
            "3100\n00002",
            "310 000002",
            "ид 310000002",
            "ид\u{200b}310000002",
            "310000002/x",
            &"9".repeat(65),
        ] {
            assert_eq!(
                register(&mut rs, &mut u, bad, b"uuid-s01", &pk).await,
                Some(UUID_MISMATCH),
                "{bad:?}"
            );
            assert!(rs.pm.get_in_memory(bad).await.is_none(), "{bad:?}");
            assert!(rs.pm.db.get_peer(bad).await.unwrap().is_none(), "{bad:?}");
        }
        // Wrong key length or an oversized uuid: no answer, nothing stored.
        assert_eq!(
            register(&mut rs, &mut u, "310000003", b"uuid-s01", &[4u8; 31]).await,
            None
        );
        assert_eq!(
            register(&mut rs, &mut u, "310000003", &[b'u'; 129], &pk).await,
            None
        );
        assert!(rs.pm.get_in_memory("310000003").await.is_none());
        // The longest valid ID is accepted (the helper echoes the uuid as the
        // nonce, which stops at 32 bytes, so the uuid limit is checked below).
        let long = "a-b_".repeat(16);
        assert_eq!(
            register(&mut rs, &mut u, &long, &[b'u'; 32], &pk).await,
            Some(OK)
        );
        assert!(rk_fields_ok(&[b'u'; RK_UUID_MAX], &pk));
        assert!(!rk_fields_ok(&[b'u'; RK_UUID_MAX + 1], &pk));
        assert!(!rk_fields_ok(b"", &pk) && !rk_fields_ok(b"u", &[0u8; 33]));
        assert!(registrable_id("310000004") && registrable_id("Ab-_09"));
        // A custom ID the client accepts (regex \w is Unicode) stays registrable.
        assert!(registrable_id("a中文1234"));
        // test_hbbs: never registrable, recognised by this process's number.
        assert!(!registrable_id(&SELF_TEST_ID));
        assert!(is_self_test(&SELF_TEST_ID.clone()));
        assert!(!is_self_test("(:test_hbbs:)") && !is_self_test("(:other:)"));
        assert!(!registrable_id("a中\u{200b}文12") && !registrable_id("ab\u{202e}cdef"));
        // Doc 48 M-1: what the client's `\w` allows and `is_alphanumeric`
        // did not: a decomposed accent (macOS NFD), connector punctuation,
        // ZWJ / ZWNJ.
        for ok in [
            "cafe\u{301}12",
            "ab\u{203f}cdef",
            "ab\u{200d}cdef",
            "ab\u{200c}cdef",
        ] {
            assert!(registrable_id(ok), "{ok:?}");
        }
        for bad in [
            "ab cdef", "abcde\n", "ab\tcdef", "abc.def", "abc/def", "abcde", "",
        ] {
            assert!(!registrable_id(bad), "{bad:?}");
        }
        assert!(registrable_id(&"a".repeat(64)) && !registrable_id(&"a".repeat(65)));
        // Doc 49 R-6: never an invisible or combining first character.
        for bad in [
            "\u{200d}".repeat(3),
            "\u{203f}abcdef".to_owned(),
            "\u{301}cafe12".to_owned(),
            "_abcdef".to_owned(),
            "-abcdef".to_owned(),
        ] {
            assert!(!registrable_id(&bad), "{bad:?}");
        }
        assert!(registrable_id("9abcdef") && registrable_id("Zabcdef"));
        // Labels are cut to their limits, on character boundaries.
        assert_eq!(
            cut_chars("é".repeat(200), RK_HOSTNAME_MAX).chars().count(),
            128
        );
        assert_eq!(cut_chars("short".into(), RK_PLATFORM_MAX), "short");
    }

    /// Doc 46 S-04 (interim): an answer without an ID keeps nothing it could
    /// steer the requester with.
    #[test]
    fn anonymous_relay_answer_is_stripped() {
        let mut rr = RelayResponse {
            refuse_reason: "forged".into(),
            relay_server: "evil.example:41117".into(),
            qrd_candidates: vec![vec![1u8; 6].into()],
            qrd_candidate_secret: vec![2u8; 16].into(),
            socket_addr_v6: vec![3u8; 18].into(),
            uuid: "u-1".into(),
            version: "1.0.0".into(),
            ..Default::default()
        };
        strip_anonymous_relay_answer(&mut rr);
        assert!(rr.refuse_reason.is_empty());
        assert!(rr.relay_server.is_empty());
        assert!(rr.qrd_candidates.is_empty());
        assert!(rr.qrd_candidate_secret.is_empty());
        assert!(rr.socket_addr_v6.is_empty());
        // Doc 48 L-2: no key either.
        let mut rr2 = RelayResponse::default();
        rr2.set_pk(vec![9u8; 32].into());
        strip_anonymous_relay_answer(&mut rr2);
        assert!(rr2.union.is_none());
        // What the requester's relay leg still needs stays.
        assert_eq!(rr.uuid, "u-1");
        assert_eq!(rr.version, "1.0.0");
    }

    /// Doc 48 H-1 / L-1: a full device table refuses new IDs but not known
    /// ones, and a device reloaded from the database is online again as soon
    /// as its RegisterPk is accepted.
    #[hbb_common::tokio::test]
    async fn device_cap_and_reloaded_entries() {
        use register_pk_response::Result::*;
        let (_d, mut rs) = test_server().await;
        let mut u = udp().await;
        let (id, uuid, pk) = ("310000201", b"uuid-cap".as_slice(), [5u8; 32]);
        assert_eq!(register(&mut rs, &mut u, id, uuid, &pk).await, Some(OK));
        assert_eq!(rs.pm.rows(), 1);
        // Out of memory (eviction, a restart): reloaded as a placeholder.
        assert_eq!(rs.pm.evict_idle(Duration::ZERO).await, 1);
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, uuid, &pk).await, Some(OK));
        let p = rs.pm.get_in_memory(id).await.unwrap();
        assert_ne!(p.read().await.socket_addr.port(), 0);
        assert!(p.read().await.last_reg_time.elapsed() < Duration::from_secs(5));
        // Full: a new ID is refused, the known one is not.
        rs.pm.set_rows_for_test(peer_rows_max() as i64);
        assert_eq!(
            register(&mut rs, &mut u, "310000202", uuid, &pk).await,
            Some(TOO_FREQUENT)
        );
        assert!(rs.pm.db.get_peer("310000202").await.unwrap().is_none());
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, uuid, &pk).await, Some(OK));
        // A recount (as the hourly purge does) lifts it.
        assert_eq!(rs.pm.recount().await.unwrap(), 1);
        assert_eq!(
            register(&mut rs, &mut u, "310000202", uuid, &pk).await,
            Some(OK)
        );
        assert_eq!(rs.pm.rows(), 2);
    }

    /// Doc 49 R-7: an ID stored by an older server that the rule refuses
    /// still registers (and keeps its ID); the same shape, new, does not.
    #[hbb_common::tokio::test]
    async fn legacy_ids_keep_registering() {
        use register_pk_response::Result::*;
        let (_d, mut rs) = test_server().await;
        let old = "_old.id1";
        rs.pm
            .db
            .insert_peer(old, b"uuid-old", &[6u8; 32], "{}")
            .await
            .unwrap();
        let legacy = rs.pm.load_legacy_ids().await.unwrap();
        assert!(legacy.contains(old));
        rs.pm = rs.pm.clone().with_legacy_ids(legacy);
        let mut u = udp().await;
        assert_eq!(
            register(&mut rs, &mut u, old, b"uuid-old", &[6u8; 32]).await,
            Some(OK)
        );
        assert_eq!(
            register(&mut rs, &mut u, "_new.id1", b"uuid-new", &[7u8; 32]).await,
            Some(UUID_MISMATCH)
        );
        assert!(rs.pm.db.get_peer("_new.id1").await.unwrap().is_none());
    }

    #[hbb_common::tokio::test]
    async fn register_pk_replacement_rules() {
        use register_pk_response::Result::*;
        let (_d, mut rs) = test_server().await;
        let mut u = udp().await;
        let id = "310000001";
        let (u1, u2) = (b"uuid-one".as_slice(), b"uuid-two".as_slice());
        let (p1, p2, p3) = ([1u8; 32], [2u8; 32], [3u8; 32]);

        // New id: accepted and stored.
        assert_eq!(register(&mut rs, &mut u, id, u1, &p1).await, Some(OK));
        assert_eq!(pk_now(&rs, id).await, (p1.to_vec(), p1.to_vec()));

        // Same uuid from the same IP: the pk may change (reinstall keeps the
        // uuid). The new key does not inherit the account binding;
        // the bind sequence is forgotten and alarm 2005 is recorded.
        let g = rs.pm.db.insert_user("rk-owner", "x", false).await.unwrap();
        rs.pm.db.set_peer_user(id, Some(&g)).await.unwrap();
        set_bind_seq(&rs, id, 7).await;
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, u1, &p2).await, Some(OK));
        assert_eq!(pk_now(&rs, id).await, (p2.to_vec(), p2.to_vec()));
        assert_eq!(rs.pm.db.get_peer(id).await.unwrap().unwrap().user, None);
        assert_eq!(bind_seq(&rs, id).await, None);
        assert_eq!(key_alarms(&rs, id).await, 1);
        // Bound again: re-registering the same key (an address change below
        // included) leaves the binding alone.
        rs.pm.db.set_peer_user(id, Some(&g)).await.unwrap();
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, u1, &p2).await, Some(OK));
        assert_eq!(
            rs.pm.db.get_peer(id).await.unwrap().unwrap().user,
            Some(g.clone())
        );

        // Another uuid: refused whatever the pk, nothing changes.
        for pk in [&p2, &p3] {
            reset_rate(&rs, id).await;
            assert_eq!(
                register(&mut rs, &mut u, id, u2, pk).await,
                Some(UUID_MISMATCH)
            );
            assert_eq!(pk_now(&rs, id).await, (p2.to_vec(), p2.to_vec()));
        }

        // Same uuid, another IP and another pk: refused.
        let peer = rs.pm.get_in_memory(id).await.unwrap();
        peer.write().await.info.ip = "203.0.113.9".to_owned();
        reset_rate(&rs, id).await;
        assert_eq!(
            register(&mut rs, &mut u, id, u1, &p3).await,
            Some(UUID_MISMATCH)
        );
        assert_eq!(pk_now(&rs, id).await, (p2.to_vec(), p2.to_vec()));
        assert_eq!(peer.read().await.info.ip, "203.0.113.9");

        // Same uuid and pk from another IP: an address change, accepted.
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, u1, &p2).await, Some(OK));
        assert_eq!(peer.read().await.info.ip, "127.0.0.1");
        assert_eq!(pk_now(&rs, id).await, (p2.to_vec(), p2.to_vec()));
        assert_eq!(
            rs.pm.db.get_peer(id).await.unwrap().unwrap().user,
            Some(g.clone())
        );
        assert_eq!(key_alarms(&rs, id).await, 1);

        // Missing uuid or pk: ignored, no answer.
        reset_rate(&rs, id).await;
        assert_eq!(register(&mut rs, &mut u, id, b"", &p3).await, None);
        assert_eq!(register(&mut rs, &mut u, id, u1, b"").await, None);
        assert_eq!(pk_now(&rs, id).await, (p2.to_vec(), p2.to_vec()));

        // Ids shorter than 6 characters are refused and not created.
        assert_eq!(
            register(&mut rs, &mut u, "12345", u1, &p1).await,
            Some(UUID_MISMATCH)
        );
        assert!(rs.pm.db.get_peer("12345").await.unwrap().is_none());

        // More than three registrations within 6 s: too frequent.
        reset_rate(&rs, id).await;
        for _ in 0..3 {
            assert_eq!(register(&mut rs, &mut u, id, u1, &p2).await, Some(OK));
        }
        assert_eq!(
            register(&mut rs, &mut u, id, u1, &p2).await,
            Some(TOO_FREQUENT)
        );

        // After a restart the stored uuid still decides.
        let mut rs2 = server_on(rs.pm.db.clone());
        assert_eq!(
            register(&mut rs2, &mut u, id, u2, &p3).await,
            Some(UUID_MISMATCH)
        );
        assert_eq!(
            rs2.pm.db.get_peer(id).await.unwrap().unwrap().pk,
            p2.to_vec()
        );
        assert_eq!(register(&mut rs2, &mut u, id, u1, &p3).await, Some(OK));
        assert_eq!(pk_now(&rs2, id).await, (p3.to_vec(), p3.to_vec()));
        // The key loaded from the database counts as the old key.
        assert_eq!(rs2.pm.db.get_peer(id).await.unwrap().unwrap().user, None);
        assert_eq!(key_alarms(&rs2, id).await, 2);
        // An unbound device changing its key raises nothing.
        reset_rate(&rs2, id).await;
        assert_eq!(register(&mut rs2, &mut u, id, u1, &p1).await, Some(OK));
        assert_eq!(key_alarms(&rs2, id).await, 2);
    }

    async fn set_bind_seq(rs: &RendezvousServer, id: &str, seq: i64) {
        use std::ops::DerefMut;
        let id = id.to_owned();
        rs.pm
            .db
            .with_conn(|mut c| async move {
                sqlx::query(
                    "insert or replace into qrd_update_status(device_id, bind_seq) values(?,?)",
                )
                .bind(&id)
                .bind(seq)
                .execute(c.deref_mut())
                .await?;
                Ok(())
            })
            .await
            .unwrap();
    }

    async fn bind_seq(rs: &RendezvousServer, id: &str) -> Option<i64> {
        use sqlx::Row;
        use std::ops::DerefMut;
        let id = id.to_owned();
        rs.pm
            .db
            .with_conn(|mut c| async move {
                Ok(
                    sqlx::query("select bind_seq from qrd_update_status where device_id=?")
                        .bind(&id)
                        .fetch_optional(c.deref_mut())
                        .await?
                        .and_then(|r| r.try_get::<Option<i64>, _>(0).ok().flatten()),
                )
            })
            .await
            .unwrap()
    }

    async fn key_alarms(rs: &RendezvousServer, id: &str) -> i64 {
        use sqlx::Row;
        use std::ops::DerefMut;
        let id = id.to_owned();
        rs.pm
            .db
            .with_conn(|mut c| async move {
                Ok(
                    sqlx::query("select count(*) from audit_alarm where device_id=? and typ=2005")
                        .bind(&id)
                        .fetch_one(c.deref_mut())
                        .await?
                        .try_get::<i64, _>(0)?,
                )
            })
            .await
            .unwrap()
    }

    fn proof(rdv: &str, target: &str) -> String {
        let nonce: String = sodiumoxide::randombytes::randombytes(16)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::rdvproof::make(rdv, target, crate::common::now() as i64, &nonce)
    }

    /// Doc 29 (29b B5): one credential gets at most 60 grants a minute.
    #[hbb_common::tokio::test]
    async fn same_account_grants_are_rate_limited_per_credential() {
        use crate::database::TokenKind;
        let (_d, rs) = test_server().await;
        let db = rs.pm.db.clone();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let g = db.insert_user("sa-rate", "x", false).await.unwrap();
        db.insert_token("sa-rate-rdv", TokenKind::Rdv, "sa-rate", &g, "d", &exp)
            .await
            .unwrap();
        for id in ["330000001", "330000002"] {
            db.insert_peer(id, b"u", &[3u8; 32], "{}").await.unwrap();
            db.set_peer_user(id, Some(g.as_slice())).await.unwrap();
        }
        let grant = || {
            let rs = &rs;
            async move {
                let proof = proof2("sa-rate-rdv", "330000002", "330000001");
                // Not a test of how fast 60 requests are.
                crate::ratelimit::SAME_ACCOUNT_GRANTS
                    .hold(&crate::rdvproof::credential_key(&proof));
                rs.same_account_with(
                    &proof,
                    "330000001",
                    "198.51.100.200".parse().unwrap(),
                    false,
                )
                .await
                .granted
            }
        };
        for n in 0..60 {
            assert!(grant().await, "grant {n}");
        }
        assert!(!grant().await, "61st within the minute");
    }

    /// Only one-time proofs here: raw tokens depend on `QRD_RDV_RAW`, which
    /// api_tests changes under its own lock.
    #[hbb_common::tokio::test]
    async fn same_account_rules() {
        use crate::database::TokenKind;
        let (_d, rs) = test_server().await;
        let db = rs.pm.db.clone();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let user = |name: &'static str| {
            let db = db.clone();
            let exp = exp.clone();
            async move {
                let g = db.insert_user(name, "x", false).await.unwrap();
                let (api, rdv) = (format!("sa-api-{name}"), format!("sa-rdv-{name}"));
                db.insert_token(&api, TokenKind::Api, name, &g, "d", &exp)
                    .await
                    .unwrap();
                db.insert_token(&rdv, TokenKind::Rdv, name, &g, "d", &exp)
                    .await
                    .unwrap();
                (g, api, rdv)
            }
        };
        let (ga, api_a, rdv_a) = user("sa-alice").await;
        let (gb, _, _) = user("sa-bob").await;
        for (id, owner) in [
            ("320000001", Some(&ga)),
            ("320000002", Some(&ga)),
            ("320000003", Some(&gb)),
            ("320000004", None),
        ] {
            db.insert_peer(id, b"u", &[0u8; 32], "{}").await.unwrap();
            db.set_peer_user(id, owner.map(|g| g.as_slice()))
                .await
                .unwrap();
        }

        // A proof for an own device: yes, once.
        let p = proof(&rdv_a, "320000001");
        assert!(rs.same_account(&p, "320000001").await);
        assert!(!rs.same_account(&p, "320000001").await, "replayed proof");
        // Bound to its target: not for another own device.
        assert!(
            !rs.same_account(&proof(&rdv_a, "320000001"), "320000002")
                .await
        );
        assert!(
            rs.same_account(&proof(&rdv_a, "320000002"), "320000002")
                .await
        );
        // Another account's device, an unbound device, an unknown device: no.
        assert!(
            !rs.same_account(&proof(&rdv_a, "320000003"), "320000003")
                .await
        );
        assert!(
            !rs.same_account(&proof(&rdv_a, "320000004"), "320000004")
                .await
        );
        assert!(
            !rs.same_account(&proof(&rdv_a, "320000099"), "320000099")
                .await
        );
        // No credential, a malformed proof, a proof made from the api token,
        // a proof from an unknown token: no.
        assert!(!rs.same_account("", "320000001").await);
        assert!(!rs.same_account("p1:zz", "320000001").await);
        assert!(
            !rs.same_account(&proof(&api_a, "320000001"), "320000001")
                .await
        );
        assert!(
            !rs.same_account(&proof("no-such-token", "320000001"), "320000001")
                .await
        );
        // A p1 grant names no requester (the target cannot ask for a
        // device signature); a p2 proof from a keyed device of the account
        // passes its id and registered key on.
        let sa = rs
            .same_account_with(&proof(&rdv_a, "320000002"), "320000002", ip(), true)
            .await;
        assert!(sa.granted && sa.requester_id.is_empty() && sa.requester_pk.is_empty());
        // With QRD_RDV_P1=N (the default) a p1 proof grants nothing.
        let sa = rs
            .same_account_with(&proof(&rdv_a, "320000002"), "320000002", ip(), false)
            .await;
        assert!(!sa.granted);
        let key = [7u8; 32];
        db.insert_peer("320000005", b"u", &key, "{}").await.unwrap();
        db.set_peer_user("320000005", Some(ga.as_slice()))
            .await
            .unwrap();
        let sa = rs
            .same_account_with(
                &proof2(&rdv_a, "320000005", "320000002"),
                "320000002",
                ip(),
                true,
            )
            .await;
        assert_eq!(
            sa,
            SameAccount {
                granted: true,
                requester_id: "320000005".to_owned(),
                requester_pk: key.to_vec(),
                limited: false,
            }
        );
        // p2 replay, wrong target, requester of another account / unbound /
        // unknown / without a key: no.
        let p = proof2(&rdv_a, "320000005", "320000001");
        assert!(
            rs.same_account_with(&p, "320000001", ip(), true)
                .await
                .granted
        );
        assert!(
            !rs.same_account_with(&p, "320000001", ip(), true)
                .await
                .granted,
            "replayed p2"
        );
        assert!(
            !rs.same_account(&proof2(&rdv_a, "320000005", "320000001"), "320000002")
                .await
        );
        for from in ["320000003", "320000004", "320000099"] {
            assert!(
                !rs.same_account(&proof2(&rdv_a, from, "320000001"), "320000001")
                    .await,
                "requester {from}"
            );
        }
        db.insert_peer("320000006", b"u", &[], "{}").await.unwrap();
        db.set_peer_user("320000006", Some(ga.as_slice()))
            .await
            .unwrap();
        assert!(
            !rs.same_account(&proof2(&rdv_a, "320000006", "320000001"), "320000001")
                .await
        );
        // A p2 proof edited to name another device no longer verifies.
        let p = proof2(&rdv_a, "320000005", "320000001").replace(":320000005:", ":320000002:");
        assert!(!rs.same_account(&p, "320000001").await);

        // A disabled account loses it.
        db.set_user_status("sa-alice", 0).await.unwrap();
        assert!(
            !rs.same_account(&proof(&rdv_a, "320000001"), "320000001")
                .await
        );
        assert!(
            !rs.same_account(&proof2(&rdv_a, "320000005", "320000001"), "320000001")
                .await
        );
    }

    fn proof2(rdv: &str, from: &str, target: &str) -> String {
        let nonce: String = sodiumoxide::randombytes::randombytes(16)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::rdvproof::make2(rdv, from, target, crate::common::now() as i64, &nonce)
    }

    /// A key change whose unbinding cannot be written is refused as a whole:
    /// the old key and the binding stay, in memory and in the database.
    #[hbb_common::tokio::test]
    async fn key_change_is_refused_when_the_unbind_fails() {
        use register_pk_response::Result::*;
        let (_d, mut rs) = test_server().await;
        let mut u = udp().await;
        let id = "310000101";
        let (p1, p2) = ([1u8; 32], [2u8; 32]);
        assert_eq!(
            register(&mut rs, &mut u, id, b"uuid-k", &p1).await,
            Some(OK)
        );
        let g = rs.pm.db.insert_user("rk-fail", "x", false).await.unwrap();
        rs.pm.db.set_peer_user(id, Some(&g)).await.unwrap();
        // The unbinding's second statement now fails inside the transaction.
        rs.pm
            .db
            .with_conn(|mut c| async move {
                sqlx::query("drop table qrd_update_status")
                    .execute(std::ops::DerefMut::deref_mut(&mut c))
                    .await?;
                Ok(())
            })
            .await
            .unwrap();
        reset_rate(&rs, id).await;
        assert_eq!(
            register(&mut rs, &mut u, id, b"uuid-k", &p2).await,
            Some(SERVER_ERROR)
        );
        assert_eq!(pk_now(&rs, id).await, (p1.to_vec(), p1.to_vec()));
        assert_eq!(
            rs.pm.db.get_peer(id).await.unwrap().unwrap().user,
            Some(g.clone())
        );
        // Re-registering the unchanged key still works (no unbinding needed).
        reset_rate(&rs, id).await;
        assert_eq!(
            register(&mut rs, &mut u, id, b"uuid-k", &p1).await,
            Some(OK)
        );
    }

    #[test]
    fn punch_request_log_is_bounded() {
        let e = |tm: Instant, n: usize| PunchReqEntry {
            tm,
            from_ip: format!("198.51.100.{}", n % 250),
            to_ip: String::new(),
            to_id: n.to_string(),
        };
        let mut log = std::collections::VecDeque::new();
        // A day-old entry goes with the next push.
        if let Some(old) = Instant::now().checked_sub(PUNCH_REQS_MAX_AGE + Duration::from_secs(5)) {
            push_punch_req(&mut log, e(old, 0));
            push_punch_req(&mut log, e(Instant::now(), 1));
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].to_id, "1");
        }
        for n in 0..PUNCH_REQS_MAX + 5 {
            push_punch_req(&mut log, e(Instant::now(), n + 10));
        }
        assert_eq!(log.len(), PUNCH_REQS_MAX);
        assert_eq!(log.back().unwrap().to_id, (PUNCH_REQS_MAX + 14).to_string());
    }

    /// Doc 29 (29b A1): a signalling connection announcing a frame above
    /// SIGNAL_MAX_FRAME is closed at the header, before the body is buffered;
    /// an ordinary frame is still served.
    #[hbb_common::tokio::test]
    async fn oversized_signalling_frame_closes_the_connection() {
        use hbb_common::tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpStream},
        };
        let (_dir, rs) = test_server().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        // The async block hands back the spawned task on purpose: the test
        // awaits it after writing.
        #[allow(clippy::async_yields_async)]
        let serve = |rs: RendezvousServer| {
            let l = &l;
            async move {
                let (s, addr) = l.accept().await.unwrap();
                let mut rs = rs;
                hbb_common::tokio::spawn(async move {
                    rs.handle_listener_inner(s, addr, "", false).await.ok();
                })
            }
        };
        // 1 MiB announced (4-byte header: length << 2 | 3).
        let mut c = TcpStream::connect(a).await.unwrap();
        let task = serve(rs.clone()).await;
        let n: u32 = (1 << 20) << 2 | 3;
        c.write_all(&n.to_le_bytes()).await.unwrap();
        c.write_all(&[0u8; 1024]).await.ok();
        let mut buf = [0u8; 16];
        let r = timeout(5_000, c.read(&mut buf))
            .await
            .expect("closed at once");
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        timeout(5_000, task).await.unwrap().unwrap();
        // The boundary itself, on the codec the listener uses.
        use hbb_common::tokio_util::codec::{Decoder, Encoder};
        let frame = |n: usize| {
            let mut enc = BytesCodec::new();
            let mut b = BytesMut::new();
            enc.encode(Bytes::from(vec![7u8; n]), &mut b).unwrap();
            b
        };
        let mut codec = BytesCodec::new();
        codec.set_max_packet_length(crate::conngate::SIGNAL_MAX_FRAME);
        let mut b = frame(crate::conngate::SIGNAL_MAX_FRAME);
        assert_eq!(
            codec.decode(&mut b).unwrap().map(|f| f.len()),
            Some(crate::conngate::SIGNAL_MAX_FRAME)
        );
        let mut b = frame(crate::conngate::SIGNAL_MAX_FRAME + 1);
        assert!(codec.decode(&mut b).is_err());
    }

    /// Doc 43 S-B01: only an answer naming the device the requester asked for
    /// reaches it. SC-03: a wrong key is answered, then the connection closes.
    #[hbb_common::tokio::test]
    async fn only_the_requested_device_can_answer() {
        use hbb_common::tokio::net::{TcpListener, TcpStream};
        let (_dir, mut rs) = test_server().await;
        let mut u = udp().await;
        let (target, other) = ("330000021", "330000022");
        for (id, uuid) in [(target, b"uuid-1"), (other, b"uuid-2")] {
            assert_eq!(
                register(&mut rs, &mut u, id, uuid, &[5u8; 32]).await,
                Some(register_pk_response::Result::OK)
            );
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let base = rs.clone();
        let connect = |key: &'static str| {
            let (l, rs) = (&l, base.clone());
            async move {
                let c = TcpStream::connect(a).await.unwrap();
                let me = c.local_addr().unwrap();
                let (s, addr) = l.accept().await.unwrap();
                let mut rs = rs;
                hbb_common::tokio::spawn(async move {
                    rs.handle_listener_inner(s, addr, key, false).await.ok();
                });
                (FramedStream::from(c, me), me)
            }
        };
        let ask = |key: &str| {
            let mut m = RendezvousMessage::new();
            m.set_punch_hole_request(PunchHoleRequest {
                id: target.to_owned(),
                licence_key: key.to_owned(),
                ..Default::default()
            });
            m
        };
        let response = |b: BytesMut| match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
            Some(rendezvous_message::Union::PunchHoleResponse(r)) => r,
            o => panic!("unexpected {o:?}"),
        };

        let (mut c, me) = connect("").await;
        c.send(&ask("")).await.unwrap();
        for _ in 0..50 {
            if rs.tcp_punch.lock().await.contains_key(&me) {
                break;
            }
            hbb_common::sleep(0.02).await;
        }
        let from: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        let sock: Bytes = AddrMangle::encode(me).into();
        let sent = |id: &str| {
            let mut m = RendezvousMessage::new();
            m.set_punch_hole_sent(PunchHoleSent {
                socket_addr: sock.clone(),
                id: id.to_owned(),
                relay_server: format!("from-{id}"),
                ..Default::default()
            });
            m.write_to_bytes().unwrap()
        };
        let local = {
            let mut m = RendezvousMessage::new();
            m.set_local_addr(LocalAddr {
                socket_addr: sock.clone(),
                id: other.to_owned(),
                ..Default::default()
            });
            m.write_to_bytes().unwrap()
        };
        // A relay answer without an ID fits a relay request, not this one.
        let relay = {
            let mut m = RendezvousMessage::new();
            m.set_relay_response(RelayResponse {
                socket_addr: sock.clone(),
                ..Default::default()
            });
            m.write_to_bytes().unwrap()
        };
        // Another device: over TCP in every form, and over UDP from its own
        // registered address. The requester keeps waiting.
        for b in [sent(other), sent(""), local, relay] {
            rs.handle_tcp(&b, &mut None, from, "", false).await;
        }
        let b = BytesMut::from(&sent(other)[..]);
        UDP_PUNCH.store(true, Ordering::SeqCst);
        rs.handle_udp(&b, u.addr, &mut u.server, "").await.unwrap();
        assert!(c.next_timeout(300).await.is_none());
        // The device asked for.
        rs.handle_tcp(&sent(target), &mut None, from, "", false)
            .await;
        let r = response(c.next_timeout(3000).await.unwrap().unwrap());
        assert_eq!(r.relay_server, format!("from-{target}"));

        let (mut c, _) = connect("KEY").await;
        c.send(&ask("OTHER")).await.unwrap();
        let r = response(c.next_timeout(3000).await.unwrap().unwrap());
        assert_eq!(
            r.failure.enum_value_or_default(),
            punch_hole_response::Failure::LICENSE_MISMATCH
        );
        let end = timeout(3000, c.next()).await.expect("closed");
        assert!(!matches!(end, Some(Ok(_))));
    }

    /// A controller on a connection of its own, as `handle_listener` serves it.
    struct Asker {
        c: FramedStream,
        me: SocketAddr,
    }

    impl Asker {
        async fn new(rs: &RendezvousServer) -> Self {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let me = c.local_addr().unwrap();
            let (s, addr) = l.accept().await.unwrap();
            let mut rs = rs.clone();
            hbb_common::tokio::spawn(async move {
                rs.handle_listener_inner(s, addr, "", false).await.ok();
            });
            Asker {
                c: FramedStream::from(c, me),
                me,
            }
        }

        async fn ask(&mut self, id: &str) {
            let mut m = RendezvousMessage::new();
            m.set_punch_hole_request(PunchHoleRequest {
                id: id.to_owned(),
                ..Default::default()
            });
            self.c.send(&m).await.unwrap();
        }

        async fn ask_relay(&mut self, id: &str) {
            let mut m = RendezvousMessage::new();
            m.set_request_relay(RequestRelay {
                id: id.to_owned(),
                relay_server: "rd.example.com:41117".to_owned(),
                ..Default::default()
            });
            self.c.send(&m).await.unwrap();
        }

        /// What arrives within `ms`, and after how long.
        async fn answer(&mut self, ms: u64) -> Option<(PunchHoleResponse, Duration)> {
            let t = Instant::now();
            let b = self.c.next_timeout(ms).await?.ok()?;
            match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
                Some(rendezvous_message::Union::PunchHoleResponse(r)) => Some((r, t.elapsed())),
                o => panic!("unexpected {o:?}"),
            }
        }
    }

    /// A server whose messages to devices go nowhere, with a short time for an answer, and the
    /// devices `ids` registered just now.
    async fn silent_server(
        ids: &[&str],
        wait_ms: u64,
    ) -> (tempfile::TempDir, RendezvousServer, Receiver) {
        let (d, mut rs) = test_server().await;
        let (tx, rx) = mpsc::unbounded_channel::<Data>();
        rs.tx = tx;
        rs.no_answer = Duration::from_millis(wait_ms);
        for (i, id) in ids.iter().enumerate() {
            // Not by messages: all tests share the budget of 127.0.0.1.
            let n = i as u8 + 1;
            rs.pm
                .db
                .insert_peer(id, &[n; 8], &[n; 32], "{}")
                .await
                .unwrap();
            let p = rs.pm.get(id).await.unwrap();
            let mut p = p.write().await;
            p.socket_addr = SocketAddr::from(([127, 0, 0, 1], 9));
            p.last_reg_time = Instant::now();
        }
        (d, rs, rx)
    }

    async fn registers_again(rs: &RendezvousServer, id: &str) {
        let p = rs.pm.get_in_memory(id).await.unwrap();
        p.write().await.last_reg_time = Instant::now();
    }

    fn sent_by(id: &str, to: SocketAddr) -> Vec<u8> {
        let mut m = RendezvousMessage::new();
        m.set_punch_hole_sent(PunchHoleSent {
            socket_addr: AddrMangle::encode(to).into(),
            id: id.to_owned(),
            relay_server: "from-device".to_owned(),
            ..Default::default()
        });
        m.write_to_bytes().unwrap()
    }

    /// Doc 70 §3: a silent device is answered for once, on time, and by the text that fits;
    /// asking again does not start over, asking for another device does.
    #[hbb_common::tokio::test]
    async fn a_silent_device_is_answered_for() {
        use crate::noanswer::{is_silent, BUSY, SILENT};
        use punch_hole_response::Failure::OFFLINE;
        let (one, two) = ("330000081", "330000082");
        let (_d, rs, mut rx) = silent_server(&[one, two], 1000).await;
        let last_reg = |id: &'static str| {
            let rs = rs.clone();
            async move {
                let p = rs.pm.get_in_memory(id).await.unwrap();
                let t = p.read().await.last_reg_time;
                t
            }
        };

        // Asked twice; the second time does not count.
        let mut a = Asker::new(&rs).await;
        a.ask(one).await;
        hbb_common::sleep(0.6).await;
        a.ask(one).await;
        let (r, t) = a.answer(3000).await.expect("an answer");
        assert_eq!(r.other_failure, SILENT);
        assert_eq!(r.failure, OFFLINE.into());
        assert!(t < Duration::from_millis(800), "{t:?}");
        assert!(rx.try_recv().is_ok() && rx.try_recv().is_ok(), "forwarded");
        assert!(a.answer(1300).await.is_none(), "once");
        assert!(is_silent(one, last_reg(one).await));
        // It is back: online again at once.
        registers_again(&rs, one).await;
        assert!(!is_silent(one, last_reg(one).await));

        // Alive, but no answer.
        let mut a = Asker::new(&rs).await;
        a.ask(one).await;
        hbb_common::sleep(0.3).await;
        registers_again(&rs, one).await;
        let (r, _) = a.answer(3000).await.unwrap();
        assert_eq!(
            (r.other_failure.as_str(), r.failure),
            (BUSY, OFFLINE.into())
        );
        assert!(!is_silent(one, last_reg(one).await));

        // Another device on the same connection: its own time.
        let mut a = Asker::new(&rs).await;
        a.ask(one).await;
        hbb_common::sleep(0.6).await;
        a.ask(two).await;
        let (r, t) = a.answer(3000).await.unwrap();
        assert_eq!(r.other_failure, SILENT);
        assert!(t > Duration::from_millis(800), "{t:?}");
        assert!(is_silent(two, last_reg(two).await));
        assert!(!is_silent(one, last_reg(one).await), "nobody waited for it");
        assert!(rs.tcp_punch.lock().await.is_empty());
    }

    /// Doc 70 §3: no word from the server after the device's own answer, for a relay request, to
    /// a browser session, on a closed connection, or when turned off.
    #[hbb_common::tokio::test]
    async fn nothing_is_said_when_somebody_else_answers() {
        let id = "330000083";
        let (_d, mut rs, _rx) = silent_server(&[id], 1000).await;
        // The device just makes it.
        let mut a = Asker::new(&rs).await;
        a.ask(id).await;
        hbb_common::sleep(0.8).await;
        rs.handle_tcp(&sent_by(id, a.me), &mut None, a.me, "", false)
            .await;
        let (r, _) = a.answer(1000).await.unwrap();
        assert_eq!(
            (r.other_failure.as_str(), r.relay_server.as_str()),
            ("", "from-device")
        );
        assert!(a.answer(700).await.is_none(), "not a second one");

        // A relay instead: the controller is not to be told anything.
        let mut a = Asker::new(&rs).await;
        a.ask(id).await;
        hbb_common::sleep(0.3).await;
        a.ask_relay(id).await;
        assert!(a.answer(1500).await.is_none(), "relay");
        assert!(rs.tcp_punch.lock().await.contains_key(&a.me), "still waits");

        // A browser session waits by itself.
        let web = WebMatch {
            rs: rs.clone(),
            key: String::new(),
        };
        let wait = Duration::from_millis(1300);
        let r = web
            .call(id, "r", "198.51.100.8".parse().unwrap(), vec![], wait)
            .await;
        assert_eq!(r.err(), Some(WebMatchError::Timeout));

        // Gone before its time; the timer goes with it.
        let mut a = Asker::new(&rs).await;
        a.ask(id).await;
        hbb_common::sleep(0.2).await;
        let me = a.me;
        drop(a);
        hbb_common::sleep(0.3).await;
        assert!(!rs.tcp_punch.lock().await.contains_key(&me));

        rs.no_answer = Duration::ZERO;
        let mut a = Asker::new(&rs).await;
        a.ask(id).await;
        assert!(a.answer(1300).await.is_none(), "turned off");
    }

    /// Doc 70 §3: the timer of one connection does not answer the next one from the same address.
    #[hbb_common::tokio::test]
    async fn an_old_question_does_not_end_a_new_one() {
        let id = "330000084";
        let (_d, rs, _rx) = silent_server(&[id], 60_000).await;
        let at: SocketAddr = "198.51.100.30:5000".parse().unwrap();
        let wait = || async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (s, _) = l.accept().await.unwrap();
            let (sink, _) = Framed::new(s, BytesCodec::new()).split();
            rs.await_answer(at, &mut Some(Sink::TcpStream(sink)), id, false)
                .await;
            rs.time_answer(at, id, Instant::now()).await;
            let m = rs.tcp_punch.lock().await;
            (c, m[&at].asked.as_ref().unwrap().serial)
        };
        let (_a, first) = wait().await;
        let (_b, second) = wait().await;
        assert_ne!(first, second);
        rs.answer_for_silent(at, first).await;
        assert!(rs.tcp_punch.lock().await.contains_key(&at));
        rs.answer_for_silent(at, second).await;
        assert!(!rs.tcp_punch.lock().await.contains_key(&at));
        rs.answer_for_silent(at, second).await; // nobody there
    }

    /// Doc 70 §3: whom the server refuses hears so at once and leaves no trace of a silent device.
    #[hbb_common::tokio::test]
    async fn refused_requests_are_not_timed() {
        let id = "330000085";
        let (_d, rs, _rx) = silent_server(&[id], 1000).await;
        let gone = Instant::now() - Duration::from_secs(60);
        rs.pm
            .get_in_memory(id)
            .await
            .unwrap()
            .write()
            .await
            .last_reg_time = gone;
        let mut a = Asker::new(&rs).await;
        a.ask(id).await;
        let (r, t) = a.answer(3000).await.unwrap();
        assert_eq!(
            r.failure.enum_value_or_default(),
            punch_hole_response::Failure::OFFLINE
        );
        assert!(t < Duration::from_millis(700) && r.other_failure.is_empty());
        assert!(a.answer(1300).await.is_none());
        assert!(!crate::noanswer::is_silent(id, gone));
    }

    /// Doc 66 §4: a limited source or device gets a plain refusal for holes, relays and browser
    /// sessions, before, while and after; others are not touched.
    #[hbb_common::tokio::test]
    async fn temporary_limits_refuse_connections() {
        use crate::templimit::{self as limit, Target};
        let _t = limit::TEST.lock().await;
        let (_d, mut rs) = test_server().await;
        let db = rs.pm.db.clone();
        let mut u = udp().await;
        let (one, two) = ("330000071", "330000072");
        for (id, k) in [(one, 7u8), (two, 8u8)] {
            assert_eq!(
                register(&mut rs, &mut u, id, &[k; 8], &[k; 32]).await,
                Some(register_pk_response::Result::OK)
            );
        }
        // Where `one` is registered: nobody else in these tests has this address.
        let home: SocketAddr = "192.0.2.230:7000".parse().unwrap();
        rs.pm
            .get_in_memory(one)
            .await
            .unwrap()
            .write()
            .await
            .socket_addr = home;
        let near: SocketAddr = "[::ffff:192.0.2.240]:5000".parse().unwrap();
        let far: SocketAddr = "198.51.100.77:5000".parse().unwrap();
        async fn refused(rs: &mut RendezvousServer, from: SocketAddr, to: &str, tok: &str) -> bool {
            let ph = PunchHoleRequest {
                id: to.to_owned(),
                account_token: tok.to_owned(),
                ..Default::default()
            };
            let (m, _) = rs
                .handle_punch_hole_request(from, ph, "", false)
                .await
                .unwrap();
            m.punch_hole_response().other_failure == limit::REFUSED
        }
        let now = crate::qrd::now_secs();
        let net = Target::Source(limit::parse_source("192.0.2.224/27").unwrap());
        let dev = Target::Device(one.to_owned());

        assert!(!refused(&mut rs, near, two, "").await, "before");
        limit::set(&db, &net, "r", "b", now, now + 60)
            .await
            .unwrap();
        assert!(refused(&mut rs, near, two, "").await);
        assert!(!refused(&mut rs, far, two, "").await);
        let web = WebMatch {
            rs: rs.clone(),
            key: String::new(),
        };
        let wait = Duration::from_millis(50);
        let r = web.call(two, "r", near.ip(), vec![], wait).await;
        assert_eq!(r.err(), Some(WebMatchError::Refused));
        // Its time is up: over without anything having cleaned up.
        limit::set(&db, &net, "r", "b", now, now - 1).await.unwrap();
        assert!(!refused(&mut rs, near, two, "").await, "run out");

        limit::set(&db, &dev, "r", "b", now, now + 60)
            .await
            .unwrap();
        assert!(refused(&mut rs, far, one, "").await, "to it");
        assert!(!refused(&mut rs, far, two, "").await, "between others");
        // Nobody is taken for it because of an address: not while it is online, nor after it
        // has gone and somebody else has the address.
        assert!(!refused(&mut rs, home, two, "").await, "same address");
        rs.pm
            .get_in_memory(one)
            .await
            .unwrap()
            .write()
            .await
            .last_reg_time = Instant::now() - Duration::from_secs(60);
        assert!(!refused(&mut rs, home, two, "").await, "it is offline");
        // Its own word counts when an account it belongs to vouches for it, also towards a
        // device of somebody else.
        let owner = db.insert_user("tl-owner", "x", false).await.unwrap();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        db.insert_token(
            "tl-rdv",
            crate::database::TokenKind::Rdv,
            "tl-owner",
            &owner,
            "d",
            &exp,
        )
        .await
        .unwrap();
        let p = |id: &str| proof2("tl-rdv", id, two);
        assert!(!refused(&mut rs, far, two, &p(one)).await, "not its device");
        db.set_peer_user(one, Some(&owner)).await.unwrap();
        assert!(refused(&mut rs, far, two, &p(one)).await);
        let forged = proof2("nobody", one, two);
        assert!(!refused(&mut rs, far, two, &forged).await, "a forged proof");
        assert!(
            !refused(&mut rs, home, two, &p(two)).await,
            "another device"
        );
        let sa = rs.same_account_of(&p(one), two, far.ip()).await;
        assert!(sa.limited && !sa.granted, "as a relay request sees it");
        let r = web.call(one, "r", far.ip(), vec![], wait).await;
        assert_eq!(r.err(), Some(WebMatchError::Refused));
        let r = web.call(two, "r", home.ip(), vec![], wait).await;
        assert_ne!(r.err(), Some(WebMatchError::Refused), "a browser there");
        // It still registers, and shows as online.
        assert!(register(&mut rs, &mut u, one, &[7; 8], &[7; 32])
            .await
            .is_some());

        // A relay request gets its refusal on the connection it came on.
        let id = limit::list(&db, now).await.unwrap().0[0]["id"]
            .as_i64()
            .unwrap();
        limit::end(&db, id, "b", now).await.unwrap();
        assert!(!refused(&mut rs, far, one, "").await, "lifted");
        limit::clear_for_test();
    }

    /// Doc 60: the NAT-test port tells the source address and serves nothing else.
    #[hbb_common::tokio::test]
    async fn nat_port_answers_only_the_nat_test() {
        let from: SocketAddr = "[::ffff:198.51.100.61]:40123".parse().unwrap();
        let mut m = RendezvousMessage::new();
        m.set_test_nat_request(TestNatRequest::default());
        let b = m.write_to_bytes().unwrap();
        let Some(rendezvous_message::Union::TestNatResponse(r)) =
            nat_port_answer(&b, from).await.and_then(|m| m.union)
        else {
            panic!("no answer");
        };
        assert_eq!(r.port, 40123);
        assert_eq!(
            AddrMangle::decode(&r.qrd_addr),
            "198.51.100.61:40123".parse().unwrap()
        );
        let mut m = RendezvousMessage::new();
        m.set_register_peer(RegisterPeer {
            id: "330000032".to_owned(),
            ..Default::default()
        });
        assert!(nat_port_answer(&m.write_to_bytes().unwrap(), from)
            .await
            .is_none());
        assert!(nat_port_answer(b"junk", from).await.is_none());
        let nowhere = SocketAddr::new(from.ip(), 0);
        assert!(nat_port_answer(&b, nowhere).await.is_none());
        for _ in 1..UDP_NAT_TEST_BUDGET {
            assert!(nat_port_answer(&b, from).await.is_some());
        }
        assert!(nat_port_answer(&b, from).await.is_none());
    }

    /// Doc 43 SC-05: a packet that cannot be answered is dropped, and SC-04: the
    /// NAT test budget counts an IPv6 /64 as one source.
    #[hbb_common::tokio::test]
    async fn udp_answers_and_budget() {
        let (_dir, mut rs) = test_server().await;
        let mut u = udp().await;
        let mut m = RendezvousMessage::new();
        m.set_register_peer(RegisterPeer {
            id: "330000031".to_owned(),
            ..Default::default()
        });
        let b = BytesMut::from(&m.write_to_bytes().unwrap()[..]);
        let zero: SocketAddr = "127.0.0.1:0".parse().unwrap();
        rs.handle_udp(&b, zero, &mut u.server, "").await.unwrap();
        for i in 0..UDP_NAT_TEST_BUDGET {
            let ip = format!("2001:db8:77:1::{:x}", i + 1).parse().unwrap();
            assert!(udp_nat_test_allowed(ip).await);
        }
        assert!(!udp_nat_test_allowed("2001:db8:77:1:9::".parse().unwrap()).await);
        assert!(udp_nat_test_allowed("2001:db8:77:2::1".parse().unwrap()).await);
    }

    /// Doc 46 S-06: a full table no longer turns every new source away; they
    /// share one budget instead, and tracked sources keep their own.
    #[test]
    fn nat_test_full_table_shares_an_overflow_budget() {
        let overflow = crate::ratelimit::RateLimiter::new(3, std::time::Duration::from_secs(60));
        let mut t = HashMap::new();
        assert!(nat_test_count(&mut t, "a".into(), 2, &overflow));
        assert!(nat_test_count(&mut t, "b".into(), 2, &overflow));
        // Full: new sources take from the shared bucket and are not tracked.
        for i in 0..3 {
            assert!(nat_test_count(&mut t, format!("new{i}"), 2, &overflow));
        }
        assert!(!nat_test_count(&mut t, "new9".into(), 2, &overflow));
        assert_eq!(t.len(), 2);
        // A tracked source still has its own budget.
        assert!(nat_test_count(&mut t, "a".into(), 2, &overflow));
    }

    /// Doc 43 SC-01: a WebSocket client is served, one that never ends its
    /// handshake header is dropped before it can hold much.
    #[hbb_common::tokio::test]
    async fn websocket_handshake_is_bounded() {
        use hbb_common::tokio::{
            io::AsyncWriteExt,
            net::{TcpListener, TcpStream},
        };
        let (_dir, rs) = test_server().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let serve = || {
            let (l, mut rs) = (&l, rs.clone());
            async move {
                let (s, addr) = l.accept().await.unwrap();
                hbb_common::tokio::spawn(async move {
                    rs.handle_listener_inner(s, addr, "", true).await.ok();
                });
            }
        };
        let c = TcpStream::connect(a).await.unwrap();
        serve().await;
        let (mut ws, _) = tokio_tungstenite::client_async("ws://localhost/", c)
            .await
            .unwrap();
        let mut m = RendezvousMessage::new();
        m.set_test_nat_request(Default::default());
        ws.send(tungstenite::Message::Binary(
            m.write_to_bytes().unwrap().into(),
        ))
        .await
        .unwrap();
        let got = timeout(3000, ws.next()).await.unwrap().unwrap().unwrap();
        assert!(got.is_binary());

        let mut c = TcpStream::connect(a).await.unwrap();
        serve().await;
        c.write_all(b"GET / HTTP/1.1\r\nX-Fill: ").await.unwrap();
        let chunk = [b'a'; 4096];
        let mut sent = 0usize;
        while sent < 64 << 20 && matches!(timeout(5000, c.write_all(&chunk)).await, Ok(Ok(()))) {
            sent += chunk.len();
        }
        assert!(sent < 64 << 20, "the header was read without end");
    }

    /// RequestRelay is forwarded with the requester fields the server
    /// derived (never the requester's own) and without the credential.
    #[hbb_common::tokio::test]
    async fn request_relay_requester_fields_come_from_the_server() {
        use crate::database::TokenKind;
        sodiumoxide::init().ok();
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = crate::database::Database::open(
            url.to_str().unwrap(),
            crate::database::OpenMode::Create,
        )
        .await
        .unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let mut rs = server_on(db.clone());
        rs.tx = tx;
        let (spk, ssk) = sign::gen_keypair();
        rs.inner = Arc::new(Inner {
            serial: 0,
            version: String::new(),
            software_url: String::new(),
            mask: None,
            local_ip: String::new(),
            sk: Some(ssk),
        });
        let mut u = udp().await;
        let target = "330000001";
        let requester = "330000002";
        assert_eq!(
            register(&mut rs, &mut u, target, b"uuid-t", &[5u8; 32]).await,
            Some(register_pk_response::Result::OK)
        );
        let key = [6u8; 32];
        db.insert_peer(requester, b"u", &key, "{}").await.unwrap();
        let g = db.insert_user("rr-owner", "x", false).await.unwrap();
        db.set_peer_user(target, Some(&g)).await.unwrap();
        db.set_peer_user(requester, Some(&g)).await.unwrap();
        let exp = (chrono::Utc::now() + chrono::Duration::days(1))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        db.insert_token("rr-rdv", TokenKind::Rdv, "rr-owner", &g, "d", &exp)
            .await
            .unwrap();

        let relay = |token: String| {
            let mut m = RendezvousMessage::new();
            m.set_request_relay(RequestRelay {
                id: target.to_owned(),
                account_token: token,
                qrd_requester_id: "999999999".to_owned(),
                qrd_requester_pk: vec![9u8; 32].into(),
                qrd_grant: vec![1u8; hbb_common::qrd_grant::LEN].into(),
                control_permissions: Some(Default::default()).into(),
                qrd_failed_relay: "rd.example.com:41117".to_owned(),
                ..Default::default()
            });
            m.write_to_bytes().unwrap()
        };
        let forwarded = |rx: &mut mpsc::UnboundedReceiver<Data>| match rx.try_recv() {
            Ok(Data::Msg(m, _)) => match m.union {
                Some(rendezvous_message::Union::RequestRelay(rf)) => rf,
                other => panic!("unexpected {other:?}"),
            },
            _ => panic!("nothing forwarded"),
        };
        let from: SocketAddr = format!("{TEST_IP}:40000").parse().unwrap();

        // No credential: the forged requester fields are wiped.
        let mut sink = None;
        assert!(
            rs.handle_tcp(&relay(String::new()), &mut sink, from, "", false)
                .await
        );
        let rf = forwarded(&mut rx);
        assert!(!rf.same_account);
        assert!(rf.qrd_requester_id.is_empty() && rf.qrd_requester_pk.is_empty());
        assert!(rf.qrd_grant.is_empty(), "a forged grant is wiped");
        assert!(
            rf.control_permissions.is_none(),
            "requester permissions are wiped"
        );
        assert!(rf.account_token.is_empty());
        assert!(
            rf.qrd_failed_relay.is_empty(),
            "the failure report is not forwarded"
        );

        // A p2 proof from the requester: the server fills in its id and key.
        let p = proof2("rr-rdv", requester, target);
        assert!(rs.handle_tcp(&relay(p), &mut sink, from, "", false).await);
        let rf = forwarded(&mut rx);
        assert!(rf.same_account);
        assert_eq!(rf.qrd_requester_id, requester);
        assert_eq!(rf.qrd_requester_pk.to_vec(), key.to_vec());
        assert!(rf.account_token.is_empty());
        // ...and signs the grant, which the target checks with the server key.
        let now = chrono::Utc::now().timestamp();
        assert_eq!(
            hbb_common::qrd_grant::verify_grant(
                &spk.0,
                &rf.qrd_grant,
                target,
                requester,
                &key,
                now
            ),
            Ok(())
        );
        assert!(hbb_common::qrd_grant::verify_grant(
            &spk.0,
            &rf.qrd_grant,
            "999999999",
            requester,
            &key,
            now
        )
        .is_err());
    }

    #[test]
    fn relay_endpoint_normalises_like_clients() {
        let d = config::RELAY_PORT as u16;
        let e = |s: &str| relay_endpoint(s);
        assert_eq!(e("RD.Example.com"), Some(("rd.example.com".into(), d)));
        assert_eq!(
            e(" rd.example.com.:41117 "),
            Some(("rd.example.com".into(), 41117))
        );
        assert_eq!(
            e("[2001:DB8::1]:41117"),
            Some(("2001:db8::1".into(), 41117))
        );
        assert_eq!(e("2001:db8:0::1"), Some(("2001:db8::1".into(), d)));
        assert_eq!(e("[2001:db8::1]"), Some(("2001:db8::1".into(), d)));
        assert_eq!(e("203.0.113.5"), Some(("203.0.113.5".into(), d)));
        for bad in [
            "",
            ":41117",
            "host:",
            "host:0",
            "host:99999",
            "[::1",
            "a b:1",
            "h/x:1",
        ] {
            assert_eq!(e(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn relay_is_ours_matches_configured_relays_only() {
        let cfg = vec!["rd.example.com:41117".to_owned(), "198.51.100.7".to_owned()];
        let ours = |s: &str| relay_is_ours(s, &cfg, "");
        assert!(ours("rd.example.com:41117"));
        assert!(ours("RD.EXAMPLE.COM:41117"));
        assert!(ours("198.51.100.7"));
        assert!(ours(&format!("198.51.100.7:{}", config::RELAY_PORT)));
        // Port omitted means the default port, which is not 41117.
        assert!(!ours("rd.example.com"));
        assert!(!ours("rd.example.com:41118"));
        assert!(!ours("evil.example.net:41117"));
        assert!(!ours("10.0.0.1:41117"));
        assert!(!ours("garbage::"));
        // local-ip (LAN peers with --mask) counts as ours.
        assert!(relay_is_ours("192.168.1.2", &cfg, "192.168.1.2"));
        assert!(!relay_is_ours("192.168.1.3", &cfg, "192.168.1.2"));
        // Configured with a default port: with or without it in the request.
        let cfg2 = vec!["relay.example.org".to_owned()];
        assert!(relay_is_ours(
            &format!("Relay.example.org:{}", config::RELAY_PORT),
            &cfg2,
            ""
        ));
    }

    #[test]
    fn masked_ip_hides_the_host_part() {
        assert_eq!(masked_ip("203.0.113.77".parse().unwrap()), "203.0.113.x");
        assert_eq!(
            masked_ip("2001:db8:1:2:3:4:5:6".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
    }

    /// RequestRelay is forwarded only to this server's relays and only to an
    /// online target; an empty relay is filled with the server's.
    #[hbb_common::tokio::test]
    async fn request_relay_relay_and_online_checks() {
        sodiumoxide::init().ok();
        let (_d, rs0) = test_server().await;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let mut rs = rs0;
        rs.tx = tx;
        rs.relay_servers0 = Arc::new(vec!["rd.example.com:41117".to_owned()]);
        rs.relay_servers = rs.relay_servers0.clone();
        let mut u = udp().await;
        let target = "330000011";
        assert_eq!(
            register(&mut rs, &mut u, target, b"uuid-r", &[7u8; 32]).await,
            Some(register_pk_response::Result::OK)
        );
        let msg = |id: &str, relay: &str, key: &str| {
            let mut m = RendezvousMessage::new();
            m.set_request_relay(RequestRelay {
                id: id.to_owned(),
                relay_server: relay.to_owned(),
                licence_key: key.to_owned(),
                uuid: "u".to_owned(),
                ..Default::default()
            });
            m.write_to_bytes().unwrap()
        };
        let forwarded = |rx: &mut mpsc::UnboundedReceiver<Data>| match rx.try_recv() {
            Ok(Data::Msg(m, _)) => match m.union {
                Some(rendezvous_message::Union::RequestRelay(rf)) => Some(rf),
                other => panic!("unexpected {other:?}"),
            },
            _ => None,
        };
        async fn send(rs: &mut RendezvousServer, b: Vec<u8>, key: &str) {
            let from: SocketAddr = format!("{TEST_IP}:40001").parse().unwrap();
            let mut s = None;
            assert!(rs.handle_tcp(&b, &mut s, from, key, false).await);
        }

        // Own relay, as configured / in another case: forwarded unchanged.
        for relay in ["rd.example.com:41117", "RD.Example.COM:41117"] {
            send(&mut rs, msg(target, relay, ""), "").await;
            assert_eq!(forwarded(&mut rx).unwrap().relay_server, relay);
        }
        // Empty: the server's relay is filled in.
        send(&mut rs, msg(target, "", ""), "").await;
        assert_eq!(
            forwarded(&mut rx).unwrap().relay_server,
            "rd.example.com:41117"
        );
        // Another relay, or ours on another (default) port: refused.
        for relay in ["evil.example.net:41117", "rd.example.com", "10.0.0.1:41117"] {
            send(&mut rs, msg(target, relay, ""), "").await;
            assert!(forwarded(&mut rx).is_none(), "{relay}");
        }
        // Key: an empty one is accepted (b38 clients), a wrong one refused.
        send(&mut rs, msg(target, "rd.example.com:41117", ""), "KEY").await;
        assert!(forwarded(&mut rx).is_some());
        send(&mut rs, msg(target, "rd.example.com:41117", "KEY"), "KEY").await;
        assert!(forwarded(&mut rx).is_some());
        send(&mut rs, msg(target, "rd.example.com:41117", "OTHER"), "KEY").await;
        assert!(forwarded(&mut rx).is_none());
        // QRD_RELAY_REQUIRE_KEY=Y (29c §5-10): an empty key is refused too,
        // the right one still passes; a server without a key is unaffected.
        // (Only this test sends a keyless RequestRelay to a keyed server.)
        std::env::set_var("QRD_RELAY_REQUIRE_KEY", "Y");
        send(&mut rs, msg(target, "rd.example.com:41117", ""), "KEY").await;
        let refused = forwarded(&mut rx).is_none();
        send(&mut rs, msg(target, "rd.example.com:41117", "KEY"), "KEY").await;
        let right_key = forwarded(&mut rx).is_some();
        send(&mut rs, msg(target, "rd.example.com:41117", ""), "").await;
        let keyless_server = forwarded(&mut rx).is_some();
        std::env::remove_var("QRD_RELAY_REQUIRE_KEY");
        assert!(refused && right_key && keyless_server);
        // Unknown target: refused.
        send(&mut rs, msg("330000012", "rd.example.com:41117", ""), "").await;
        assert!(forwarded(&mut rx).is_none());
        // Registered but silent for longer than REG_TIMEOUT: refused.
        let peer = rs.pm.get_in_memory(target).await.unwrap();
        peer.write().await.last_reg_time = Instant::now()
            .checked_sub(Duration::from_millis(REG_TIMEOUT as u64 + 1000))
            .unwrap();
        send(&mut rs, msg(target, "rd.example.com:41117", ""), "").await;
        assert!(forwarded(&mut rx).is_none());

        // Without -r nothing is restricted (clients derive the relay).
        peer.write().await.last_reg_time = Instant::now();
        rs.relay_servers0 = Default::default();
        rs.relay_servers = Default::default();
        send(&mut rs, msg(target, "other.example.net:21117", ""), "").await;
        assert_eq!(
            forwarded(&mut rx).unwrap().relay_server,
            "other.example.net:21117"
        );
    }

    /// RegisterPk flood guard: addresses of one IPv6 /64 share a counter.
    #[hbb_common::tokio::test]
    async fn register_guard_counts_an_ipv6_64_as_one_source() {
        let (_d, rs) = test_server().await;
        let k = |s: &str| crate::ratelimit::ip_key(s.parse().unwrap());
        let (a, b) = ("2001:db8:77:1::1", "2001:db8:77:1:ffff::2");
        assert_eq!(k(a), k(b));
        // The per-source burst limit (31 within IP_BLOCK_DUR) is shared.
        let mut ok = 0;
        for i in 0..40 {
            let src = if i % 2 == 0 { a } else { b };
            if rs.check_ip_blocker(&k(src), &format!("34000{i:04}")).await {
                ok += 1;
            }
        }
        assert!(ok <= 32, "{ok}");
        // Another /64 is unaffected.
        assert!(
            rs.check_ip_blocker(&k("2001:db8:77:2::1"), "350000001")
                .await
        );
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    // ------------------------------------------------------------ doc 76: TCP registration

    /// A client connection served by `handle_listener_inner`, and the client's address. On
    /// `::1`: the per-source RegisterPk counter is global, and the other tests use 127.0.0.1.
    async fn tcp_client(rs: &RendezvousServer) -> (Framed<TcpStream, BytesCodec>, SocketAddr) {
        forget_loopback().await;
        let l = TcpListener::bind("[::1]:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let me = c.local_addr().unwrap();
        let (s, from) = l.accept().await.unwrap();
        let mut rs2 = rs.clone();
        tokio::spawn(async move {
            let _ = rs2.handle_listener_inner(s, from, "", false).await;
        });
        (Framed::new(c, BytesCodec::new()), me)
    }

    /// Waits up to ten seconds for `cond`.
    async fn until<F, Fut>(what: &str, cond: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..500 {
            if cond().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("not in time: {what}");
    }

    fn rk_frame(id: &str, uuid: &[u8], pk: &[u8]) -> Bytes {
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: id.to_owned(),
            uuid: uuid.to_vec().into(),
            pk: pk.to_vec().into(),
            qrd_nonce: uuid.to_vec().into(),
            ..Default::default()
        });
        m.write_to_bytes().unwrap().into()
    }

    /// The next non-empty message; `None` when the connection closed. Nothing at all for this long
    /// is neither, on the slowest machine.
    async fn tcp_read(c: &mut Framed<TcpStream, BytesCodec>) -> Option<RendezvousMessage> {
        loop {
            match tokio::time::timeout(Duration::from_secs(60), c.next()).await {
                Ok(Some(Ok(b))) if b.is_empty() => continue,
                Ok(Some(Ok(b))) => return Some(RendezvousMessage::parse_from_bytes(&b).unwrap()),
                Ok(_) => return None,
                Err(_) => panic!("neither a message nor the end of the connection"),
            }
        }
    }

    async fn tcp_register_ok(c: &mut Framed<TcpStream, BytesCodec>, id: &str, uuid: &[u8]) {
        c.send(rk_frame(id, uuid, &[7u8; 32])).await.unwrap();
        match tcp_read(c).await.and_then(|m| m.union) {
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                assert_eq!(
                    r.result.enum_value_or_default(),
                    register_pk_response::Result::OK
                );
                assert_eq!(r.keep_alive, crate::tcpreg::KEEP_ALIVE_SECS);
                assert_eq!(r.qrd_nonce, uuid);
            }
            other => panic!("unexpected answer {other:?}"),
        }
    }

    #[hbb_common::tokio::test]
    async fn qrd_tcp_registration_end_to_end() {
        let (_d, mut rs) = test_server().await;
        let id = "310000101";
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, b"uuid-tcp").await;
        // Online, reached at this connection.
        assert!(rs.tcp_regs.contains(me));
        let p = rs.pm.get(id).await.unwrap();
        assert_eq!(p.read().await.socket_addr, me);
        assert!(p.read().await.last_reg_time.elapsed() < Duration::from_secs(5));
        // A message for the device goes down the connection.
        let mut m = RendezvousMessage::new();
        m.set_fetch_local_addr(FetchLocalAddr::default());
        rs.tcp_regs
            .sender(me)
            .unwrap()
            .try_send(m.write_to_bytes().unwrap().into())
            .unwrap();
        assert!(matches!(
            tcp_read(&mut c).await.and_then(|m| m.union),
            Some(rendezvous_message::Union::FetchLocalAddr(_))
        ));
        // The heartbeat echo keeps it online.
        p.write().await.last_reg_time = Instant::now() - Duration::from_secs(20);
        c.send(Bytes::new()).await.unwrap();
        until("online again", || async {
            p.read().await.last_reg_time.elapsed() < Duration::from_secs(5)
        })
        .await;
        // Anything else on a registered connection is ignored, not a reason to close it.
        let mut other = RendezvousMessage::new();
        other.set_test_nat_request(TestNatRequest::default());
        c.send(other.write_to_bytes().unwrap().into())
            .await
            .unwrap();
        // Read in order: once the echo after it has been seen, so has that message.
        p.write().await.last_reg_time = Instant::now() - Duration::from_secs(20);
        c.send(Bytes::new()).await.unwrap();
        until("the echo", || async {
            p.read().await.last_reg_time.elapsed() < Duration::from_secs(5)
        })
        .await;
        assert!(rs.tcp_regs.contains(me));
        // A punch request for it asks for a relay: no UDP port, relay forced.
        let req: SocketAddr = "10.9.9.9:5555".parse().unwrap();
        let (out, to) = rs
            .handle_punch_hole_request(
                req,
                PunchHoleRequest {
                    id: id.to_owned(),
                    udp_port: 4000,
                    ..Default::default()
                },
                "",
                false,
            )
            .await
            .unwrap();
        assert_eq!(to, Some(me));
        match out.union {
            Some(rendezvous_message::Union::PunchHole(ph)) => {
                assert!(ph.force_relay);
                assert_eq!(ph.udp_port, 0);
            }
            other => panic!("unexpected {other:?}"),
        }
        // Closing the connection takes the route away and the device offline at once.
        drop(c);
        until("offline", || async {
            p.read().await.last_reg_time.elapsed().as_millis() as i64 >= REG_TIMEOUT
        })
        .await;
        assert!(!rs.tcp_regs.contains(me));
    }

    #[hbb_common::tokio::test]
    async fn qrd_tcp_registration_yields_to_udp() {
        let (_d, mut rs) = test_server().await;
        let id = "310000102";
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, b"uuid-tcp2").await;
        assert!(rs.tcp_regs.contains(me));
        // The same device now registers over UDP: the TCP route goes, its connection ends.
        let server = FramedSocket::new("[::1]:0").await.unwrap();
        let client = FramedSocket::new("[::1]:0").await.unwrap();
        let addr = client.local_addr().unwrap();
        let mut u = Udp {
            server,
            client,
            addr,
        };
        assert_eq!(
            register(&mut rs, &mut u, id, b"uuid-tcp2", &[7u8; 32]).await,
            Some(register_pk_response::Result::OK)
        );
        assert!(!rs.tcp_regs.contains(me));
        assert!(tcp_read(&mut c).await.is_none());
        // The device stays online over UDP.
        let p = rs.pm.get(id).await.unwrap();
        assert!(p.read().await.last_reg_time.elapsed() < Duration::from_secs(5));
    }

    #[hbb_common::tokio::test]
    async fn qrd_tcp_registration_refused_closes() {
        let (_d, rs) = test_server().await;
        let (mut c, me) = tcp_client(&rs).await;
        c.send(rk_frame("12345", b"uuid-bad", &[7u8; 32]))
            .await
            .unwrap();
        match tcp_read(&mut c).await.and_then(|m| m.union) {
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                assert_eq!(r.result.enum_value_or_default(), UUID_MISMATCH)
            }
            other => panic!("unexpected answer {other:?}"),
        }
        assert!(tcp_read(&mut c).await.is_none());
        assert!(!rs.tcp_regs.contains(me));
    }

    // ------------------------------------------------------------ doc 72: registration proof

    /// A device with a key pair that proves it. Each has a source address of its own: the
    /// counters per source are global.
    struct Dev {
        id: &'static str,
        uuid: &'static [u8],
        key: (sign::PublicKey, sign::SecretKey),
        addr: SocketAddr,
    }

    fn dev(id: &'static str, addr: &str) -> Dev {
        Dev {
            id,
            uuid: b"uuid-proof",
            key: sign::gen_keypair(),
            addr: addr.parse().unwrap(),
        }
    }

    impl Dev {
        /// A RegisterPk that offers a proof but has no challenge yet.
        fn first(&self) -> RegisterPk {
            RegisterPk {
                id: self.id.to_owned(),
                uuid: self.uuid.to_vec().into(),
                pk: self.key.0 .0.to_vec().into(),
                qrd_nonce: b"n".to_vec().into(),
                qrd_proof_v: hbb_common::qrd_reg_proof::PROOF_V,
                ..Default::default()
            }
        }

        /// The same with a proof for `challenge`, signed by the old key too if there is one.
        fn proof(
            &self,
            challenge: &[u8],
            old: Option<&(sign::PublicKey, sign::SecretKey)>,
            server: &sign::PublicKey,
        ) -> RegisterPk {
            let mut rk = self.first();
            let old_pk = old.map(|k| k.0 .0.to_vec()).unwrap_or_default();
            let t = hbb_common::qrd_reg_proof::RegText {
                id: self.id,
                uuid: self.uuid,
                pk: &self.key.0 .0,
                old_pk: &old_pk,
                challenge,
                server_pk: &server.0,
            };
            rk.qrd_challenge = challenge.to_vec().into();
            rk.qrd_sig = t.sign_new(&self.key.1 .0).unwrap_or_default().into();
            if let Some(k) = old {
                rk.qrd_old_sig = t.sign_old(&k.1 .0).unwrap().into();
            }
            rk.qrd_old_pk = old_pk.into();
            rk
        }
    }

    /// A server with a key, and that key.
    async fn keyed_server() -> (tempfile::TempDir, RendezvousServer, sign::PublicKey) {
        let (d, mut rs) = test_server().await;
        let (pk, sk) = sign::gen_keypair();
        rs.inner = Arc::new(Inner {
            sk: Some(sk),
            ..(*rs.inner).clone()
        });
        (d, rs, pk)
    }

    /// As the signalling loop does: the result and the challenge that comes with it.
    async fn ask(
        rs: &mut RendezvousServer,
        rk: RegisterPk,
        from: SocketAddr,
    ) -> (register_pk_response::Result, Bytes) {
        let id = rk.id.clone();
        let (r, nonce) = rs
            .register_pk(rk, from, Caller::Loop, &mut false)
            .await
            .unwrap();
        assert_eq!(nonce, b"n".as_slice());
        (r, rs.challenge_for(r, from, &id))
    }

    async fn row(rs: &RendezvousServer, id: &str) -> Option<Vec<u8>> {
        rs.pm.db.get_peer(id).await.unwrap().map(|p| p.pk)
    }

    fn proof_count(rs: &RendezvousServer, k: &str) -> u64 {
        rs.pm.proofs.counts()[k].as_u64().unwrap()
    }

    #[hbb_common::tokio::test]
    async fn qrd_proof_of_a_new_device() {
        use register_pk_response::Result::*;
        let (_d, mut rs, srv) = keyed_server().await;
        let d = dev("310000401", "198.51.100.41:1000");
        // No answer got through three times: each says the same, and leaves nothing behind.
        let mut c = Bytes::new();
        for _ in 0..3 {
            let (r, ch) = ask(&mut rs, d.first(), d.addr).await;
            assert_eq!((r, ch.len()), (NEED_PROOF, 17));
            c = ch;
        }
        assert!(rs.pm.get_in_memory(d.id).await.is_none());
        assert!(row(&rs, d.id).await.is_none());
        let key = crate::ratelimit::ip_key(d.addr.ip());
        assert!(!IP_BLOCKER.lock().await.contains_key(&key), "not counted");
        let (r, ch) = ask(&mut rs, d.proof(&c, None, &srv), d.addr).await;
        assert_eq!((r, ch.len()), (OK, 0));
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
        assert!(rs.pm.proofs.is_proven(d.id, &d.key.0 .0));
        // Refused for coming too often: a challenge comes with that too.
        let mut last = (OK, Bytes::new());
        for _ in 0..4 {
            last = ask(&mut rs, d.proof(&c, None, &srv), d.addr).await;
        }
        assert_eq!((last.0, last.1.len()), (TOO_FREQUENT, 17));
        // Another machine with this ID: refused as before, with a challenge.
        reset_rate(&rs, d.id).await;
        let mut other = dev(d.id, "198.51.100.42:1000");
        other.uuid = b"uuid-other";
        let c = rs.pm.proofs.challenge(other.addr, d.id);
        let (r, ch) = ask(&mut rs, other.proof(&c, None, &srv), other.addr).await;
        assert_eq!((r, ch.len()), (UUID_MISMATCH, 17));
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
    }

    /// Doc 72 §1.6: nothing of this may register, change or look up anything.
    #[hbb_common::tokio::test]
    async fn qrd_proof_that_does_not_hold() {
        use register_pk_response::Result::*;
        let (_d, mut rs, srv) = keyed_server().await;
        let d = dev("310000411", "198.51.100.51:1000");
        let c = rs.pm.proofs.challenge(d.addr, d.id);
        assert_eq!(ask(&mut rs, d.proof(&c, None, &srv), d.addr).await.0, OK);
        let known = d.key.0 .0.to_vec();
        // A look-up would now fail, and so answer SERVER_ERROR.
        rs.pm.evict_idle(Duration::ZERO).await;
        assert!(rs.pm.get_in_memory(d.id).await.is_none());
        rs.pm
            .db
            .with_conn(|mut c| async move {
                sqlx::query("alter table peer rename to peer_away")
                    .execute(std::ops::DerefMut::deref_mut(&mut c))
                    .await?;
                Ok(())
            })
            .await
            .unwrap();
        let (other, other_key) = (sign::gen_keypair(), sign::gen_keypair());
        // The new key is another: what an impostor who knows the ID and the uuid would send.
        let thief = Dev {
            key: sign::gen_keypair(),
            ..dev(d.id, "198.51.100.51:1000")
        };
        let good = |c: &[u8]| thief.proof(c, None, &srv);
        let elsewhere = |a: &str| rs.pm.proofs.challenge(a.parse().unwrap(), d.id);
        let mut bad = vec![
            ("another port", good(&elsewhere("198.51.100.51:1001"))),
            ("another address", good(&elsewhere("198.51.100.52:1000"))),
            (
                "another ID",
                good(&rs.pm.proofs.challenge(d.addr, "310000412")),
            ),
            ("no challenge", good(&[])),
            ("a long challenge", good(&[c[0]; 4000])),
        ];
        for (_, rk) in &bad {
            assert_eq!(rs.pm.proofs.offer(rk, d.addr, Some(&srv.0)), Offer::Ask);
        }
        let with = |f: &dyn Fn(&mut RegisterPk)| {
            let mut rk = good(&c);
            f(&mut rk);
            rk
        };
        let old_by_other = thief.proof(&c, Some(&other_key), &srv);
        bad.extend([
            (
                "signed by another key",
                with(&|rk| {
                    rk.qrd_sig = Dev {
                        key: other.clone(),
                        ..dev(d.id, "198.51.100.51:1000")
                    }
                    .proof(&c, None, &srv)
                    .qrd_sig
                }),
            ),
            ("no signature", with(&|rk| rk.qrd_sig = Bytes::new())),
            (
                "a long signature",
                with(&|rk| rk.qrd_sig = vec![1; 4000].into()),
            ),
            (
                "another server's",
                thief.proof(&c, None, &sign::gen_keypair().0),
            ),
            (
                "old key signed by another",
                with(&|rk| {
                    *rk = old_by_other.clone();
                    rk.qrd_old_pk = known.clone().into();
                }),
            ),
            (
                "old key without a signature",
                with(&|rk| {
                    *rk = old_by_other.clone();
                    rk.qrd_old_sig = Bytes::new();
                }),
            ),
            (
                "old signature without a key",
                with(&|rk| rk.qrd_old_sig = rk.qrd_sig.clone()),
            ),
            (
                "a long old key",
                with(&|rk| {
                    *rk = old_by_other.clone();
                    rk.qrd_old_pk = vec![1; 4000].into();
                }),
            ),
            ("the zero key", with(&|rk| rk.pk = vec![0; 32].into())),
            (
                "a key of small order",
                with(&|rk| {
                    let mut one = vec![0; 32];
                    one[0] = 1;
                    let mut sig = one.clone();
                    sig.extend([0; 32]);
                    rk.pk = one.into();
                    rk.qrd_sig = sig.into();
                }),
            ),
        ]);
        let n = bad.len();
        for (what, rk) in bad {
            let (r, ch) = ask(&mut rs, rk, d.addr).await;
            assert_eq!((r, ch.len()), (NEED_PROOF, 17), "{what}");
        }
        assert_eq!(proof_count(&rs, "failed"), n as u64 - 5);
        // Expired.
        rs.pm.proofs.skew.store(2, Ordering::Relaxed);
        assert_eq!(ask(&mut rs, good(&c), d.addr).await.0, NEED_PROOF);
        assert!(rs.pm.get_in_memory(d.id).await.is_none());
        // A good one does look the device up: the table is gone, so that is seen, and no entry
        // is made (doc 72 §1.5).
        let c = rs.pm.proofs.challenge(d.addr, d.id);
        assert_eq!(ask(&mut rs, good(&c), d.addr).await.0, SERVER_ERROR);
        assert!(rs.pm.get_in_memory(d.id).await.is_none());
        rs.pm
            .db
            .with_conn(|mut c| async move {
                sqlx::query("alter table peer_away rename to peer")
                    .execute(std::ops::DerefMut::deref_mut(&mut c))
                    .await?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(row(&rs, d.id).await.unwrap(), known);
    }

    /// The first version only records: a proven key can be replaced as before, proof or not.
    #[hbb_common::tokio::test]
    async fn qrd_proof_never_decides() {
        use register_pk_response::Result::*;
        let (_d, mut rs, srv) = keyed_server().await;
        let mut d = dev("310000421", "198.51.100.61:1000");
        let c = rs.pm.proofs.challenge(d.addr, d.id);
        assert_eq!(ask(&mut rs, d.proof(&c, None, &srv), d.addr).await.0, OK);
        // Replaced with the old key's signature.
        let old = std::mem::replace(&mut d.key, sign::gen_keypair());
        reset_rate(&rs, d.id).await;
        let rk = d.proof(&c, Some(&old), &srv);
        assert_eq!(ask(&mut rs, rk, d.addr).await.0, OK);
        assert_eq!(proof_count(&rs, "would_refuse"), 0);
        // Replaced with a proof, but nothing from the old key.
        d.key = sign::gen_keypair();
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, d.proof(&c, None, &srv), d.addr).await.0, OK);
        assert_eq!(proof_count(&rs, "would_refuse"), 1);
        // By an older client.
        d.key = sign::gen_keypair();
        let mut rk = d.first();
        rk.qrd_proof_v = 0;
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, rk.clone(), d.addr).await.0, OK);
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
        assert!(!rs.pm.proofs.is_proven(d.id, &d.key.0 .0));
        assert_eq!(proof_count(&rs, "would_refuse"), 2);
        assert_eq!(proof_count(&rs, "without"), 1);
        // Without `qrd_proof_v` the rest is not looked at.
        rk.qrd_challenge = vec![1; 17].into();
        rk.qrd_sig = vec![2; 64].into();
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, rk, d.addr).await.0, OK);
        assert_eq!(proof_count(&rs, "failed"), 0);

        // A server without a key can name none in a proof: as before, and no challenge.
        let (_d2, mut bare) = test_server().await;
        assert_eq!(ask(&mut bare, d.first(), d.addr).await, (OK, Bytes::new()));
        assert_eq!(proof_count(&bare, "without"), 1);
    }

    /// The challenge in the answers over UDP; what older clients read of them is unchanged.
    #[hbb_common::tokio::test]
    async fn qrd_proof_over_udp() {
        let (_d, mut rs, srv) = keyed_server().await;
        let mut u = udp().await;
        let d = Dev {
            addr: u.addr,
            ..dev("310000431", "127.0.0.1:1")
        };
        let send = |m: RendezvousMessage| BytesMut::from(&m.write_to_bytes().unwrap()[..]);
        let mut m = RendezvousMessage::new();
        m.set_register_peer(RegisterPeer {
            id: d.id.to_owned(),
            ..Default::default()
        });
        rs.handle_udp(&send(m), u.addr, &mut u.server, "")
            .await
            .unwrap();
        let (b, _) = u.client.next_timeout(1000).await.unwrap().unwrap();
        let c = match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) => {
                assert!(r.request_pk);
                r.qrd_challenge
            }
            o => panic!("{o:?}"),
        };
        for (rk, want, len) in [
            (d.first(), register_pk_response::Result::NEED_PROOF, 17),
            (d.proof(&c, None, &srv), register_pk_response::Result::OK, 0),
        ] {
            let mut m = RendezvousMessage::new();
            m.set_register_pk(rk);
            assert!(m.write_to_bytes().unwrap().len() < 500);
            rs.handle_udp(&send(m), u.addr, &mut u.server, "")
                .await
                .unwrap();
            let (b, _) = u.client.next_timeout(1000).await.unwrap().unwrap();
            match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
                Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                    assert_eq!(r.result.enum_value_or_default(), want);
                    assert_eq!(r.qrd_challenge.len(), len);
                    assert_eq!(r.qrd_nonce, b"n".as_slice());
                }
                o => panic!("{o:?}"),
            }
        }
    }

    async fn tcp_answer(
        c: &mut Framed<TcpStream, BytesCodec>,
        rk: RegisterPk,
    ) -> Option<RegisterPkResponse> {
        let mut m = RendezvousMessage::new();
        m.set_register_pk(rk);
        c.send(m.write_to_bytes().unwrap().into()).await.ok()?;
        match tcp_read(c).await?.union {
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => Some(r),
            o => panic!("{o:?}"),
        }
    }

    /// Doc 72 with doc 76: over TCP the device proves on the same connection, and may give up
    /// on proving there.
    #[hbb_common::tokio::test]
    async fn qrd_proof_over_tcp() {
        use register_pk_response::Result::*;
        let (_d, rs, srv) = keyed_server().await;
        let (mut c, me) = tcp_client(&rs).await;
        let d = Dev {
            addr: me,
            ..dev("310000441", "127.0.0.1:1")
        };
        let r = tcp_answer(&mut c, d.first()).await.unwrap();
        assert_eq!(r.result.enum_value_or_default(), NEED_PROOF);
        assert!(!rs.tcp_regs.contains(me));
        let rk = d.proof(&r.qrd_challenge, None, &srv);
        let r = tcp_answer(&mut c, rk).await.unwrap();
        assert_eq!(r.result.enum_value_or_default(), OK);
        assert!(rs.tcp_regs.contains(me) && rs.pm.proofs.is_proven(d.id, &d.key.0 .0));

        // Registering again on the same connection starts the count anew each time.
        for _ in 0..crate::regproof::TCP_ASKS + 2 {
            reset_rate(&rs, d.id).await;
            let r = tcp_answer(&mut c, d.first()).await.unwrap();
            assert_eq!(r.result.enum_value_or_default(), NEED_PROOF);
            let rk = d.proof(&r.qrd_challenge, None, &srv);
            let r = tcp_answer(&mut c, rk).await.unwrap();
            assert_eq!(r.result.enum_value_or_default(), OK);
        }
        assert!(rs.tcp_regs.contains(me));

        // The challenge of one connection is no good on another; without a proof it registers.
        let (mut c2, me2) = tcp_client(&rs).await;
        let e = dev("310000442", "127.0.0.1:1");
        let ch = rs.pm.proofs.challenge(me, e.id);
        for _ in 0..crate::regproof::TCP_ASKS {
            let r = tcp_answer(&mut c2, e.proof(&ch, None, &srv)).await.unwrap();
            assert_eq!(r.result.enum_value_or_default(), NEED_PROOF);
        }
        let mut rk = e.first();
        rk.qrd_proof_v = 0;
        let r = tcp_answer(&mut c2, rk).await.unwrap();
        assert_eq!(r.result.enum_value_or_default(), OK);
        assert!(rs.tcp_regs.contains(me2));

        // But the server does not ask for ever.
        let (mut c3, _) = tcp_client(&rs).await;
        for _ in 0..=crate::regproof::TCP_ASKS {
            assert!(tcp_answer(&mut c3, e.first()).await.is_some());
        }
        assert!(tcp_read(&mut c3).await.is_none());
        // Nothing of that touched the first device.
        assert!(rs.tcp_regs.contains(me));
    }

    // ------------------------------------------------------------ doc 72 §6: `change`

    /// A server on `change` on which `d` has registered with a proof, and may again.
    async fn proven(d: &Dev) -> (tempfile::TempDir, RendezvousServer, sign::PublicKey) {
        let (dir, mut rs, srv) = keyed_server().await;
        rs.pm.proofs.set_change(true);
        prove(&mut rs, d, None, &srv).await;
        (dir, rs, srv)
    }

    /// `d` registers with a proof, which must be accepted.
    async fn prove(
        rs: &mut RendezvousServer,
        d: &Dev,
        old: Option<&(sign::PublicKey, sign::SecretKey)>,
        srv: &sign::PublicKey,
    ) {
        assert_eq!(
            attempt(rs, d, old, srv).await,
            register_pk_response::Result::OK
        );
    }

    /// The answer to a registration of `d` with a proof.
    async fn attempt(
        rs: &mut RendezvousServer,
        d: &Dev,
        old: Option<&(sign::PublicKey, sign::SecretKey)>,
        srv: &sign::PublicKey,
    ) -> register_pk_response::Result {
        reset_rate(rs, d.id).await;
        let c = rs.pm.proofs.challenge(d.addr, d.id);
        ask(rs, d.proof(&c, old, srv), d.addr).await.0
    }

    /// The same machine after a reinstall: another key. `uuid`: another disk, too.
    fn reinstalled(d: &Dev, uuid: Option<&'static [u8]>) -> Dev {
        Dev {
            id: d.id,
            uuid: uuid.unwrap_or(d.uuid),
            key: sign::gen_keypair(),
            addr: d.addr,
        }
    }

    async fn exec(rs: &RendezvousServer, sql: &str) {
        let mut c = rs.pm.db.conn().await.unwrap();
        sqlx::query(sql)
            .execute(std::ops::DerefMut::deref_mut(&mut c))
            .await
            .unwrap();
    }

    async fn count(rs: &RendezvousServer, sql: &str) -> i64 {
        let mut c = rs.pm.db.conn().await.unwrap();
        sqlx::query_scalar(sql)
            .fetch_one(std::ops::DerefMut::deref_mut(&mut c))
            .await
            .unwrap()
    }

    /// Requests on record, with what is still in memory written first.
    async fn waiting(rs: &RendezvousServer) -> i64 {
        rs.pm.proofs.rekey.flush(&rs.pm.db).await.unwrap();
        count(rs, "select count(*) from qrd_rekey_pending").await
    }

    async fn let_go(rs: &RendezvousServer, d: &Dev) -> Result<(), crate::rekey::Refused> {
        crate::rekey::release(&rs.pm, d.id, &d.key.0 .0, None, "192.0.2.1").await
    }

    /// Doc 72 §6.3 and §6.8: each way to get the ID of a device that proved its key.
    #[hbb_common::tokio::test]
    async fn qrd_change_keeps_a_proven_key() {
        use register_pk_response::Result::*;
        let d = dev("310000451", "198.51.100.71:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        exec(&rs, "update peer set user = x'0a'").await;
        let kept = |rs: &RendezvousServer| {
            let (pm, id, pk) = (rs.pm.clone(), d.id, d.key.0 .0.to_vec());
            async move {
                let mem = pm.get_in_memory(id).await.unwrap();
                assert_eq!(mem.read().await.pk, pk);
                let row = pm.db.get_peer(id).await.unwrap().unwrap();
                assert_eq!((row.pk, row.user), (pk, Some(vec![0x0a])));
            }
        };
        // No proof, as from an older client: the same uuid, then another.
        for (uuid, want) in [(None, KEY_PENDING), (Some(&b"uuid-2"[..]), UUID_MISMATCH)] {
            let mut rk = reinstalled(&d, uuid).first();
            rk.qrd_proof_v = 0;
            reset_rate(&rs, d.id).await;
            assert_eq!(ask(&mut rs, rk, d.addr).await.0, want);
            kept(&rs).await;
        }
        assert_eq!(waiting(&rs).await, 0, "without a proof nothing is noted");
        // An old key that signed, but is not the one on record.
        let new = reinstalled(&d, None);
        let other = sign::gen_keypair();
        assert_eq!(
            attempt(&mut rs, &new, Some(&other), &srv).await,
            KEY_PENDING
        );
        // The right one, but on another machine.
        let moved = reinstalled(&d, Some(b"uuid-2"));
        assert_eq!(
            attempt(&mut rs, &moved, Some(&d.key), &srv).await,
            KEY_PENDING
        );
        kept(&rs).await;
        assert_eq!(waiting(&rs).await, 2);
        // Again: the same request, whatever address it comes from.
        let again = Dev {
            addr: "198.51.100.72:1000".parse().unwrap(),
            key: new.key.clone(),
            ..reinstalled(&d, None)
        };
        assert_eq!(attempt(&mut rs, &again, None, &srv).await, KEY_PENDING);
        assert_eq!(waiting(&rs).await, 2);
        assert_eq!(count(&rs, "select max(n) from qrd_rekey_pending").await, 2);
        assert_eq!(proof_count(&rs, "held"), 5);
        assert_eq!(key_alarms(&rs, d.id).await, 0);
        // The device itself goes on as ever, without a proof too.
        let mut rk = d.first();
        rk.qrd_proof_v = 0;
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, rk, d.addr).await.0, OK);
        assert_eq!(waiting(&rs).await, 2, "no proof: the requests stay");
        kept(&rs).await;
        // A device that has not proved its key: the old rules, although `change` is on.
        let mut e = dev("310000452", "198.51.100.73:1000");
        let mut rk = e.first();
        rk.qrd_proof_v = 0;
        assert_eq!(ask(&mut rs, rk, e.addr).await.0, OK);
        e.key = sign::gen_keypair();
        prove(&mut rs, &e, None, &srv).await;
        assert_eq!(row(&rs, e.id).await.unwrap(), e.key.0 .0);
        assert_eq!(key_alarms(&rs, e.id).await, 0, "it was bound to nobody");
    }

    /// The old key signed: replaced, with the account, the owner and the bind sequence kept. The
    /// message cannot be used again.
    #[hbb_common::tokio::test]
    async fn qrd_change_by_the_old_key() {
        use register_pk_response::Result::*;
        let d = dev("310000453", "198.51.100.74:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        exec(&rs, "update peer set user = x'0a'").await;
        exec(
            &rs,
            "insert into qrd_device_owner(device_id, user_guid) values('310000453', x'0a')",
        )
        .await;
        exec(
            &rs,
            "insert into qrd_update_status(device_id, bind_seq) values('310000453', 7)",
        )
        .await;
        let new = Dev {
            addr: "198.51.100.75:1000".parse().unwrap(),
            ..reinstalled(&d, None)
        };
        reset_rate(&rs, d.id).await;
        let c = rs.pm.proofs.challenge(new.addr, d.id);
        let message = new.proof(&c, Some(&d.key), &srv);
        assert_eq!(ask(&mut rs, message.clone(), new.addr).await.0, OK);
        let r = rs.pm.db.get_peer(d.id).await.unwrap().unwrap();
        assert_eq!((r.pk, r.user), (new.key.0 .0.to_vec(), Some(vec![0x0a])));
        let kept = "select (select count(*) from qrd_device_owner)
                  + (select bind_seq from qrd_update_status)";
        assert_eq!(count(&rs, kept).await, 8);
        assert!(rs.pm.proofs.is_proven(d.id, &new.key.0 .0));
        let alarms = "select count(*) from audit_alarm where typ = ";
        assert_eq!(count(&rs, &format!("{alarms} 2031")).await, 1);
        assert_eq!(count(&rs, &format!("{alarms} 2005")).await, 0);
        // Replaced once more; then the first message again, in the time its challenge holds.
        let third = Dev {
            addr: new.addr,
            ..reinstalled(&new, None)
        };
        prove(&mut rs, &third, Some(&new.key), &srv).await;
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, message, new.addr).await.0, KEY_PENDING);
        assert_eq!(row(&rs, d.id).await.unwrap(), third.key.0 .0);
    }

    /// A release, and that the machine before it does not get the ID back.
    #[hbb_common::tokio::test]
    async fn qrd_change_release() {
        use crate::rekey::Refused;
        use register_pk_response::Result::*;
        let d = dev("310000454", "198.51.100.76:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let new = reinstalled(&d, None);
        assert!(matches!(let_go(&rs, &new).await, Err(Refused::NotThere)));
        exec(&rs, "update peer set user = x'0a'").await;
        exec(
            &rs,
            "insert into qrd_device_owner(device_id, user_guid) values('310000454', x'0a')",
        )
        .await;
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        // Not another key, not another owner.
        let third = reinstalled(&d, None);
        assert!(matches!(let_go(&rs, &third).await, Err(Refused::NotThere)));
        let r = crate::rekey::release(&rs.pm, d.id, &new.key.0 .0, Some(&[0x0b]), "").await;
        assert!(matches!(r, Err(Refused::NotThere)));
        // Not on the backup server.
        crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
        let r = let_go(&rs, &new).await;
        crate::cluster::set_test_role(None);
        assert!(matches!(r, Err(Refused::Backup)));
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);

        // Straight from memory: the write loop has not run.
        let_go(&rs, &new).await.unwrap();
        let r = rs.pm.db.get_peer(d.id).await.unwrap().unwrap();
        assert_eq!((r.pk, r.user), (new.key.0 .0.to_vec(), None));
        let left = "select (select count(*) from qrd_rekey_pending)
            + (select count(*) from qrd_device_owner) + (select count(*) from qrd_device_proof)";
        assert_eq!(count(&rs, left).await, 0);
        assert_eq!(count(&rs, "select count(*) from qrd_rekey_ok").await, 1);
        assert_eq!(key_alarms(&rs, d.id).await, 1);
        assert_eq!(online_at(&rs, d.id).await, None);
        assert!(matches!(let_go(&rs, &new).await, Err(Refused::NotThere)));
        // The machine before it, from the same address, before the new one is there.
        assert_eq!(attempt(&mut rs, &d, None, &srv).await, UUID_MISMATCH);
        prove(&mut rs, &new, None, &srv).await;
        assert_eq!(online_at(&rs, d.id).await, Some(new.addr));
        // And after.
        assert_eq!(attempt(&mut rs, &d, None, &srv).await, KEY_PENDING);
        assert_eq!(row(&rs, d.id).await.unwrap(), new.key.0 .0);
    }

    /// The device proves its key again: what asked for its ID is void, and cannot be released.
    #[hbb_common::tokio::test]
    async fn qrd_change_is_void_when_the_original_is_there() {
        use crate::rekey::Refused;
        use register_pk_response::Result::*;
        let d = dev("310000455", "198.51.100.77:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        rs.tx = tx;
        let new = Dev {
            addr: "198.51.100.78:1000".parse().unwrap(),
            ..reinstalled(&d, None)
        };
        for _ in 0..3 {
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        }
        // Asked once, where it is, with a challenge that is good there.
        let Ok(Data::Msg(m, to)) = rx.try_recv() else {
            panic!("not asked");
        };
        assert!(rx.try_recv().is_err());
        assert_eq!(to, d.addr);
        let Some(rendezvous_message::Union::RegisterPeerResponse(r)) = m.union else {
            panic!("another message");
        };
        assert!(r.request_pk);
        assert_eq!(waiting(&rs).await, 1);
        reset_rate(&rs, d.id).await;
        let rk = d.proof(&r.qrd_challenge, None, &srv);
        assert_eq!(ask(&mut rs, rk, d.addr).await.0, OK);
        // Void at once, though not written yet.
        assert!(matches!(let_go(&rs, &new).await, Err(Refused::NotThere)));
        assert_eq!(waiting(&rs).await, 0);
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
        // Offline: nobody to ask.
        tcp_gone(&rs, d.id).await;
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        assert!(rx.try_recv().is_err());
    }

    /// Device `id` has not been heard from for a while.
    async fn tcp_gone(rs: &RendezvousServer, id: &str) {
        let p = rs.pm.get_in_memory(id).await.unwrap();
        let long = Duration::from_millis(REG_TIMEOUT as u64 + 1000);
        p.write().await.last_reg_time = Instant::now().checked_sub(long).unwrap();
    }

    /// Two per source and device, eight per device, 500 in all; those that are there stay. The
    /// device's own uuid and address have places of their own.
    #[hbb_common::tokio::test]
    async fn qrd_change_table_full() {
        use register_pk_response::Result::*;
        let d = dev("310000456", "198.51.100.79:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let from = |ip: u8| Dev {
            addr: format!("198.51.100.{ip}:1000").parse().unwrap(),
            ..reinstalled(&d, Some(b"uuid-x"))
        };
        for ip in 100..104 {
            for n in 1..5 {
                let new = from(ip);
                assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
                waiting(&rs).await;
                // Not on record: it must not count the time to a new ID.
                let kept = rs.pm.proofs.rekey.waits(d.id, &new.key.0 .0);
                assert_eq!(kept, n <= 2);
                let again = attempt(&mut rs, &new, None, &srv).await;
                assert_eq!(again, if kept { KEY_PENDING } else { TOO_FREQUENT });
            }
        }
        let max = crate::rekey::MAX_PER_ID as i64;
        assert_eq!(waiting(&rs).await, max);
        attempt(&mut rs, &from(110), None, &srv).await;
        assert_eq!(waiting(&rs).await, max);
        rs.pm.proofs.rekey.raise(&rs.pm.db).await;
        // One alarm that somebody asks, one that there is no room.
        let alarms = "select count(*) from audit_alarm where typ = 2030";
        assert_eq!(count(&rs, alarms).await, 2);
        // The device itself: another uuid but the old address, or the uuid from elsewhere.
        let near = reinstalled(&d, Some(b"uuid-2"));
        attempt(&mut rs, &near, None, &srv).await;
        let first = Dev {
            addr: "198.51.100.111:1000".parse().unwrap(),
            ..reinstalled(&d, None)
        };
        attempt(&mut rs, &first, None, &srv).await;
        assert_eq!(waiting(&rs).await, max + 2);
        for x in [&near, &first] {
            assert!(rs.pm.proofs.rekey.waits(d.id, &x.key.0 .0));
        }
        // Deleting one makes room at once.
        let last = from(110);
        attempt(&mut rs, &last, None, &srv).await;
        waiting(&rs).await;
        assert_eq!(attempt(&mut rs, &last, None, &srv).await, TOO_FREQUENT);
        exec(&rs, "update qrd_rekey_pending set new_pk = zeroblob(32) where ip = '198.51.100.100' and rowid = (select min(rowid) from qrd_rekey_pending where ip = '198.51.100.100')").await;
        assert!(crate::rekey::discard(&rs.pm, d.id, &[0; 32]).await.unwrap());
        assert_eq!(attempt(&mut rs, &last, None, &srv).await, KEY_PENDING);
        assert_eq!(waiting(&rs).await, max + 2);
        assert!(rs.pm.proofs.rekey.waits(d.id, &last.key.0 .0));
        // Full with those of others.
        exec(
            &rs,
            "with recursive n(i) as (select 1 union all select i + 1 from n where i < 490)
             insert into qrd_rekey_pending(device_id, new_pk, new_uuid, ip, name, platform,
               first_at, last_at, n)
             select 'x' || i, randomblob(32), x'01', '', '', '',
               strftime('%s', 'now'), strftime('%s', 'now'), 1 from n",
        )
        .await;
        let e = dev("310000457", "198.51.100.80:1000");
        prove(&mut rs, &e, None, &srv).await;
        let new = Dev {
            addr: "198.51.100.112:1000".parse().unwrap(),
            ..reinstalled(&e, Some(b"uuid-2"))
        };
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        assert_eq!(waiting(&rs).await, crate::rekey::MAX_ALL);
        let r = let_go(&rs, &new).await;
        assert!(matches!(r, Err(crate::rekey::Refused::NotThere)));
        // The first is still there and can be released. An old one makes room.
        let_go(&rs, &first).await.unwrap();
        exec(
            &rs,
            "update qrd_rekey_pending set last_at = last_at - 7 * 86400 - 60",
        )
        .await;
        crate::rekey::discard(&rs.pm, e.id, &[0; 32]).await.unwrap();
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        assert_eq!(waiting(&rs).await, 1);
    }

    /// "Allow one new registration": by the old rules, once. What the old rules refuse stays on
    /// record, so that nobody is told to take another ID.
    #[hbb_common::tokio::test]
    async fn qrd_change_allowed_once() {
        use register_pk_response::Result::*;
        let d = dev("310000458", "198.51.100.81:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        rs.pm.proofs.allow_once(d.id, None);
        let moved = reinstalled(&d, Some(b"uuid-2"));
        assert_eq!(attempt(&mut rs, &moved, None, &srv).await, KEY_PENDING);
        assert_eq!(waiting(&rs).await, 1);
        let new = reinstalled(&d, None);
        prove(&mut rs, &new, None, &srv).await;
        let third = reinstalled(&d, None);
        assert_eq!(attempt(&mut rs, &third, None, &srv).await, KEY_PENDING);
        rs.pm.proofs.allow_once(d.id, Some(third.key.0 .0));
        rs.pm.proofs.age_once(d.id);
        assert_eq!(attempt(&mut rs, &third, None, &srv).await, KEY_PENDING);
        assert_eq!(row(&rs, d.id).await.unwrap(), new.key.0 .0);
    }

    /// The same while a reinstalled device waits: it gets in from another address and with another
    /// uuid, and within that time nobody else does.
    #[hbb_common::tokio::test]
    async fn qrd_change_allowed_once_for_the_one_that_waits() {
        use register_pk_response::Result::*;
        let d = dev("310000461", "198.51.100.84:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let new = Dev {
            addr: "198.51.100.85:1000".parse().unwrap(),
            ..reinstalled(&d, Some(b"uuid-2"))
        };
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        rs.pm.proofs.allow_once(d.id, Some(new.key.0 .0));
        // Another machine, also one that knows the public key and cannot sign for it.
        let other = Dev {
            addr: "198.51.100.86:1000".parse().unwrap(),
            ..reinstalled(&d, Some(b"uuid-2"))
        };
        assert_eq!(attempt(&mut rs, &other, None, &srv).await, KEY_PENDING);
        for v in [0, 1] {
            reset_rate(&rs, d.id).await;
            let mut rk = new.first();
            rk.qrd_proof_v = v;
            assert_ne!(ask(&mut rs, rk, other.addr).await.0, OK);
        }
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
        prove(&mut rs, &new, None, &srv).await;
        assert_eq!(row(&rs, d.id).await.unwrap(), new.key.0 .0);
        assert!(rs.pm.proofs.is_proven(d.id, &new.key.0 .0));
        // Used up; the machine before it does not get it back.
        assert_eq!(attempt(&mut rs, &d, None, &srv).await, KEY_PENDING);
        assert_eq!(attempt(&mut rs, &other, None, &srv).await, KEY_PENDING);
    }

    /// The administrator allowed one fingerprint: another key gets nothing out of that, not even with
    /// the uuid and the address of the original device.
    #[hbb_common::tokio::test]
    async fn qrd_change_allowed_once_for_one_key_only() {
        use register_pk_response::Result::*;
        let d = dev("310000471", "198.51.100.120:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let new = reinstalled(&d, None);
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        rs.pm.proofs.allow_once(d.id, Some(new.key.0 .0));
        let other = reinstalled(&d, None);
        assert_eq!(attempt(&mut rs, &other, None, &srv).await, KEY_PENDING);
        // Without a proof: another key, and the public key that was allowed.
        for x in [&other, &new] {
            for v in [0, 1] {
                reset_rate(&rs, d.id).await;
                let mut rk = x.first();
                rk.qrd_proof_v = v;
                let r = ask(&mut rs, rk, d.addr).await.0;
                assert_eq!(r, if v == 0 { KEY_PENDING } else { NEED_PROOF });
            }
        }
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
        // The permission is still there for the one it was given to.
        prove(&mut rs, &new, None, &srv).await;
        assert_eq!(row(&rs, d.id).await.unwrap(), new.key.0 .0);
    }

    /// "Register again once" is taken back by deleting that request, by another release, and by the
    /// original device showing that it is still there.
    #[hbb_common::tokio::test]
    async fn qrd_change_allowed_once_taken_back() {
        use register_pk_response::Result::*;
        for (n, id) in ["310000472", "310000473", "310000474"].iter().enumerate() {
            let d = dev(id, "198.51.100.121:1000");
            let (_d, mut rs, srv) = proven(&d).await;
            let new = Dev {
                addr: "198.51.100.122:1000".parse().unwrap(),
                ..reinstalled(&d, Some(b"uuid-2"))
            };
            let stranger = Dev {
                addr: "198.51.100.123:1000".parse().unwrap(),
                ..reinstalled(&d, Some(b"uuid-3"))
            };
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
            rs.pm.proofs.allow_once(d.id, Some(new.key.0 .0));
            assert_eq!(attempt(&mut rs, &stranger, None, &srv).await, KEY_PENDING);
            // Deleting somebody else's request does not take it back.
            assert!(crate::rekey::discard(&rs.pm, d.id, &stranger.key.0 .0)
                .await
                .unwrap());
            assert!(rs.pm.proofs.may_once_with(d.id, &new.key.0 .0));
            let has = match n {
                0 => {
                    assert!(crate::rekey::discard(&rs.pm, d.id, &new.key.0 .0)
                        .await
                        .unwrap());
                    &d
                }
                1 => {
                    prove(&mut rs, &d, None, &srv).await;
                    &d
                }
                _ => {
                    assert_eq!(attempt(&mut rs, &stranger, None, &srv).await, KEY_PENDING);
                    let_go(&rs, &stranger).await.unwrap();
                    prove(&mut rs, &stranger, None, &srv).await;
                    &stranger
                }
            };
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING, "{n}");
            assert_eq!(row(&rs, d.id).await.unwrap(), has.key.0 .0, "{n}");
        }
        // Allowed before anything asked: the same.
        let d = dev("310000475", "198.51.100.124:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        rs.pm.proofs.allow_once(d.id, None);
        let new = reinstalled(&d, Some(b"uuid-2"));
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        prove(&mut rs, &d, None, &srv).await;
        let new = reinstalled(&d, None);
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
    }

    /// Whoever knows the uuid cannot keep the reinstalled device off the list.
    #[hbb_common::tokio::test]
    async fn qrd_change_room_for_the_same_uuid() {
        let d = dev("310000476", "198.51.100.125:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let from = |ip: u8| Dev {
            addr: format!("198.51.100.{ip}:1000").parse().unwrap(),
            ..reinstalled(&d, None)
        };
        for (ip, max) in [(130, 2), (131, 3), (132, 3)] {
            for _ in 0..4 {
                attempt(&mut rs, &from(ip), None, &srv).await;
                assert!(waiting(&rs).await <= max);
            }
            assert_eq!(waiting(&rs).await, max);
        }
        // From the address of the device itself, and no more than two there either.
        let own = from(125);
        attempt(&mut rs, &own, None, &srv).await;
        assert_eq!(waiting(&rs).await, 4);
        assert!(rs.pm.proofs.rekey.waits(d.id, &own.key.0 .0));
        for _ in 0..3 {
            attempt(&mut rs, &from(125), None, &srv).await;
        }
        assert_eq!(waiting(&rs).await, 5);
    }

    /// A device waits, and the administrator goes back to `record` or clears the proofs: it goes on
    /// waiting and can still be released. One that never waited hears what it always heard.
    #[hbb_common::tokio::test]
    async fn qrd_change_undone_while_a_device_waits() {
        use register_pk_response::Result::*;
        for clear in [false, true] {
            let d = dev("310000462", "198.51.100.87:1000");
            let (_d, mut rs, srv) = proven(&d).await;
            let new = reinstalled(&d, Some(b"uuid-2"));
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
            if clear {
                rs.pm.proofs.reset(&rs.pm.db).await.unwrap();
            } else {
                rs.pm.proofs.set_change(false);
            }
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
            // After a restart, too.
            rs.pm.proofs.rekey.flush(&rs.pm.db).await.unwrap();
            rs.pm.proofs.rekey.load(&rs.pm.db).await.unwrap();
            assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
            let other = reinstalled(&d, Some(b"uuid-3"));
            assert_eq!(attempt(&mut rs, &other, None, &srv).await, UUID_MISMATCH);
            let_go(&rs, &new).await.unwrap();
            prove(&mut rs, &new, None, &srv).await;
            assert_eq!(row(&rs, d.id).await.unwrap(), new.key.0 .0);
        }
    }

    /// Released, but the device changed its key once more before it came back: the released key
    /// signs for the new one.
    #[hbb_common::tokio::test]
    async fn qrd_change_replaced_between_release_and_arrival() {
        use register_pk_response::Result::*;
        let d = dev("310000463", "198.51.100.88:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let new = reinstalled(&d, Some(b"uuid-2"));
        assert_eq!(attempt(&mut rs, &new, None, &srv).await, KEY_PENDING);
        let_go(&rs, &new).await.unwrap();
        let next = reinstalled(&new, None);
        let wrong = attempt(&mut rs, &next, Some(&d.key), &srv).await;
        assert_ne!(wrong, OK);
        prove(&mut rs, &next, Some(&new.key), &srv).await;
        assert_eq!(row(&rs, d.id).await.unwrap(), next.key.0 .0);
    }

    /// On the backup server: nothing is replaced, not even with the old key's signature, and
    /// nothing noted, whether the primary is there or not.
    #[hbb_common::tokio::test]
    async fn qrd_change_on_the_backup() {
        use register_pk_response::Result::*;
        let d = dev("310000459", "198.51.100.82:1000");
        let (_d, mut rs, srv) = keyed_server().await;
        let mut rk = d.first();
        rk.qrd_proof_v = 0;
        assert_eq!(ask(&mut rs, rk, d.addr).await.0, OK);
        rs.pm.proofs.set_change(true);
        crate::cluster::set_test_role(Some(crate::cluster::Role::Backup));
        let new = reinstalled(&d, None);
        let with_old = attempt(&mut rs, &new, Some(&d.key), &srv).await;
        let without = attempt(&mut rs, &new, None, &srv).await;
        let same = attempt(&mut rs, &d, None, &srv).await;
        crate::cluster::set_test_role(None);
        assert_eq!((with_old, without, same), (KEY_PENDING, KEY_PENDING, OK));
        assert_eq!(waiting(&rs).await, 0);
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);
    }

    /// The same rules over TCP/WS (doc 76), and a release takes the route from the old machine.
    #[hbb_common::tokio::test]
    async fn qrd_change_over_tcp() {
        use register_pk_response::Result::*;
        let (_d, rs, srv) = keyed_server().await;
        rs.pm.proofs.set_change(true);
        async fn over(
            c: &mut Framed<TcpStream, BytesCodec>,
            d: &Dev,
            old: Option<&(sign::PublicKey, sign::SecretKey)>,
            srv: &sign::PublicKey,
        ) -> register_pk_response::Result {
            let r = tcp_answer(c, d.first()).await.unwrap();
            assert_eq!(r.result.enum_value_or_default(), NEED_PROOF);
            let rk = d.proof(&r.qrd_challenge, old, srv);
            let r = tcp_answer(c, rk).await.unwrap();
            r.result.enum_value_or_default()
        }
        let d = dev("310000461", "127.0.0.1:1");
        let (mut c, me) = tcp_client(&rs).await;
        assert_eq!(over(&mut c, &d, None, &srv).await, OK);
        // Held back; the connection ends, and the device stays where it is.
        let new = reinstalled(&d, None);
        let (mut c2, me2) = tcp_client(&rs).await;
        reset_rate(&rs, d.id).await;
        assert_eq!(over(&mut c2, &new, None, &srv).await, KEY_PENDING);
        assert!(tcp_read(&mut c2).await.is_none());
        assert!(!rs.tcp_regs.contains(me2) && rs.tcp_regs.is_route(me, d.id));
        assert_eq!(online_at(&rs, d.id).await, Some(me));
        // No proof: refused here too.
        let (mut c3, _) = tcp_client(&rs).await;
        let mut rk = new.first();
        rk.qrd_proof_v = 0;
        reset_rate(&rs, d.id).await;
        let r = tcp_answer(&mut c3, rk).await.unwrap();
        assert_eq!(r.result.enum_value_or_default(), KEY_PENDING);
        assert_eq!(row(&rs, d.id).await.unwrap(), d.key.0 .0);

        // Released: the old machine's connection is no route any more, whatever it sends.
        let_go(&rs, &new).await.unwrap();
        assert_eq!(online_at(&rs, d.id).await, None);
        let gen_ends = {
            let mut rs = rs.clone();
            let gen = rs.tcp_regs.generation(me).unwrap();
            rs.tcp_reg_seen(d.id, me, gen).await
        };
        assert!(!gen_ends);
        assert_eq!(online_at(&rs, d.id).await, None);
        // The new one is, and stays.
        let (mut c4, me4) = tcp_client(&rs).await;
        reset_rate(&rs, d.id).await;
        assert_eq!(over(&mut c4, &new, None, &srv).await, OK);
        assert_eq!(online_at(&rs, d.id).await, Some(me4));
        let mut rs2 = rs.clone();
        let gen = rs.tcp_regs.generation(me4).unwrap();
        assert!(rs2.tcp_reg_seen(d.id, me4, gen).await);
        // With the old key's signature it is replaced over TCP as over UDP.
        let next = reinstalled(&new, None);
        reset_rate(&rs, d.id).await;
        assert_eq!(over(&mut c4, &next, Some(&new.key), &srv).await, OK);
        assert_eq!(row(&rs, d.id).await.unwrap(), next.key.0 .0);
    }

    /// More refused than can be remembered: a device that asks for the first time is told that its key
    /// would have to be allowed. The word goes only with that answer.
    #[hbb_common::tokio::test]
    async fn qrd_change_no_room_is_said() {
        use register_pk_response::Result::*;
        let d = dev("310000477", "198.51.100.126:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        let new = reinstalled(&d, None);
        for (many, want) in [(true, (TOO_FREQUENT, true)), (false, (KEY_PENDING, false))] {
            rs.pm.proofs.rekey.refused_many(many);
            // Another connection each time: this one may be closed.
            let (mut c, _) = tcp_client(&rs).await;
            reset_rate(&rs, d.id).await;
            let r = tcp_answer(&mut c, new.first()).await.unwrap();
            let first = (r.result.enum_value_or_default(), r.qrd_key_no_room);
            assert_eq!(first, (NEED_PROOF, false));
            let rk = new.proof(&r.qrd_challenge, None, &srv);
            let r = tcp_answer(&mut c, rk).await.unwrap();
            assert_eq!((r.result.enum_value_or_default(), r.qrd_key_no_room), want);
        }
        // As over UDP; and the device whose ID it is hears nothing of the kind.
        rs.pm.proofs.rekey.refused_many(true);
        for (x, want) in [(&reinstalled(&d, None), true), (&d, false)] {
            reset_rate(&rs, d.id).await;
            let rk = x.proof(&rs.pm.proofs.challenge(d.addr, d.id), None, &srv);
            let mut no_room = false;
            rs.register_pk(rk, d.addr, Caller::Loop, &mut no_room).await;
            assert_eq!(no_room, want);
        }
    }

    /// The original registers while its key is being released: the release stays.
    #[hbb_common::tokio::test]
    async fn qrd_change_release_is_not_undone() {
        use register_pk_response::Result::*;
        let d = dev("310000462", "198.51.100.83:1000");
        let (_d, mut rs, srv) = proven(&d).await;
        // Released, but this process still holds the row it read before.
        let new = sign::gen_keypair().0;
        exec(&rs, &format!("update peer set pk = x'{}'", hex(&new.0))).await;
        let mut moved = d.proof(&rs.pm.proofs.challenge(d.addr, d.id), None, &srv);
        moved.hostname = "renamed".to_owned();
        reset_rate(&rs, d.id).await;
        assert_eq!(ask(&mut rs, moved, d.addr).await.0, SERVER_ERROR);
        assert_eq!(row(&rs, d.id).await.unwrap(), new.0);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    // ------------------------------------------------------------ doc 76: review follow-ups

    async fn result(c: &mut Framed<TcpStream, BytesCodec>) -> register_pk_response::Result {
        match tcp_read(c).await.and_then(|m| m.union) {
            Some(rendezvous_message::Union::RegisterPkResponse(r)) => {
                r.result.enum_value_or_default()
            }
            other => panic!("unexpected answer {other:?}"),
        }
    }

    async fn online_at(rs: &RendezvousServer, id: &str) -> Option<SocketAddr> {
        let p = rs.pm.get_in_memory(id).await?;
        let r = p.read().await;
        ((r.last_reg_time.elapsed().as_millis() as i64) < REG_TIMEOUT).then_some(r.socket_addr)
    }

    /// An ID alone, from the same address, moves nothing; the device itself moves with the
    /// RegisterPk it is asked for, and stays there.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_route_is_not_taken_by_an_id_alone() {
        let (_d, mut rs) = test_server().await;
        let (id, uuid) = ("310000121", b"uuid-tcp-s1".as_slice());
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, uuid).await;
        let mut server = FramedSocket::new("[::1]:0").await.unwrap();
        let mut client = FramedSocket::new("[::1]:0").await.unwrap();
        let from = client.local_addr().unwrap();
        let mut peer = RendezvousMessage::new();
        peer.set_register_peer(RegisterPeer {
            id: id.to_owned(),
            ..Default::default()
        });
        let peer = BytesMut::from(&peer.write_to_bytes().unwrap()[..]);
        let asked = |b: BytesMut| match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
            Some(rendezvous_message::Union::RegisterPeerResponse(r)) => r.request_pk,
            o => panic!("{o:?}"),
        };
        for _ in 0..3 {
            rs.handle_udp(&peer, from, &mut server, "").await.unwrap();
            let (b, _) = client.next_timeout(1000).await.unwrap().unwrap();
            assert!(asked(b));
            assert_eq!(online_at(&rs, id).await, Some(me));
            assert!(rs.tcp_regs.is_route(me, id));
        }
        // The device: at once here, and its next RegisterPeer asks for nothing.
        let mut u = Udp {
            server,
            client,
            addr: from,
        };
        assert_eq!(
            register(&mut rs, &mut u, id, uuid, &[7u8; 32]).await,
            Some(register_pk_response::Result::OK)
        );
        assert_eq!(online_at(&rs, id).await, Some(from));
        assert!(!rs.tcp_regs.contains(me));
        // What the old connection still sends does not take it back.
        c.send(Bytes::new()).await.ok();
        assert!(tcp_read(&mut c).await.is_none());
        assert_eq!(online_at(&rs, id).await, Some(from));
        for _ in 0..2 {
            rs.handle_udp(&peer, from, &mut u.server, "").await.unwrap();
            let (b, _) = u.client.next_timeout(1000).await.unwrap().unwrap();
            assert!(!asked(b));
        }
        assert_eq!(online_at(&rs, id).await, Some(from));
    }

    /// Another machine cannot register somebody's ID over TCP, and a second connection of the
    /// device takes the place of its first.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_registration_of_a_taken_id() {
        let (_d, rs) = test_server().await;
        let (id, uuid) = ("310000131", b"uuid-tcp-own".as_slice());
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, uuid).await;
        let (mut thief, _) = tcp_client(&rs).await;
        thief
            .send(rk_frame(id, b"uuid-tcp-other", &[9u8; 32]))
            .await
            .unwrap();
        assert_eq!(result(&mut thief).await, UUID_MISMATCH);
        assert!(tcp_read(&mut thief).await.is_none(), "closed");
        assert_eq!(online_at(&rs, id).await, Some(me));
        assert!(rs.tcp_regs.is_route(me, id));

        let (mut c2, me2) = tcp_client(&rs).await;
        tcp_register_ok(&mut c2, id, uuid).await;
        assert!(tcp_read(&mut c).await.is_none(), "the first one ends");
        assert_eq!(online_at(&rs, id).await, Some(me2));
        // The same connection, now for another ID: the first is offline.
        tcp_register_ok(&mut c2, "310000132", uuid).await;
        assert_eq!(online_at(&rs, id).await, None);
        assert_eq!(online_at(&rs, "310000132").await, Some(me2));
        assert!(rs.tcp_regs.is_route(me2, "310000132") && rs.tcp_regs.len() == 1);
    }

    /// A full table: refused and closed, nothing stored, and an old route stays.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_registration_over_the_limit() {
        let (_d, mut rs) = test_server().await;
        // Few: filling up the real number takes a debug build longer than a client may be silent.
        let max = 8;
        rs.tcp_reg_max = Some(max);
        let (old, uuid) = ("310000141", b"uuid-tcp-s4".as_slice());
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, old, uuid).await;
        let mut held = Vec::new();
        for i in 0..max {
            let a: SocketAddr = format!("10.{}.{}.1:1", i / 200, i % 200).parse().unwrap();
            held.extend(rs.tcp_regs.admit(a, &format!("held{i}"), max, 9, true));
        }
        assert_eq!(rs.tcp_regs.len(), max);
        let (mut n, _) = tcp_client(&rs).await;
        n.send(rk_frame("310000142", uuid, &[7u8; 32]))
            .await
            .unwrap();
        assert_eq!(result(&mut n).await, TOO_FREQUENT);
        assert!(tcp_read(&mut n).await.is_none(), "closed");
        assert!(rs.pm.get_in_memory("310000142").await.is_none());
        assert!(row(&rs, "310000142").await.is_none());
        // A known device whose old connection is still there comes again: it takes its place.
        let (mut c2, me2) = tcp_client(&rs).await;
        tcp_register_ok(&mut c2, old, uuid).await;
        assert!(!rs.tcp_regs.contains(me) && rs.tcp_regs.is_route(me2, old));
        // Should the last place go between the check and the entry: back to where it was.
        let before = Some((me, Instant::now()));
        rs.not_reached_at(old, me2, before).await;
        assert_eq!(online_at(&rs, old).await, Some(me));
        rs.not_reached_at(old, me, None).await;
        assert_eq!(online_at(&rs, old).await, None);
    }

    /// The server beats; a client that answers stays, a silent one is dropped after three.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_heartbeat_and_timeout() {
        let (_d, mut rs) = test_server().await;
        rs.heartbeat = Duration::from_millis(200);
        let (id, uuid) = ("310000151", b"uuid-tcp-hb".as_slice());
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, uuid).await;
        let t = Instant::now();
        let mut n = 0;
        while t.elapsed() < rs.heartbeat * 6 {
            match timeout(2000, c.next()).await {
                Ok(Some(Ok(b))) if b.is_empty() => c.send(Bytes::new()).await.unwrap(),
                other => panic!("no heartbeat: {other:?}"),
            }
            n += 1;
        }
        assert!(n >= 3 && rs.tcp_regs.contains(me), "{n}");
        // Read but not answered.
        assert!(tcp_read(&mut c).await.is_none());
        until("offline", || async { online_at(&rs, id).await.is_none() }).await;
        assert!(!rs.tcp_regs.contains(me));
    }

    /// The cluster mirror took the device's row away: the connection ends at the next
    /// heartbeat, and the device registers its key again.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_route_ends_when_the_key_is_gone() {
        let (_d, rs) = test_server().await;
        let (id, uuid) = ("310000161", b"uuid-tcp-s3".as_slice());
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, uuid).await;
        rs.pm
            .db
            .with_conn(|mut c| async move {
                sqlx::query("delete from peer where id = '310000161'")
                    .execute(std::ops::DerefMut::deref_mut(&mut c))
                    .await?;
                Ok(())
            })
            .await
            .unwrap();
        rs.pm.reload_from_db(None).await;
        c.send(Bytes::new()).await.unwrap();
        assert!(tcp_read(&mut c).await.is_none());
        until("the route goes", || async { !rs.tcp_regs.contains(me) }).await;
        let (mut c, me) = tcp_client(&rs).await;
        tcp_register_ok(&mut c, id, uuid).await;
        assert_eq!(online_at(&rs, id).await, Some(me));
        assert!(row(&rs, id).await.is_some());
    }

    /// "Change ID" of the settings page keeps its answer.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_change_id_is_not_supported() {
        let (_d, rs) = test_server().await;
        for pk in [Bytes::new(), vec![7u8; 32].into()] {
            let (mut c, _) = tcp_client(&rs).await;
            let mut m = RendezvousMessage::new();
            m.set_register_pk(RegisterPk {
                old_id: "310000171".to_owned(),
                id: "310000172".to_owned(),
                uuid: b"uuid-tcp-id".to_vec().into(),
                pk,
                ..Default::default()
            });
            c.send(m.write_to_bytes().unwrap().into()).await.unwrap();
            assert_eq!(
                result(&mut c).await,
                register_pk_response::Result::NOT_SUPPORT
            );
            assert!(tcp_read(&mut c).await.is_none());
        }
        assert!(rs.pm.get_in_memory("310000172").await.is_none());
    }

    fn main_udp(port: u16, socket: Option<FramedSocket>) -> MainUdp {
        MainUdp {
            socket,
            bind_addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: port.into(),
            rmem: 0,
            opened: Default::default(),
        }
    }

    /// While another program has the main UDP port the loop serves the others, and takes the
    /// port once it is free, however much else goes on.
    #[hbb_common::tokio::test]
    async fn qrd_udp_port_taken_at_start() {
        let (_d, mut rs) = test_server().await;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        rs.tx = tx.clone();
        let bind = || TcpListener::bind("[::1]:0");
        let (mut l, mut l2, mut l3) = (
            bind().await.unwrap(),
            bind().await.unwrap(),
            bind().await.unwrap(),
        );
        let at = l.local_addr().unwrap();
        let taken = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let udp_at = taken.local_addr().unwrap();
        let mut udp = main_udp(udp_at.port(), None);
        let opened = udp.opened.clone();
        let mut looped = rs.clone();
        let task = tokio::spawn(async move {
            looped
                .io_loop(&mut rx, &mut l, &mut l2, &mut l3, &mut None, &mut udp, "")
                .await;
        });
        // More often than it is tried: each turn of the loop must not begin the wait anew.
        let busy = tokio::spawn(async move {
            loop {
                let to = SocketAddr::from(([127, 0, 0, 1], 9));
                tx.send(Data::Msg(Default::default(), to)).ok();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let mut device = Framed::new(TcpStream::connect(at).await.unwrap(), BytesCodec::new());
        tcp_register_ok(&mut device, "310000191", b"uuid-udp-taken").await;
        let wait = crate::common::PORT_RETRY * 3;
        assert!(tokio::time::timeout(wait, opened.notified()).await.is_err());
        drop(taken);
        tokio::time::timeout(Duration::from_secs(30), opened.notified())
            .await
            .expect("the port is opened once it is free");
        let mut client = FramedSocket::new("[::1]:0").await.unwrap();
        let mut m = RendezvousMessage::new();
        m.set_test_nat_request(Default::default());
        client.send(&m, udp_at).await.unwrap();
        assert!(client.next_timeout(10_000).await.is_some());
        busy.abort();
        task.abort();
    }

    /// The whole way through the main loop: a device on TCP gets the request of a controller
    /// on its connection, and `feedback` in its answer goes no further.
    #[hbb_common::tokio::test]
    async fn qrd_tcp_device_is_reached_by_the_loop() {
        let (_d, mut rs) = test_server().await;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        rs.tx = tx;
        let bind = || TcpListener::bind("[::1]:0");
        let (mut l, mut l2, mut l3) = (
            bind().await.unwrap(),
            bind().await.unwrap(),
            bind().await.unwrap(),
        );
        let at = l.local_addr().unwrap();
        let socket = FramedSocket::new("[::1]:0").await.unwrap();
        let udp_at = socket.local_addr().unwrap();
        let mut udp = main_udp(udp_at.port(), Some(socket));
        let mut looped = rs.clone();
        let task = tokio::spawn(async move {
            looped
                .io_loop(&mut rx, &mut l, &mut l2, &mut l3, &mut None, &mut udp, "")
                .await;
        });
        let connect =
            || async { Framed::new(TcpStream::connect(at).await.unwrap(), BytesCodec::new()) };
        let id = "310000181";
        let mut device = connect().await;
        tcp_register_ok(&mut device, id, b"uuid-tcp-loop").await;
        let mut controller = connect().await;
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            id: id.to_owned(),
            uuid: "relay-1".to_owned(),
            ..Default::default()
        });
        controller
            .send(m.write_to_bytes().unwrap().into())
            .await
            .unwrap();
        let rr = match tcp_read(&mut device).await.and_then(|m| m.union) {
            Some(rendezvous_message::Union::RequestRelay(rr)) => rr,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(rr.uuid, "relay-1");
        // The device answers on a connection of its own, as clients do.
        let mut m = RendezvousMessage::new();
        let mut answer = RelayResponse {
            socket_addr: rr.socket_addr,
            uuid: rr.uuid,
            version: "1.0.0".to_owned(),
            feedback: 7,
            ..Default::default()
        };
        answer.set_id(id.to_owned());
        m.set_relay_response(answer);
        let mut back = connect().await;
        back.send(m.write_to_bytes().unwrap().into()).await.unwrap();
        match tcp_read(&mut controller).await.and_then(|m| m.union) {
            Some(rendezvous_message::Union::RelayResponse(r)) => {
                assert_eq!((r.feedback, r.uuid.as_str()), (0, "relay-1"));
            }
            other => panic!("unexpected {other:?}"),
        }
        // A device on UDP still gets it there.
        let mut client = FramedSocket::new("[::1]:0").await.unwrap();
        let (udp_id, uuid) = ("310000182", b"uuid-udp-loop".as_slice());
        let mut m = RendezvousMessage::new();
        m.set_register_pk(RegisterPk {
            id: udp_id.to_owned(),
            uuid: uuid.to_vec().into(),
            pk: vec![7u8; 32].into(),
            ..Default::default()
        });
        client.send(&m, udp_at).await.unwrap();
        assert!(client.next_timeout(2000).await.is_some());
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            id: udp_id.to_owned(),
            uuid: "relay-2".to_owned(),
            ..Default::default()
        });
        let mut controller = connect().await;
        controller
            .send(m.write_to_bytes().unwrap().into())
            .await
            .unwrap();
        let (b, _) = client.next_timeout(2000).await.unwrap().unwrap();
        assert!(matches!(
            RendezvousMessage::parse_from_bytes(&b).unwrap().union,
            Some(rendezvous_message::Union::RequestRelay(rr)) if rr.uuid == "relay-2"
        ));
        task.abort();
    }

    /// Over WebSocket, with the address a trusted proxy names; one not listed is not believed.
    #[hbb_common::tokio::test]
    async fn qrd_ws_registration_and_proxy_address() {
        let (_d, rs) = test_server().await;
        // No other test here connects from this address, so the setting reaches only this one.
        let _env = crate::admin_tests::ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (i, trusted) in [false, true].into_iter().enumerate() {
            if trusted {
                std::env::set_var("TRUSTED_PROXIES", "127.0.0.1");
            }
            let id = ["310000191", "310000192"][i];
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let me = c.local_addr().unwrap();
            let (s, from) = l.accept().await.unwrap();
            let mut rs2 = rs.clone();
            tokio::spawn(async move {
                let _ = rs2.handle_listener_inner(s, from, "", true).await;
            });
            use tokio_tungstenite::tungstenite::client::IntoClientRequest;
            let mut req = "ws://rd.example.com/ws/id".into_client_request().unwrap();
            req.headers_mut()
                .insert("X-Real-IP", "192.0.2.77".parse().unwrap());
            let (mut ws, _) = tokio_tungstenite::client_async(req, c).await.unwrap();
            ws.send(tungstenite::Message::Binary(
                rk_frame(id, b"uuid-ws", &[7u8; 32]).to_vec().into(),
            ))
            .await
            .unwrap();
            let answer = loop {
                match timeout(2000, ws.next()).await.unwrap().unwrap().unwrap() {
                    tungstenite::Message::Binary(b) if !b.is_empty() => break b,
                    _ => {}
                }
            };
            std::env::remove_var("TRUSTED_PROXIES");
            assert!(matches!(
                RendezvousMessage::parse_from_bytes(&answer).unwrap().union,
                Some(rendezvous_message::Union::RegisterPkResponse(r))
                    if r.result.enum_value_or_default() == register_pk_response::Result::OK
            ));
            let want = if trusted {
                SocketAddr::new("192.0.2.77".parse().unwrap(), me.port())
            } else {
                me
            };
            assert_eq!(online_at(&rs, id).await, Some(want), "{trusted}");
            // Its messages arrive as frames of this connection.
            let tx = rs.tcp_regs.sender(want).unwrap();
            tx.try_send(Bytes::from_static(b"x")).unwrap();
            loop {
                match timeout(2000, ws.next()).await.unwrap().unwrap().unwrap() {
                    tungstenite::Message::Binary(b) if b.is_empty() => {}
                    tungstenite::Message::Binary(b) => {
                        assert_eq!(&b[..], b"x");
                        break;
                    }
                    other => panic!("{other:?}"),
                }
            }
            ws.close(None).await.ok();
            until("offline", || async { online_at(&rs, id).await.is_none() }).await;
        }
    }

    // ------------------------------------------------------------ doc 72 §3: a stuck database

    fn rk_of(id: &str, pk: &[u8]) -> RegisterPk {
        RegisterPk {
            id: id.to_owned(),
            uuid: id.as_bytes().to_vec().into(),
            pk: pk.to_vec().into(),
            ..Default::default()
        }
    }

    async fn from_loop(
        rs: &mut RendezvousServer,
        rk: RegisterPk,
        at: &str,
    ) -> register_pk_response::Result {
        rs.register_pk(rk, at.parse().unwrap(), Caller::Loop, &mut false)
            .await
            .expect("an answer")
            .0
    }

    /// Somebody else holds the write lock of the database in `dir`.
    async fn hold(dir: &tempfile::TempDir) -> sqlx::SqliteConnection {
        use sqlx::Connection;
        let url = dir.path().join("db_v2.sqlite3");
        let mut c = sqlx::SqliteConnection::connect(url.to_str().unwrap())
            .await
            .unwrap();
        sqlx::query("begin exclusive")
            .execute(&mut c)
            .await
            .unwrap();
        c
    }

    /// Fifty devices whose address changed while the database is locked: the loop is not held
    /// up by each of them, devices that did not move are served, and afterwards all register.
    #[hbb_common::tokio::test]
    async fn qrd_loop_is_not_held_up_by_a_locked_database() {
        let (dir, mut rs) = test_server().await;
        let id = |i: usize| format!("3100005{i:02}");
        for i in 0..50 {
            let r = from_loop(
                &mut rs,
                rk_of(&id(i), &[7; 32]),
                &format!("[2001:db8:51:{}::1]:9", i + 1),
            )
            .await;
            assert_eq!(r, register_pk_response::Result::OK);
        }
        let mut other = hold(&dir).await;
        let t = Instant::now();
        for i in 0..50 {
            let r = from_loop(
                &mut rs,
                rk_of(&id(i), &[7; 32]),
                &format!("[2001:db8:52:{}::1]:9", i + 1),
            )
            .await;
            assert_eq!(r, register_pk_response::Result::SERVER_ERROR, "{i}");
        }
        assert!(
            t.elapsed() < Duration::from_millis(2500),
            "{:?}",
            t.elapsed()
        );
        // One that stays where it is needs no write: with one it would hear SERVER_ERROR, as above.
        let r = from_loop(&mut rs, rk_of(&id(3), &[7; 32]), "[2001:db8:51:4::1]:9").await;
        assert_eq!(r, register_pk_response::Result::OK);
        sqlx::query("rollback").execute(&mut other).await.unwrap();
        // The pause after a wait that ran out.
        tokio::time::sleep(Duration::from_secs(11)).await;
        for i in 0..50 {
            let r = from_loop(
                &mut rs,
                rk_of(&id(i), &[7; 32]),
                &format!("[2001:db8:52:{}::1]:9", i + 1),
            )
            .await;
            assert_eq!(r, register_pk_response::Result::OK, "{i}");
            let row = rs.pm.db.get_peer(&id(i)).await.unwrap().unwrap();
            assert!(row.info.contains(&format!("2001:db8:52:{}::1\"", i + 1)));
        }
    }

    /// A key written after the loop gave up waiting: memory and database agree afterwards, and
    /// the device goes on with the new key.
    #[hbb_common::tokio::test]
    async fn qrd_late_write_of_a_key_is_noticed() {
        let (dir, mut rs) = test_server().await;
        let (id, at) = ("310000601", "198.51.100.61:9");
        let r = from_loop(&mut rs, rk_of(id, &[1; 32]), at).await;
        assert_eq!(r, register_pk_response::Result::OK);
        let mut other = hold(&dir).await;
        let r = from_loop(&mut rs, rk_of(id, &[2; 32]), at).await;
        assert_eq!(r, register_pk_response::Result::SERVER_ERROR);
        // A new device is neither made up nor taken for a known one.
        let r = from_loop(&mut rs, rk_of("310000602", &[3; 32]), at).await;
        assert_eq!(r, register_pk_response::Result::SERVER_ERROR);
        sqlx::query("rollback").execute(&mut other).await.unwrap();
        until("the late write", || async {
            row(&rs, id).await == Some(vec![2; 32])
        })
        .await;
        until("memory follows", || async {
            let p = rs.pm.get(id).await.unwrap();
            let pk = p.read().await.pk.clone();
            pk[..] == [2; 32]
        })
        .await;
        assert!(row(&rs, "310000602").await.is_none());
        let r = from_loop(&mut rs, rk_of(id, &[2; 32]), at).await;
        assert_eq!(r, register_pk_response::Result::OK);
    }
}
