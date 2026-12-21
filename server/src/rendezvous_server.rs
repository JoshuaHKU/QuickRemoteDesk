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
        register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH},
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
}

enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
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
}

/// The ID / signalling server: registrations, punch-hole and relay requests
/// over UDP, TCP and WebSocket. Cloned per connection; shared state sits
/// behind the `Arc`s.
#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Pending>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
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
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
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
        // public port for every destination. Optional: without it that stays unknown.
        match create_udp_listener(bind_addr, nat_port, 0).await {
            Ok(s) => {
                tokio::spawn(udp_nat_port_loop(s));
                log::info!("Listening on udp {nat_port}, extra port for NAT test");
            }
            Err(e) => log::warn!("udp {nat_port} (NAT test) not available: {e}"),
        }
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!("Listening on tcp/udp {}", listener.local_addr()?);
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
            tokio::spawn(async move {
                crate::api::serve(db, api_pm, port, api_sk).await;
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
            tokio::spawn(async move {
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
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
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
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        // b45: the relay lists come from `relays` (command line + console
        // list, health-checked there).
        let mut relay_rx = crate::relays::subscribe();
        self.apply_relays(&relay_rx.borrow().clone());
        loop {
            tokio::select! {
                Ok(()) = relay_rx.changed() => {
                    let snap = relay_rx.borrow().clone();
                    self.apply_relays(&snap);
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => { allow_err!(socket.send(msg.as_ref(), addr).await); }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            // Doc 43 SC-05: an answer that cannot be sent concerns one
                            // peer (a source port of 0, a firewall, no route). Only a
                            // failing receive means the socket itself is gone.
                            if let Err(err) = self.handle_udp(&bytes, addr.into(), socket, key).await {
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
                    // Doc 46 S-01: a uuid or key no client sends is dropped
                    // without an answer, like an empty one.
                    if !rk_fields_ok(&rk.uuid, &rk.pk) {
                        return Ok(());
                    }
                    let id = rk.id;
                    let hostname = cut_chars(rk.hostname, RK_HOSTNAME_MAX);
                    let platform = cut_chars(rk.platform, RK_PLATFORM_MAX);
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
                    if !self.pm.may_register(&id) {
                        return send_rk_res(socket, addr, UUID_MISMATCH, nonce).await;
                    } else if !self
                        .check_ip_blocker(&crate::ratelimit::ip_key(addr.ip()), &id)
                        .await
                    {
                        return send_rk_res(socket, addr, TOO_FREQUENT, nonce).await;
                    }
                    let peer = match self.pm.get(&id).await {
                        Some(p) => p,
                        None => {
                            // Doc 48 H-1: the device table has a ceiling, so
                            // made-up IDs cannot fill memory or the disk.
                            if self.pm.rows() >= peer_rows_max() as i64 {
                                note_peers_full(self.pm.rows());
                                return send_rk_res(socket, addr, TOO_FREQUENT, nonce).await;
                            }
                            if !NEW_IDS.allow("") {
                                note_new_ids_refused();
                                return send_rk_res(socket, addr, TOO_FREQUENT, nonce).await;
                            }
                            self.pm.get_or(&id).await
                        }
                    };
                    let (changed, ip_changed) = {
                        let peer = peer.read().await;
                        if peer.uuid.is_empty() {
                            (true, false)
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
                                    return send_rk_res(socket, addr, UUID_MISMATCH, nonce).await;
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
                                return send_rk_res(socket, addr, UUID_MISMATCH, nonce).await;
                            }
                            let ip_changed = peer.info.ip != ip;
                            // LOCAL FORK: a device whose uuid/pk/ip are all unchanged
                            // still needs a write the first time it reports a hostname,
                            // otherwise the device list stays a wall of nine-digit ids:
                            // update_pk is skipped entirely when `changed` is false, and
                            // pk almost never changes once a machine is registered.
                            let label_changed = (!hostname.is_empty()
                                && peer.info.hostname != hostname)
                                || (!platform.is_empty() && peer.info.platform != platform);
                            (
                                peer.uuid != rk.uuid
                                    || peer.pk != rk.pk
                                    || ip_changed
                                    || label_changed,
                                ip_changed,
                            )
                        }
                    };
                    let mut req_pk = peer.read().await.reg_pk;
                    if req_pk.1.elapsed().as_secs() > 6 {
                        req_pk.0 = 0;
                    } else if req_pk.0 > 2 {
                        return send_rk_res(socket, addr, TOO_FREQUENT, nonce).await;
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
                    if changed {
                        let r = self
                            .pm
                            .update_pk(id, peer, addr, rk.uuid, rk.pk, ip, hostname, platform)
                            .await;
                        // A failed write (e.g. a key change whose unbinding
                        // could not be recorded) is refused, not acknowledged.
                        if r != register_pk_response::Result::OK {
                            return send_rk_res(socket, addr, r, nonce).await;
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
                    // `RegisterPk.account_token` is ignored: it arrives over plain
                    // UDP without a device signature. Devices bind through the
                    // signed heartbeat / `/api/qrd/bind`.
                    send_rk_res(socket, addr, register_pk_response::Result::OK, nonce).await?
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
                    // b50 (doc 17 §2.5): the relay this controller just gave
                    // up on; counted for alarm 2016, never forwarded.
                    let failed = std::mem::take(&mut rf.qrd_failed_relay);
                    self.note_relay_failure(&failed, addr);
                    {
                        let mut msg_out = RendezvousMessage::new();
                        rf.socket_addr = AddrMangle::encode(addr).into();
                        // Same account: no password; decided as for PunchHole.
                        // 同账号则免密，判定同 PunchHole 那条路。
                        let sa = self
                            .same_account_of(&rf.account_token, &rf.id, addr.ip())
                            .await;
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
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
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
                Some(rendezvous_message::Union::RegisterPk(_)) => {
                    let res = register_pk_response::Result::NOT_SUPPORT;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: res.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                }
                _ => {}
            }
        }
        false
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
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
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
        // The mac checked out, so a p2 proof's `from` is authentic.
        let from = crate::rdvproof::parse(account_token).and_then(|p| p.from);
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
                },
            );
        } else if let Some(p) = m.get_mut(&try_into_v4(addr)) {
            p.target = target.to_owned();
            p.relay = relay;
        }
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
        let (msg, to_addr) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        if let Some(addr) = to_addr {
            self.tx.send(Data::Msg(msg.into(), addr))?;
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
        if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            // Doc 29 (P2-C): X-Real-IP / X-Forwarded-For are believed only
            // from a reverse proxy listed in TRUSTED_PROXIES, as on the relay
            // and API ports; anyone reaching this port directly would
            // otherwise choose the address the rate limits and logs see.
            let trusted = crate::common::trusted_proxies();
            let callback = |req: &Request, response: Response| {
                let headers = req.headers();
                let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
                let ip = crate::common::ws_client_ip(
                    addr.ip(),
                    h("X-Real-IP"),
                    h("X-Forwarded-For"),
                    &trusted,
                );
                if ip != addr.ip() {
                    addr = SocketAddr::new(ip, 0);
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
            let (a, mut b) = ws_stream.split();
            sink = Some(Sink::Ws(a));
            while let Ok(Some(Ok(msg))) = timeout(30_000, b.next()).await {
                if let tungstenite::Message::Binary(bytes) = msg {
                    if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                        break;
                    }
                }
            }
        } else {
            let mut codec = BytesCodec::new();
            codec.set_max_packet_length(crate::conngate::SIGNAL_MAX_FRAME);
            let (a, mut b) = Framed::new(stream, codec).split();
            sink = Some(Sink::TcpStream(a));
            while let Ok(Some(Ok(bytes))) = timeout(30_000, b.next()).await {
                if !self.handle_tcp(&bytes, &mut sink, addr, key, ws).await {
                    break;
                }
            }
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
            match self.pm.get(&id).await {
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

/// Sends a `RegisterPkResponse` with `res` and the request's nonce to `addr`
/// over UDP.
#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
    nonce: Bytes,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        qrd_nonce: nonce,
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

    fn server_on(db: crate::database::Database) -> RendezvousServer {
        let (tx, _rx) = mpsc::unbounded_channel::<Data>();
        RendezvousServer {
            tcp_punch: Default::default(),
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
        let grant = |n: usize| {
            let rs = &rs;
            async move {
                let _ = n;
                rs.same_account_with(
                    &proof2("sa-rate-rdv", "330000002", "330000001"),
                    "330000001",
                    "198.51.100.200".parse().unwrap(),
                    false,
                )
                .await
                .granted
            }
        };
        for n in 0..60 {
            assert!(grant(n).await, "grant {n}");
        }
        assert!(!grant(60).await, "61st within the minute");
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
}
