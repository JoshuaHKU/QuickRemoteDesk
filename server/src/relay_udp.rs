//! legacy server 1.9.1: the relay also accepts KCP
//! over UDP, on the same port number as its TCP listener.
//!
//! Each leg of a relayed session (controller <-> relay, relay <-> controlled
//! side) is a transport of its own: a KCP leg is terminated here and handed to
//! `make_pair_` as an ordinary framed stream, so pairing, the licence key
//! check, rate limits, the blacklist and the usage table are the TCP ones, and
//! a KCP leg pairs with a TCP leg just as well. Loss on a leg is repaired on
//! that leg's round trip instead of the end-to-end one, and without TCP's
//! congestion back-off.
//!
//! A session starts with a kcp-sys SYN whose connection data is the hello
//! `FRR1 || fec_k`. With `fec_k > 0` every datagram of the session, the SYN
//! included, carries the 5-byte XOR-FEC header of QRDesk's KCP stream
//! (`kcp_stream.rs` in the client); the FEC codec below is a copy of that one
//! and `fec_wire_vector` pins the format on both sides. The client chooses FEC
//! (off by default); the relay mirrors it.
//!
//! Switches (env or .env): `QRD_RELAY_UDP=Y|N` (default Y),
//! `QRD_RELAY_UDP_FEC=Y|N` (default Y: accept sessions that ask for FEC).
//!
//! Abuse limits: UDP sources can be spoofed, so a session is only created for
//! a well-formed hello from a non-blocked IP, at most `PER_IP_NEW` new sessions
//! per IP per `PER_IP_WINDOW`, at most `MAX_SESSIONS` in all, and a session that
//! does not complete the handshake within `ACCEPT_TIMEOUT` is dropped. The
//! SYN-ACK is no larger than the SYN, so the port is no amplifier.
//!
//! legacy 1.9.2: leg round-trip times. Each KCP leg's pump
//! measures its own leg with kcp-sys PINGs (the far endpoint answers them
//! itself), and once two KCP legs are paired, the relay answers a client's
//! path probe (`FRP1` PING) with a PONG that also carries the *other* leg's
//! round trip (`PL || u32 BE ms`, right after the probe's sequence number). The
//! controller adds it to its own leg to get the relay path end to end. Older
//! clients ignore the extra bytes: they are inside the echoed padding.
//!
//! 中继在与 TCP 相同的端口号上接受 KCP（UDP）。每一段各自是独立的传输，在这里
//! 终结后按普通数据流配对，密钥核对、限速、黑名单与 TCP 完全相同，KCP 段也能
//! 与 TCP 段配对。丢包在本段内修复，不用等端到端重传。
//! 防滥用：UDP 来源可以伪造，所以只有格式正确的首包才建会话，并限制每个来源的
//! 新建数、总会话数和握手时间；应答不比请求大，不能被用来放大流量。

use hbb_common::{
    bytes::BytesMut,
    bytes_codec::BytesCodec,
    futures::task::AtomicWaker,
    log,
    tcp::{DynTcpStream, FramedStream},
    tokio::{
        self,
        io::{AsyncRead, AsyncWrite, ReadBuf},
        net::UdpSocket,
        sync::{mpsc, oneshot, Notify},
        time::Sleep,
    },
    tokio_util::codec::Framed,
};
use kcp_sys::{
    endpoint::{ConnId, KcpEndpoint, KcpPacketReceiver, KcpPakcetSender},
    packet_def::KcpPacket,
};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex, OnceLock,
    },
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};

/// First bytes of a relay-over-UDP session's opening datagram.
pub const HELLO: &[u8; 4] = b"FRR1";
/// Size of a KCP segment header.
pub(crate) const KCP_HDR: usize = 14;
const SYN_FLAG: u8 = 0x01;
const MAX_SESSIONS: usize = 256;
/// New sessions accepted per source IP within `PER_IP_WINDOW`.
pub(crate) const PER_IP_NEW: usize = 8;
/// Live sessions per source (doc 43 SC-02): above it the client falls back to
/// the TCP relay, and the rest of the table stays free for others.
const PER_IP_LIVE: usize = 64;
const PER_IP_WINDOW: Duration = Duration::from_secs(30);
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Datagrams waiting for one session task; full means dropped (29b A5).
const SESSION_QUEUE: usize = 256;

// Leg timing. kcp-sys flags: PING 0x20, PONG 0x40 (a PONG is the PING
// echoed with PONG added).
const F_PING: u8 = 0x20;
const F_PONG: u8 = 0x40;
/// Client path probes (path selection by measured quality).
const PROBE_MAGIC: &[u8; 4] = b"FRP1";
/// The relay's own leg pings.
const LEG_MAGIC: &[u8; 4] = b"FRS1";
/// Where the peer-leg time goes in a probe reply: after magic and seq.
const PEER_AT: usize = KCP_HDR + 8;
/// Leg round-trip value meaning "not measured yet".
pub const RTT_UNKNOWN: u32 = u32::MAX;
const LEG_BURST: u32 = 5;
const LEG_BURST_GAP: Duration = Duration::from_millis(20);
pub(crate) const LEG_GAP: Duration = Duration::from_secs(2);
const LEG_SAMPLES: usize = 8;

/// One KCP leg's round-trip time and, once paired, the other leg's.
#[derive(Clone)]
pub struct LegRtt {
    pub own: Arc<AtomicU32>,
    pub peer: Arc<Mutex<Option<Arc<AtomicU32>>>>,
}

impl LegRtt {
    fn new() -> Self {
        Self {
            own: Arc::new(AtomicU32::new(RTT_UNKNOWN)),
            peer: Arc::new(Mutex::new(None)),
        }
    }

    /// The paired leg's round-trip time in ms, or `RTT_UNKNOWN` before pairing.
    fn peer_ms(&self) -> u32 {
        self.peer
            .lock()
            .ok()
            .and_then(|p| p.as_ref().map(|a| a.load(Ordering::Relaxed)))
            .unwrap_or(RTT_UNKNOWN)
    }
}

/// The relay's answer to a client path probe, or None if `d` is not one.
fn probe_reply(d: &[u8], peer_ms: u32) -> Option<Vec<u8>> {
    if d.len() < PEER_AT + 6 || d[12] & F_PING == 0 || d[12] & F_PONG != 0 {
        return None;
    }
    if &d[KCP_HDR..KCP_HDR + 4] != PROBE_MAGIC {
        return None;
    }
    let mut r = d.to_vec();
    r[12] |= F_PONG;
    r[PEER_AT..PEER_AT + 2].copy_from_slice(b"PL");
    r[PEER_AT + 2..PEER_AT + 6].copy_from_slice(&peer_ms.to_be_bytes());
    Some(r)
}

/// This leg's own pings and their replies.
struct LegTimer {
    seq: u32,
    sent: VecDeque<(u32, tokio::time::Instant)>,
    samples: VecDeque<u32>,
    next_at: tokio::time::Instant,
}

impl LegTimer {
    fn new() -> Self {
        Self {
            seq: 0,
            sent: VecDeque::new(),
            samples: VecDeque::new(),
            next_at: tokio::time::Instant::now() + LEG_BURST_GAP,
        }
    }

    /// Builds the next leg ping (32 bytes after the KCP conv header) and
    /// schedules the one after: a quick burst first, then every `LEG_GAP`.
    fn ping(&mut self, hdr: &[u8; 12]) -> Vec<u8> {
        let mut p = Vec::with_capacity(32);
        p.extend_from_slice(hdr);
        p.push(F_PING);
        p.push(0);
        p.extend_from_slice(LEG_MAGIC);
        p.extend_from_slice(&self.seq.to_be_bytes());
        p.resize(32, 0);
        let now = tokio::time::Instant::now();
        self.sent.push_back((self.seq, now));
        if self.sent.len() > 16 {
            self.sent.pop_front();
        }
        self.seq += 1;
        self.next_at = now
            + if self.seq < LEG_BURST {
                LEG_BURST_GAP
            } else {
                LEG_GAP
            };
        p
    }

    /// Consumes a reply to our own ping; the median of recent samples goes
    /// to `own`.
    fn on_reply(&mut self, d: &[u8], hdr: &Option<[u8; 12]>, own: &AtomicU32) -> bool {
        if d.len() < KCP_HDR + 8 || d[12] & F_PONG == 0 || &d[KCP_HDR..KCP_HDR + 4] != LEG_MAGIC {
            return false;
        }
        if hdr.map(|h| d[..12] == h).unwrap_or(false) {
            let seq = u32::from_be_bytes([d[18], d[19], d[20], d[21]]);
            if let Some(i) = self.sent.iter().position(|(s, _)| *s == seq) {
                let (_, t) = self.sent.remove(i).unwrap();
                self.samples.push_back(t.elapsed().as_millis() as u32);
                if self.samples.len() > LEG_SAMPLES {
                    self.samples.pop_front();
                }
                let mut v: Vec<u32> = self.samples.iter().copied().collect();
                v.sort_unstable();
                own.store(v[v.len() / 2], Ordering::Relaxed);
            }
        }
        true
    }
}

/// `QRD_RELAY_UDP=N` turns relay over UDP (KCP) off; default on.
pub fn enabled() -> bool {
    !crate::common::get_arg_or("QRD_RELAY_UDP", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

fn fec_allowed() -> bool {
    !crate::common::get_arg_or("QRD_RELAY_UDP_FEC", "Y".to_owned())
        .trim()
        .eq_ignore_ascii_case("N")
}

/// A KCP leg ready for `make_pair_`. `guard` keeps the KCP endpoint and its
/// UDP pump alive; drop it together with `stream`.
pub struct Accepted {
    pub stream: FramedStream,
    pub addr: SocketAddr,
    pub fec_k: u8,
    pub guard: SessionGuard,
    pub rtt: LegRtt,
}

/// Flags of a KCP segment, see `KCP_HDR`.
const FLAG_AT: usize = 12;
const F_FIN: u8 = 0x04;
const F_RST: u8 = 0x10;
const F_ACK: u8 = 0x02;
const F_DATA: u8 = 0x08;
/// After a client's FIN: with nothing more to read for this long, everything has been read.
const END_QUIET: Duration = Duration::from_millis(100);
/// What KCP has got but not handed over is waited for so long at most, see [`Came`].
const END_STUCK: Duration = Duration::from_secs(5);
/// Far more than the window, so that no datagram can make [`Came`] grow.
const CAME_AHEAD: u32 = 4096;
const KCP_PUSH: u8 = 81;
/// How long a leg that has ended may take to deliver the rest to its client, whose program may pause
/// for a while. One that is gone is noticed sooner.
///
/// 已结束的段最多用这么久把剩余内容送给客户端：客户端的程序可能会暂停一阵。已经不在的客户端会更早发现。
const LINGER_MAX: Duration = crate::relay_leg::PAUSE_MAX;
/// It is not kept for a client that has not been heard for this long. One that is there answers our
/// leg pings every two seconds, however slowly it reads.
/// 客户端这么久没有动静就不再等：还在的客户端，读得再慢也每两秒应答一次本段的 PING。
const LINGER_SILENCE: Duration = Duration::from_secs(15);
/// For the datagrams on their way and their parity.
const LINGER_LAST: Duration = Duration::from_millis(30);

/// So many legs that have ended may wait at a time whatever they do; above that, those are given up
/// whose client takes nothing. They stay in the same table as those in use, so a quarter of it:
/// clients that read nothing cannot keep new sessions out. A leg that waits holds what KCP has not
/// delivered, 1.5 MB at most (its window of 1024 datagrams).
///
/// 同时等待收尾的段，不论有没有进展都可以保留的数量；超过后放弃客户端不收数据的。它们仍留在正在使用的段所在的
/// 同一张表里，所以取总数的四分之一：不收数据的客户端不能把新会话挡在外面。每个等待中的段占用 KCP 还没送达的
/// 数据，最多 1.5 MB（窗口 1024 个数据报）。
const LINGER_SESSIONS: usize = MAX_SESSIONS / 4;
/// All together, also those that still deliver.
const LINGER_SESSIONS_HARD: usize = MAX_SESSIONS / 2;
/// The same as [`LINGER_SESSIONS`] for one source, which may be several devices behind one address.
/// They normally wait for a fraction of a second, so this is far from what those need. Those that
/// deliver are limited by `PER_IP_LIVE` only.
///
/// 单个来源的同类上限；一个来源可能是同一地址后面的好几台设备。正常情况下每段只等不到一秒，所以远远够用。仍在
/// 送达的只受 `PER_IP_LIVE` 限制。
const LINGER_PER_SOURCE: usize = PER_IP_LIVE / 2;
/// Nothing has got through for so long. A client that reads slowly takes something every now and then.
const LINGER_STALLED: Duration = Duration::from_secs(5);

/// The legs that wait. When there are too many, those that stand still go first: from the source that
/// has the most of them, the longest without progress first.
///
/// 等待收尾的段。太多时先放弃停住的：从停住最多的来源里取，最久没有进展的先走。
#[derive(Default)]
struct Kept(Mutex<Vec<Waits>>);

struct Waits {
    source: String,
    line: Arc<Line>,
    give_up: Arc<Notify>,
}

impl Waits {
    fn moved(&self) -> tokio::time::Instant {
        *self.line.moved.lock().unwrap()
    }
}

impl Kept {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Vec<Waits>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Does `work`, the last part of `line`, but may give it up when others come. False: given up.
    async fn keep(&self, source: String, line: Arc<Line>, work: impl Future<Output = ()>) -> bool {
        struct Place<'a>(&'a Kept, Arc<Notify>);
        impl Drop for Place<'_> {
            fn drop(&mut self) {
                self.0
                    .waiting()
                    .retain(|w| !Arc::ptr_eq(&w.give_up, &self.1));
            }
        }
        let place = Place(self, Default::default());
        *line.moved.lock().unwrap() = tokio::time::Instant::now();
        {
            let mut waiting = self.waiting();
            waiting.push(Waits {
                source: source.clone(),
                line,
                give_up: place.1.clone(),
            });
            while let Some(i) = Self::too_many(&waiting, &source) {
                waiting.remove(i).give_up.notify_one();
            }
        }
        tokio::select! {
            _ = work => true,
            _ = place.1.notified() => false,
        }
    }

    /// Which one has to go, now that one of `source` has come. As long as any source has one that
    /// stands still, none that still delivers.
    ///
    /// 来了 `source` 的一段之后，该放弃哪一段。只要还有哪个来源有停住的，就不动仍在送达的。
    fn too_many(waiting: &[Waits], source: &str) -> Option<usize> {
        let stalled = |w: &Waits| w.moved().elapsed() >= LINGER_STALLED;
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for w in waiting.iter().filter(|w| stalled(w)) {
            *counts.entry(&w.source).or_default() += 1;
        }
        // The one that has stood still longest.
        let longest = |of: &dyn Fn(&Waits) -> bool| {
            let all = waiting.iter().enumerate().filter(|(_, w)| of(w));
            all.min_by_key(|(_, w)| w.moved()).map(|(i, _)| i)
        };
        if waiting.len() > LINGER_SESSIONS {
            if let Some(most) = counts.values().copied().max() {
                return longest(&|w| stalled(w) && counts[&*w.source] == most);
            }
        }
        if waiting.len() > LINGER_SESSIONS_HARD {
            return longest(&|_| true);
        }
        let own = waiting.iter().filter(|w| w.source == source).count();
        if own <= LINGER_PER_SOURCE {
            return None;
        }
        longest(&|w| stalled(w) && w.source == source)
    }
}

/// How much of the session has come, counted from the datagrams. When the FIN is here KCP has got
/// everything, but on a busy machine it may take longer than [`END_QUIET`] to hand that over, and
/// then the last part was lost.
///
/// 会话已到多少内容，按数据报计算。FIN 到达时 KCP 已收齐，但机器忙时，它把内容交上来可能超过
/// [`END_QUIET`]，以前最后一部分就这样丢了。
#[derive(Default)]
struct Came {
    conn: Option<ConnId>,
    /// The first segment that is not there, and the sizes of those after it.
    next: u32,
    later: HashMap<u32, usize>,
    /// The size of all before it.
    bytes: u64,
}

impl Came {
    /// `d` is a datagram of `conn` with KCP segments. Another connection starts from nothing.
    fn note(&mut self, conn: ConnId, d: &[u8]) {
        if self.conn != Some(conn) {
            *self = Self {
                conn: Some(conn),
                ..Default::default()
            };
        }
        let mut rest = d.get(KCP_HDR..).unwrap_or_default();
        while let Some(s) = rest.get(..KCP_SEGMENT) {
            let u32_at = |i: usize| u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]);
            let (sn, len) = (u32_at(12), u32_at(20) as usize);
            let Some(after) = rest.get(KCP_SEGMENT..).and_then(|r| r.get(len..)) else {
                return;
            };
            rest = after;
            if s[4] == KCP_PUSH && sn.wrapping_sub(self.next) < CAME_AHEAD {
                self.later.insert(sn, len);
                while let Some(len) = self.later.remove(&self.next) {
                    self.bytes += len as u64;
                    self.next = self.next.wrapping_add(1);
                }
            }
        }
    }
}

/// How a session ends, as its pump sees it. The same as `Line` in QRDesk's `kcp_stream.rs`.
///
/// kcp-sys sends its FIN once, after the client has acknowledged all data. When a FIN or an RST comes
/// in it stops reading, even if acknowledged data still waits for the slower leg. So neither is
/// passed on once the session is up: the relay reads what is there and then sees the end.
///
/// An RST means one of two things. A client that has closed answers every PING with one (up to b81;
/// later ones repeat their FIN), and has sent its FIN before: nothing is missing. One without a FIN
/// comes from a client that does not know the session (any more), or that left without the last
/// part, and then the end is not a proper one ([`Line::end`]).
///
/// 会话怎样结束，由收发任务记录（与客户端 `kcp_stream.rs` 的 `Line` 相同）。kcp-sys 在对方确认全部数据之后
/// 发一次 FIN；收到 FIN 或 RST 就停止读取，哪怕已确认的数据还在等较慢的另一段。所以会话建立之后，这两种都
/// 不交给它：中继先读完已有的数据，再看到结束。
///
/// RST 有两种含义。已经关闭的客户端对每个 PING 都回 RST（b81 及以前；之后的版本改为重发 FIN），而它之前发过
/// FIN：什么都没有少。没有 FIN 的 RST 来自不认识（或不再认识）这条会话、或没发完就离开的客户端，这时不算
/// 正常结束（[`Line::end`]）。
struct Line {
    /// The session, once the handshake is over.
    conn: OnceLock<ConnId>,
    /// The connection a FIN came for before that.
    early_fin: Mutex<Option<ConnId>>,
    /// Our FIN is out: the client has all the data.
    fin_sent: AtomicBool,
    /// The client has got our FIN.
    end_known: AtomicBool,
    peer_fin: AtomicBool,
    /// An RST came, see above.
    peer_rst: AtomicBool,
    /// The other leg did not end properly, so this one must not seem to: it ends with an RST.
    cut: AtomicBool,
    /// How long the client is waited for, if not for `LINGER_MAX`.
    linger: Mutex<Option<Duration>>,
    /// When the last datagram came from the client.
    heard: Mutex<tokio::time::Instant>,
    /// When it last said that it has got more, and up to which segment.
    moved: Mutex<tokio::time::Instant>,
    una: AtomicU32,
    came: Mutex<Came>,
    changed: Notify,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Line {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            conn: OnceLock::new(),
            early_fin: Default::default(),
            fin_sent: AtomicBool::new(false),
            end_known: AtomicBool::new(false),
            peer_fin: AtomicBool::new(false),
            peer_rst: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            linger: Default::default(),
            heard: Mutex::new(tokio::time::Instant::now()),
            moved: Mutex::new(tokio::time::Instant::now()),
            una: AtomicU32::new(0),
            came: Default::default(),
            changed: Notify::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    fn set(&self, what: &AtomicBool) {
        what.store(true, Ordering::SeqCst);
        self.changed.notify_one();
        self.reader.wake();
        self.writer.wake();
    }

    fn is(&self, what: &AtomicBool) -> bool {
        what.load(Ordering::SeqCst)
    }

    /// Which connection a datagram belongs to. One endpoint may see several: a SYN that is answered
    /// late is sent again as another connection, and what comes for the first must not touch the
    /// second.
    ///
    /// 数据报属于哪条连接。一个端点可能见到几条：SYN 的应答来得太晚时，会以另一条连接重发，发给前一条的内容
    /// 不能影响后一条。
    fn conn_of(d: &[u8]) -> Option<ConnId> {
        let header = d.get(..KCP_HDR)?;
        Some(ConnId::from(&KcpPacket::from(BytesMut::from(header))))
    }

    /// The handshake is over, and `conn` is the session.
    fn begin(&self, conn: ConnId) {
        let early = self.early_fin.lock().unwrap();
        self.conn.set(conn).ok();
        if *early == Some(conn) {
            self.set(&self.peer_fin);
        }
    }

    /// Notes a datagram that came in; false if kcp-sys must not see it.
    fn note_in(&self, d: &[u8]) -> bool {
        let flags = d.get(FLAG_AT).copied().unwrap_or_default();
        let (fin, rst) = (flags & F_FIN != 0, flags & F_RST != 0);
        if flags == F_PING | F_PONG && d[KCP_HDR..] == *END_KNOWN {
            if self.conn.get().copied() == Self::conn_of(d) {
                self.set(&self.end_known);
            }
            return false;
        }
        if !fin && !rst {
            self.note_got(d);
            if let (true, Some(conn)) = (flags & F_DATA != 0, Self::conn_of(d)) {
                if self.conn.get().map_or(true, |c| *c == conn) {
                    self.came.lock().unwrap().note(conn, d);
                }
            }
            return true;
        }
        let conn = Self::conn_of(d);
        let mut early = self.early_fin.lock().unwrap();
        match self.conn.get() {
            Some(mine) if conn == Some(*mine) => {
                self.set(if fin { &self.peer_fin } else { &self.peer_rst });
                false
            }
            None if fin => {
                *early = conn;
                false
            }
            // During the handshake an RST ends that.
            _ => true,
        }
    }

    /// Notes how far the client has got everything.
    fn note_got(&self, d: &[u8]) {
        let Some(una) = d.get(KCP_HDR + 16..KCP_HDR + 20) else {
            return;
        };
        if d[FLAG_AT] & F_DATA == 0 || self.conn.get().copied() != Self::conn_of(d) {
            return;
        }
        let una = u32::from_le_bytes([una[0], una[1], una[2], una[3]]);
        if (una.wrapping_sub(self.una.load(Ordering::Relaxed)) as i32) > 0 {
            self.una.store(una, Ordering::Relaxed);
            *self.moved.lock().unwrap() = tokio::time::Instant::now();
        }
    }

    /// Whether what kcp-sys sends belongs to the session.
    fn is_mine(&self, d: &[u8]) -> bool {
        self.conn
            .get()
            .map_or(true, |c| Self::conn_of(d) == Some(*c))
    }

    /// Nothing more comes from the client.
    fn is_over(&self) -> bool {
        self.is(&self.peer_fin) || self.is(&self.peer_rst)
    }

    /// The session was up, and neither side has ended it properly.
    fn is_left(&self) -> bool {
        self.conn.get().is_some() && !self.is(&self.fin_sent) && !self.is_over()
    }

    /// kcp-sys drops a connection, with all that nobody has read, once nothing has come for a minute. The
    /// other end leaves when it is done, while the reader here may pause for longer. So then kcp-sys gets
    /// the answer to its PING from here. True: `d` is that answer now, and is not to go out.
    ///
    /// kcp-sys 一分钟收不到任何内容，就丢掉连接和还没读走的部分。对方发完就离开，而本端读的一方可能暂停更久，
    /// 所以这时由本端应答 kcp-sys 的 PING。返回 true：`d` 已改成这个应答，不要发出去。
    fn answers(&self, d: &mut [u8]) -> bool {
        let ping = d.len() == KCP_HDR && d[FLAG_AT] == F_PING;
        if !ping || !self.is_over() || self.conn.get().copied() != Self::conn_of(d) {
            return false;
        }
        d[FLAG_AT] = F_PING | F_PONG;
        true
    }

    /// Whether the reader, which has got so much, must wait for what KCP still has.
    fn has_more(&self, taken: u64) -> bool {
        let came = self.came.lock().unwrap();
        self.is(&self.peer_fin) && came.conn.as_ref() == self.conn.get() && came.bytes > taken
    }

    /// The end for the reader. If it was not a proper one, something may be missing.
    fn end(&self, taken: u64) -> std::io::Result<()> {
        if self.is(&self.peer_fin) && !self.has_more(taken) {
            return Ok(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the client is gone",
        ))
    }

    /// Until the client has everything, has closed itself or is gone; `LINGER_MAX` at most, or
    /// what [`SessionGuard::cut`] says.
    async fn delivered(&self) {
        let limit = self.linger.lock().unwrap().unwrap_or(LINGER_MAX);
        let last = tokio::time::Instant::now() + limit;
        while !self.is(&self.fin_sent) && !self.is_over() {
            let until = last.min(*self.heard.lock().unwrap() + LINGER_SILENCE);
            if tokio::time::Instant::now() >= until {
                break;
            }
            tokio::select! {
                _ = self.changed.notified() => {}
                _ = tokio::time::sleep_until(until) => {}
            }
        }
    }

    /// While the pump sends the FIN again and again, see [`END_REPEAT`].
    async fn repeated(&self) {
        let last = tokio::time::Instant::now() + END_REPEAT;
        while self.is(&self.fin_sent) && !self.is(&self.end_known) && !self.is_over() {
            tokio::select! {
                _ = self.changed.notified() => {}
                _ = tokio::time::sleep_until(last) => break,
            }
        }
    }
}

/// The byte stream of a session, which ends as described at [`Line`].
struct Ending {
    inner: kcp_sys::stream::KcpStream,
    line: Arc<Line>,
    /// Runs while the client has closed and nothing more has come.
    quiet: Option<Pin<Box<Sleep>>>,
    /// How often it has run out while KCP still had something.
    waited: u32,
    /// How much has been read.
    taken: u64,
}

impl AsyncRead for Ending {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        if let Poll::Ready(res) = Pin::new(&mut self.inner).poll_read(cx, buf) {
            (self.quiet, self.waited) = (None, 0);
            self.taken += (buf.filled().len() - before) as u64;
            // An error if kcp-sys has given up, having heard nothing for a minute.
            return Poll::Ready(res.or_else(|_| self.line.end(self.taken)));
        }
        self.line.reader.register(cx.waker());
        if !self.line.is_over() {
            return Poll::Pending;
        }
        loop {
            let quiet = self
                .quiet
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(END_QUIET)));
            ready!(quiet.as_mut().poll(cx));
            if !self.line.has_more(self.taken) || END_QUIET * self.waited >= END_STUCK {
                return Poll::Ready(self.line.end(self.taken));
            }
            self.waited += 1;
            self.quiet = None;
        }
    }
}

impl AsyncWrite for Ending {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.line.writer.register(cx.waker());
        if self.line.is(&self.line.peer_fin) {
            // Nobody reads it, nor makes room for more. The reader is about to see the end.
            // 已经没有人读，也不会再腾出空间；读取方马上会看到结束。
            return Poll::Ready(Ok(buf.len()));
        }
        if self.line.is_over() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Keeps a KCP session alive. Dropped after the stream, it lets the client have the rest and the
/// FIN, for `LINGER_MAX` at most, and then stops the session's UDP pump. Up to b81 it stopped at
/// once: the last part was lost, and the client noticed the end only after a minute.
///
/// 维持一个 KCP 会话。在流之后丢弃时，先让客户端收完剩余数据和 FIN（最多 `LINGER_MAX`），再停止收发任务。
/// b81 及以前会立即停止：最后一段数据丢失，客户端要一分钟后才发现会话已结束。
pub struct SessionGuard {
    kept: Option<(KcpEndpoint, oneshot::Sender<()>)>,
    line: Arc<Line>,
    /// Whose leg it is, see `conngate::source_key`.
    source: String,
    /// All of this port that wait.
    lingering: Arc<Kept>,
}

impl SessionGuard {
    /// The client must not take the end of this session for a proper one. It is waited for as long as
    /// `limit` at most.
    pub fn cut(&self, limit: Duration) {
        *self.line.linger.lock().unwrap() = Some(limit);
        self.line.cut.store(true, Ordering::SeqCst);
    }

    /// How long nothing has come from the client.
    pub fn silent_for(&self) -> Duration {
        self.line.heard.lock().unwrap().elapsed()
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let Some((endpoint, stop)) = self.kept.take() else {
            return;
        };
        let (line, lingering) = (self.line.clone(), self.lingering.clone());
        let source = std::mem::take(&mut self.source);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let delivered = async {
                    line.delivered().await;
                    line.repeated().await;
                    tokio::time::sleep(LINGER_LAST).await;
                };
                if !lingering.keep(source, line.clone(), delivered).await {
                    log::debug!("relay udp: too many legs wait, one that stands still is given up");
                }
                let _ = stop.send(());
                drop(endpoint);
            });
        }
    }
}

/// How the relay's own end goes out.
///
/// A client up to b81 stops reading when the FIN comes. So the FIN is held back until the client's
/// receive window is open again, that is, until its program has read what KCP holds. Meanwhile the
/// window is asked for, and PINGs are answered as if nothing had ended, where kcp-sys sends an RST.
/// After the FIN such an RST becomes the FIN once more, in case the first was lost.
///
/// 中继这一端怎样结束。b81 及以前的客户端一收到 FIN 就停止读取，所以先压住 FIN，等客户端的接收窗口重新全部
/// 打开，也就是它的程序读完 KCP 里的内容。期间不断询问窗口，对 PING 照常应答（kcp-sys 会回 RST）。FIN 发出
/// 之后，这种 RST 改成再发一次 FIN，以防前一个丢失。
///
/// The window is also asked for while it is shut, see [`SHUT_GAP`].
#[derive(Default)]
struct Closing {
    /// The latest KCP segment header sent; the question about the window is made from it.
    segment: Option<[u8; KCP_SEGMENT]>,
    /// The client's window as last heard, and the largest so far.
    window: u16,
    largest: u16,
    /// Held back until the window is open.
    fin: Option<Vec<u8>>,
    ask_at: Option<tokio::time::Instant>,
    /// While the window is shut: the gap before the next question.
    gap: Duration,
}

/// A KCP segment: conv u32, cmd u8, frg u8, wnd u16, ts u32, sn u32, una u32, len u32, all LE.
const KCP_SEGMENT: usize = 24;
const KCP_ASK_WINDOW: u8 = 83;
const ASK_GAP: Duration = Duration::from_millis(20);
/// While the client's window is shut it is asked for after this long, then after twice as long each
/// time, up to [`SHUT_GAP_MAX`]. A client says only once that its window is open again; kcp-sys asks
/// only after 7 s, and the session stood still for so long when that datagram was lost. Every version
/// answers. At most two small datagrams a second each way, for as long as the client reads nothing.
/// The client does the same (`kcp_stream.rs`).
///
/// 客户端的接收窗口关着时，过这么久询问一次，之后间隔每次加倍，最长 [`SHUT_GAP_MAX`]。窗口重新打开时，客户端
/// 只通知一次；而 kcp-sys 要 7 秒后才询问，那个数据报一丢，会话就停这么久。所有版本都会应答。客户端一直不读时，
/// 每个方向每秒最多两个很小的数据报。客户端那边也这样做（`kcp_stream.rs`）。
const SHUT_GAP: Duration = Duration::from_millis(100);
const SHUT_GAP_MAX: Duration = Duration::from_millis(500);

impl Closing {
    /// A datagram that came in.
    fn note_in(&mut self, d: &[u8]) {
        if let Some([low, high]) = d.get(KCP_HDR + 6..KCP_HDR + 8) {
            if d[FLAG_AT] & F_DATA != 0 && d.len() >= KCP_HDR + KCP_SEGMENT {
                self.window = u16::from_le_bytes([*low, *high]);
                self.largest = self.largest.max(self.window);
                if self.fin.is_none() {
                    self.shut_or_open();
                }
            }
        }
    }

    fn shut_or_open(&mut self) {
        if self.window > 0 {
            self.ask_at = None;
        } else if self.ask_at.is_none() {
            self.gap = SHUT_GAP;
            self.ask_at = Some(tokio::time::Instant::now() + SHUT_GAP);
        }
    }

    /// What goes out for `d`, which kcp-sys wants to send.
    fn out(&mut self, mut d: Vec<u8>, line: &Line) -> Option<Vec<u8>> {
        let flags = d.get(FLAG_AT).copied().unwrap_or_default();
        if let Some(s) = d[KCP_HDR.min(d.len())..].first_chunk() {
            if flags & F_DATA != 0 {
                self.segment = Some(*s);
            }
        }
        if flags & F_FIN != 0 {
            if line.is(&line.cut) {
                d[FLAG_AT] = F_RST;
            }
            self.fin = Some(d);
            self.ask_at = Some(tokio::time::Instant::now());
            return self.release(false);
        }
        if flags & F_RST != 0 {
            if self.fin.is_some() {
                d[FLAG_AT] = F_PING | F_PONG;
            } else if line.is(&line.fin_sent) && !line.is(&line.cut) {
                d[FLAG_AT] = F_FIN;
                d.truncate(KCP_HDR);
            }
        }
        Some(d)
    }

    /// The FIN held back, if it may go now.
    fn release(&mut self, at_any_rate: bool) -> Option<Vec<u8>> {
        if self.window < self.largest && !at_any_rate {
            return None;
        }
        self.ask_at = None;
        self.fin.take()
    }

    /// The question about the window.
    fn ask(&mut self, hdr: &[u8; 12]) -> Option<Vec<u8>> {
        let gap = if self.fin.is_some() {
            ASK_GAP
        } else {
            self.gap = (self.gap * 2).min(SHUT_GAP_MAX);
            self.gap
        };
        self.ask_at = Some(tokio::time::Instant::now() + gap);
        let mut s = self.segment?;
        s[4..6].copy_from_slice(&[KCP_ASK_WINDOW, 0]);
        s[8..16].fill(0);
        s[20..].fill(0);
        let mut d = hdr.to_vec();
        d.extend_from_slice(&[F_DATA | F_ACK, 0]);
        d.extend_from_slice(&s);
        Some(d)
    }
}

/// If `pkt` is the first datagram of a relay session, its FEC group size
/// (0 = no FEC). Anything else is not allowed to create state.
///
/// 不是合法的会话首包就返回 `None`，这样的包不能让中继留下任何状态。
pub fn parse_hello(pkt: &[u8]) -> Option<u8> {
    let plain = |p: &[u8], k: u8| {
        p.len() == KCP_HDR + HELLO.len() + 1
            && p[12] & SYN_FLAG != 0
            && &p[KCP_HDR..KCP_HDR + 4] == HELLO
            && p[KCP_HDR + 4] == k
    };
    if plain(pkt, 0) {
        return Some(0);
    }
    if pkt.len() > FEC_HDR && pkt[0] == FEC_MAGIC {
        let (index, count) = (pkt[3], pkt[4]);
        if (1..=16).contains(&count) && index < count && plain(&pkt[FEC_HDR..], count) {
            return Some(count);
        }
    }
    None
}

/// Live sessions from `ip`'s source.
fn live_from(entries: impl Iterator<Item = IpAddr>, ip: IpAddr) -> usize {
    let src = crate::conngate::source_key(ip);
    entries
        .filter(|e| crate::conngate::source_key(*e) == src)
        .count()
}

/// Sessions opened from `ip`'s source within `PER_IP_WINDOW`. Doc 29 (29b
/// A5): an IPv6 source is its /64, or a host could take a new address for
/// every session.
fn recent_from(entries: impl Iterator<Item = (IpAddr, Instant)>, ip: IpAddr) -> usize {
    let src = crate::conngate::source_key(ip);
    entries
        .filter(|(e, created)| {
            created.elapsed() < PER_IP_WINDOW && crate::conngate::source_key(*e) == src
        })
        .count()
}

struct Entry {
    tx: mpsc::Sender<Vec<u8>>,
    ip: IpAddr,
    created: Instant,
}

/// Where a session's replies go, and from which local address.
#[derive(Clone, Copy)]
struct Reply {
    to: SocketAddr,
    from: Option<Local6>,
}

/// The local IPv6 address (and interface) a datagram arrived on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Local6 {
    pub(crate) addr: std::net::Ipv6Addr,
    pub(crate) ifindex: u32,
}

/// The relay's UDP socket. Bound to the wildcard `[::]`, the kernel picks the
/// source address of a reply by routing; on a host with several IPv6 addresses
/// (SLAAC and DHCPv6, say) that need not be the address the client sent to,
/// and the client's connected socket drops the reply (b45, the IPv6-only
/// second relay). Each datagram's destination is read with `IPV6_PKTINFO` and
/// replies are sent from it. IPv4 (and mapped) traffic is unchanged.
pub(crate) struct RelaySocket {
    udp: Arc<UdpSocket>,
    pktinfo: bool,
}

impl RelaySocket {
    /// Wraps the socket and turns on `IPV6_RECVPKTINFO` for an IPv6 socket
    /// (logged when the platform cannot).
    pub(crate) fn new(udp: Arc<UdpSocket>) -> Self {
        let pktinfo =
            udp.local_addr().map(|a| a.is_ipv6()).unwrap_or(false) && pktinfo::enable(&udp);
        if !pktinfo && udp.local_addr().map(|a| a.is_ipv6()).unwrap_or(false) {
            log::warn!(
                "relay udp: IPV6_RECVPKTINFO unavailable, replies use the kernel's source address"
            );
        }
        Self { udp, pktinfo }
    }

    /// One datagram, its source and (with pktinfo) the local IPv6 address it
    /// was sent to.
    pub(crate) async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, Option<Local6>)> {
        if !self.pktinfo {
            let (n, a) = self.udp.recv_from(buf).await?;
            return Ok((n, a, None));
        }
        loop {
            self.udp.readable().await?;
            match self.udp.try_io(tokio::io::Interest::READABLE, || {
                pktinfo::recv(&self.udp, buf)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }

    /// Sends to `to`, from the local address `from` when pktinfo is on and the
    /// destination is IPv6; otherwise the kernel picks the source.
    pub(crate) async fn send_to(
        &self,
        buf: &[u8],
        to: SocketAddr,
        from: Option<Local6>,
    ) -> std::io::Result<usize> {
        let from = from.filter(|_| self.pktinfo && to.is_ipv6());
        let Some(from) = from else {
            return self.udp.send_to(buf, to).await;
        };
        loop {
            self.udp.writable().await?;
            match self.udp.try_io(tokio::io::Interest::WRITABLE, || {
                pktinfo::send(&self.udp, buf, to, from)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                r => return r,
            }
        }
    }
}

/// A destination worth pinning: a real (not mapped, not wildcard) IPv6 address.
fn pin(addr: std::net::Ipv6Addr, ifindex: u32) -> Option<Local6> {
    if addr.is_unspecified() || addr.to_ipv4_mapped().is_some() {
        return None;
    }
    Some(Local6 { addr, ifindex })
}

/// `IPV6_PKTINFO` via raw `recvmsg` / `sendmsg`: learn the local address a
/// datagram arrived at and send the reply from that same address.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pktinfo {
    use super::{pin, Local6};
    use hbb_common::tokio::net::UdpSocket;
    use std::{
        io,
        mem::{size_of, zeroed},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::AsRawFd,
    };

    /// Turns on `IPV6_RECVPKTINFO`; `false` if the kernel refused.
    pub(super) fn enable(udp: &UdpSocket) -> bool {
        let on: libc::c_int = 1;
        // SAFETY: `on` outlives the call and the length passed is its size.
        unsafe {
            libc::setsockopt(
                udp.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                &on as *const _ as *const libc::c_void,
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    }

    /// Non-blocking `recvmsg`: length, source, and the destination address
    /// from the `IPV6_PKTINFO` control message (if any).
    pub(super) fn recv(
        udp: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Local6>)> {
        // SAFETY: every pointer in `msg` (name, iov, control) is to a live local
        // or to `buf`, with its real size, so the kernel writes in bounds; the
        // zeroed C structs are valid as all-zero. `cbuf` is u64 for cmsghdr's
        // alignment, and headers come only from CMSG_FIRSTHDR / CMSG_NXTHDR,
        // which stay within `msg_controllen`.
        // 传给内核的指针都指向存活的缓冲区并带真实长度；控制消息只用
        // CMSG_* 宏遍历，不会越界。
        unsafe {
            let mut name: libc::sockaddr_storage = zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cbuf = [0u64; 16];
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
            msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = size_of::<[u64; 16]>() as _;
            let n = libc::recvmsg(udp.as_raw_fd(), &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let from = to_socket_addr(&name)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "address family"))?;
            let mut local = None;
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::IPPROTO_IPV6 && (*c).cmsg_type == libc::IPV6_PKTINFO {
                    let pi =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::in6_pktinfo);
                    local = pin(Ipv6Addr::from(pi.ipi6_addr.s6_addr), pi.ipi6_ifindex as u32);
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            Ok((n as usize, from, local))
        }
    }

    /// `sendmsg` to an IPv6 `to` with the source address set to `from`
    /// (the interface index only for a link-local source).
    pub(super) fn send(
        udp: &UdpSocket,
        buf: &[u8],
        to: SocketAddr,
        from: Local6,
    ) -> io::Result<usize> {
        let SocketAddr::V6(to6) = to else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not IPv6"));
        };
        // SAFETY: as in `recv`; the kernel only reads. `cbuf` (64 bytes) holds
        // the one IPV6_PKTINFO message (CMSG_SPACE of 20 bytes), so
        // CMSG_FIRSTHDR is not null and the write is in bounds.
        // 同 `recv`，内核只读；`cbuf` 放得下这一条控制消息，写入不会越界。
        unsafe {
            let mut name: libc::sockaddr_in6 = zeroed();
            name.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            name.sin6_port = to6.port().to_be();
            name.sin6_addr.s6_addr = to6.ip().octets();
            name.sin6_flowinfo = to6.flowinfo();
            name.sin6_scope_id = to6.scope_id();
            #[cfg(target_os = "macos")]
            {
                name.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
            }
            let mut iov = libc::iovec {
                iov_base: buf.as_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cbuf = [0u64; 8];
            let space = libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as u32) as usize;
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = &mut name as *mut _ as *mut libc::c_void;
            msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::IPPROTO_IPV6;
            (*c).cmsg_type = libc::IPV6_PKTINFO;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as u32) as _;
            let mut pi: libc::in6_pktinfo = zeroed();
            pi.ipi6_addr.s6_addr = from.addr.octets();
            // Only link-local sources need the interface; for the rest the
            // routing table picks it, as for any other send.
            let ll = (from.addr.segments()[0] & 0xffc0) == 0xfe80;
            pi.ipi6_ifindex = if ll { from.ifindex as _ } else { 0 };
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in6_pktinfo, pi);
            let n = libc::sendmsg(udp.as_raw_fd(), &msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    /// A `sockaddr_storage` filled by the kernel as a `SocketAddr` (IPv4/IPv6
    /// only).
    ///
    /// # Safety
    /// `s` must hold a valid address of the family it names.
    unsafe fn to_socket_addr(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match s.ss_family as libc::c_int {
            libc::AF_INET6 => {
                // SAFETY: the family says IPv6 and `s` is large enough and aligned.
                let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in6) };
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    a.sin6_flowinfo,
                    a.sin6_scope_id,
                )))
            }
            libc::AF_INET => {
                // SAFETY: as above, for IPv4.
                let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in) };
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                    u16::from_be(a.sin_port),
                )))
            }
            _ => None,
        }
    }
}

/// Platforms without `IPV6_PKTINFO` support here: never enabled, so the
/// kernel picks the reply's source address.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod pktinfo {
    use super::Local6;
    use hbb_common::tokio::net::UdpSocket;
    use std::{io, net::SocketAddr};
    pub(super) fn enable(_: &UdpSocket) -> bool {
        false
    }
    pub(super) fn recv(
        _: &UdpSocket,
        _: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Local6>)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub(super) fn send(_: &UdpSocket, _: &[u8], _: SocketAddr, _: Local6) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Receive loop of the relay's UDP socket: routes datagrams to sessions by
/// source address and starts a session for each valid hello.
pub async fn serve(
    udp: Arc<UdpSocket>,
    blocked: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    out: mpsc::Sender<Accepted>,
) {
    let udp = Arc::new(RelaySocket::new(udp));
    let mut sessions: HashMap<SocketAddr, Entry> = HashMap::new();
    let lingering = Arc::new(Kept::default());
    let mut buf = vec![0u8; 2048];
    let mut last_sweep = Instant::now();
    let mut last_refusal: Option<Instant> = None;
    loop {
        let (n, addr, local) = match udp.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                // ICMP port-unreachable from a vanished client surfaces here
                // on some platforms; it is not fatal for the socket.
                log::debug!("relay udp recv_from: {}", e);
                continue;
            }
        };
        // On a dual-stack socket IPv4 clients arrive as ::ffff:a.b.c.d. Keys,
        // limits and logs use the plain IPv4 form; replies go to `wire`.
        let wire = addr;
        let addr = hbb_common::try_into_v4(addr);
        if last_sweep.elapsed() > Duration::from_secs(5) {
            sessions.retain(|_, e| !e.tx.is_closed());
            last_sweep = Instant::now();
        }
        let pkt = &buf[..n];
        if let Some(e) = sessions.get(&addr) {
            match e.tx.try_send(pkt.to_vec()) {
                Ok(()) => continue,
                // Full: drop the datagram, as the network would.
                Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    sessions.remove(&addr);
                }
            }
        }
        let Some(fec_k) = parse_hello(pkt) else {
            continue;
        };
        if fec_k > 0 && !fec_allowed() {
            continue;
        }
        let ip = addr.ip();
        if blocked(ip) {
            continue;
        }
        sessions.retain(|_, e| !e.tx.is_closed());
        let recent = recent_from(sessions.values().map(|e| (e.ip, e.created)), ip);
        let live = live_from(sessions.values().map(|e| e.ip), ip);
        if sessions.len() >= MAX_SESSIONS || recent >= PER_IP_NEW || live >= PER_IP_LIVE {
            // Anyone can send hellos: one line a minute.
            if last_refusal.map_or(true, |t| t.elapsed() > Duration::from_secs(60)) {
                last_refusal = Some(Instant::now());
                log::warn!(
                    "relay udp: refusing a session from {} ({} live, {} from it, {} new from it; logged once a minute)",
                    addr,
                    sessions.len(),
                    live,
                    recent
                );
            }
            continue;
        }
        let (tx, rx) = mpsc::channel(SESSION_QUEUE);
        sessions.insert(
            addr,
            Entry {
                tx,
                ip,
                created: Instant::now(),
            },
        );
        tokio::spawn(session(
            udp.clone(),
            addr,
            Reply {
                to: wire,
                from: local,
            },
            fec_k,
            pkt.to_vec(),
            rx,
            out.clone(),
            lingering.clone(),
        ));
    }
}

/// KCP settings for relay legs.
pub(crate) fn kcp_factory() -> kcp_sys::endpoint::KcpConfigFactory {
    // Same tuning as the client's QrdKcpOpts default (turbo, resend 2,
    // 10 ms tick).
    Box::new(|conv| {
        let mut c = kcp_sys::ffi_safe::KcpConfig::new_turbo(conv);
        c.resend = Some(2);
        c.interval = Some(10);
        c
    })
}

/// One KCP leg over UDP: feeds the (FEC-decoded) datagrams into a KCP
/// endpoint, pumps its output back to `peer`, and hands the resulting
/// stream to the relay's pairing via `out`.
#[allow(clippy::too_many_arguments)]
async fn session(
    udp: Arc<RelaySocket>,
    peer: SocketAddr,
    wire: Reply,
    fec_k: u8,
    first: Vec<u8>,
    rx: mpsc::Receiver<Vec<u8>>,
    out: mpsc::Sender<Accepted>,
    lingering: Arc<Kept>,
) {
    let mut endpoint = KcpEndpoint::new();
    endpoint.set_kcp_config_factory(kcp_factory());
    endpoint.run().await;
    let input = endpoint.input_sender();
    let Some(output) = endpoint.output_receiver() else {
        return;
    };
    let (stop_tx, stop_rx) = oneshot::channel();
    let mut dec = FecDecoder::new();
    for d in dec.push(&first, fec_k > 0) {
        if d.len() >= KCP_HDR {
            let _ = input.send(BytesMut::from(&d[..]).into()).await;
        }
    }
    let rtt = LegRtt::new();
    let line = Line::new();
    tokio::spawn(pump(
        udp,
        wire,
        fec_k,
        rx,
        input,
        output,
        stop_rx,
        dec,
        rtt.clone(),
        line.clone(),
    ));
    let conn_id = match tokio::time::timeout(ACCEPT_TIMEOUT, endpoint.accept()).await {
        Ok(Ok(c)) => c,
        _ => {
            log::debug!("relay udp: handshake from {} did not complete", peer);
            let _ = stop_tx.send(());
            return;
        }
    };
    line.begin(conn_id);
    let ok = endpoint
        .conn_data(&conn_id)
        .map(|d| d.len() == 5 && &d[..4] == HELLO && d[4] == fec_k)
        .unwrap_or(false);
    let Some(stream) = (if ok {
        kcp_sys::stream::KcpStream::new(&endpoint, conn_id)
    } else {
        None
    }) else {
        let _ = stop_tx.send(());
        return;
    };
    let stream = Ending {
        inner: stream,
        line: line.clone(),
        quiet: None,
        waited: 0,
        taken: 0,
    };
    let stream = FramedStream(
        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
        peer,
        None,
        0,
    );
    let guard = SessionGuard {
        kept: Some((endpoint, stop_tx)),
        line,
        source: crate::conngate::source_key(peer.ip()),
        lingering,
    };
    let _ = out
        .send(Accepted {
            stream,
            addr: peer,
            fec_k,
            guard,
            rtt,
        })
        .await;
}

/// The way into kcp-sys. It takes nothing while it waits for room in its output, so whoever waits
/// for it has to go on emptying that; otherwise both wait for good.
///
/// 交给 kcp-sys 的入口。它在等输出队列有空位时不会再收，所以等它的一方必须继续取走输出，否则两边永远互等。
struct Intake {
    to: KcpPakcetSender,
    waiting: VecDeque<KcpPacket>,
}

impl Intake {
    fn new(to: KcpPakcetSender) -> Self {
        Self {
            to,
            waiting: VecDeque::new(),
        }
    }

    fn give(&mut self, d: &[u8]) {
        self.waiting.push_back(BytesMut::from(d).into());
        while let Some(p) = self.waiting.pop_front() {
            if let Err(mpsc::error::TrySendError::Full(p)) = self.to.try_send(p) {
                self.waiting.push_front(p);
                break;
            }
        }
    }

    /// Nothing waits: the socket may be read.
    fn is_free(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Hands over one that waits, as soon as there is room. May be dropped at any time.
    async fn pass_on(&mut self) {
        let Ok(room) = self.to.reserve().await else {
            self.waiting.clear();
            return;
        };
        if let Some(p) = self.waiting.pop_front() {
            room.send(p);
        }
    }
}

/// The last datagram of a session, the FIN, is sent again for this long, until the client has said
/// that it knows ([`END_KNOWN`]). It used to go out twice in a row, and a receive buffer that is full
/// loses both; the port is closed then, so nobody answers the other end, which noticed only after a
/// minute. An end up to b81 does not say so, and gets all of these.
///
/// 会话最后的数据报（FIN）在这段时间内反复发送，直到对方表示已收到（[`END_KNOWN`]）。原来只是连发两份，
/// 接收缓冲满时会一起丢；此时端口已关，没有谁再应答，对方要一分钟后才发现。b81 及以前的一端不会表示，会收到全部。
const END_REPEAT: Duration = Duration::from_secs(1);
/// The first gap; each is twice the one before.
const END_GAP: Duration = Duration::from_millis(15);
/// The answer to a FIN: a PONG, which every version ignores, with this payload.
const END_KNOWN: &[u8] = b"QEND";

/// How often a session's SYN is answered again, and the least time between two answers. The source
/// address may be forged until the handshake is done, so the answers must stay few and small. A
/// client repeats its SYN after 50, 100, 200, ... up to 800 ms: about 15 within `ACCEPT_TIMEOUT`.
///
/// 一个会话的 SYN 最多重答几次，以及两次之间至少隔多久。握手完成之前，来源地址可能是伪造的，所以应答要少而小。
/// 客户端按 50、100、200……最长 800 毫秒的间隔重发 SYN，在 `ACCEPT_TIMEOUT` 之内约 15 次。
const SYN_AGAIN_MAX: u32 = 20;
const SYN_AGAIN_GAP: Duration = Duration::from_millis(40);

/// How long sending to a client may go on failing, with nothing coming from it, before its session
/// is given up. One error means little: a queue that is full for a moment, a route that is gone for
/// a moment, or an ICMP message about a single datagram. KCP sends again what was lost.
///
/// 持续发不出去、又收不到该客户端的任何内容时，多久之后放弃会话。单次错误说明不了什么：发送队列一时满了、路由短暂
/// 消失，或某一个数据报引来的 ICMP。丢掉的内容 KCP 会重发。
const FAILING_MAX: Duration = Duration::from_secs(3);

/// Moves datagrams between the shared socket and one session's KCP endpoint,
/// adding / removing the FEC layer.
#[allow(clippy::too_many_arguments)]
async fn pump(
    udp: Arc<RelaySocket>,
    peer: Reply,
    fec_k: u8,
    mut rx: mpsc::Receiver<Vec<u8>>,
    input: KcpPakcetSender,
    mut output: KcpPacketReceiver,
    mut stop: oneshot::Receiver<()>,
    mut dec: FecDecoder,
    rtt: LegRtt,
    line: Arc<Line>,
) {
    let fec = fec_k > 0;
    let mut enc = FecEncoder::new(fec_k);
    let flush = Duration::from_millis(FEC_FLUSH_MS);
    let mut flush_at: Option<tokio::time::Instant> = None;
    // Leg timing: this leg's KCP header, learnt from our own output, and its timer.
    let mut hdr: Option<[u8; 12]> = None;
    let mut input = Intake::new(input);
    // Since when sending has failed, with nothing coming in.
    let mut failing: Option<tokio::time::Instant> = None;
    let mut timer = LegTimer::new();
    let mut closing = Closing::default();
    // The answer to the client's SYN, when it went out last, and how often it went out again.
    let mut syn_ack: Option<(Vec<u8>, tokio::time::Instant, u32)> = None;
    // The FIN, or the RST in its place, when it goes out again, and the gap after that.
    let mut again: Option<(Vec<u8>, tokio::time::Instant, Duration)> = None;
    loop {
        let sleep = async {
            match flush_at {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        // Datagrams this turn wants to send, through the FEC layer.
        let mut send: Vec<Vec<u8>> = Vec::new();
        tokio::select! {
            _ = &mut stop => {
                // It has waited long enough. Clients after b81 read on.
                if let Some(fin) = closing.release(true) {
                    let (pkt, _) = enc.push(&fin);
                    for _ in 0..2 {
                        let _ = udp.send_to(&pkt, peer.to, peer.from).await;
                    }
                } else if let Some(h) = hdr.filter(|_| line.is_left()) {
                    // It has not got everything, and must not wait a minute to find out.
                    // 客户端没有收全，也不该过一分钟才发现。
                    let mut rst = h.to_vec();
                    rst.extend_from_slice(&[F_RST, 0]);
                    let pkt = FecEncoder::alone(&rst, fec_k);
                    for _ in 0..2 {
                        let _ = udp.send_to(&pkt, peer.to, peer.from).await;
                    }
                }
                break;
            }
            Some(data) = output.recv() => {
                let data: KcpPacket = data;
                let mut data = data.inner();
                if line.answers(&mut data) {
                    input.give(&data);
                    continue;
                }
                let mine = line.is_mine(&data);
                if data.len() >= KCP_HDR && data[FLAG_AT] == SYN_FLAG | F_ACK {
                    syn_ack = Some((data.to_vec(), tokio::time::Instant::now(), 0));
                }
                if data.len() >= KCP_HDR && mine {
                    let mut h = [0u8; 12];
                    h.copy_from_slice(&data[..12]);
                    hdr = Some(h);
                }
                send.extend(match mine {
                    true => closing.out(data.to_vec(), &line),
                    false => Some(data.to_vec()),
                });
            }
            _ = tokio::time::sleep_until(closing.ask_at.unwrap_or(timer.next_at)), if closing.ask_at.is_some() => {
                send.extend(hdr.and_then(|h| closing.ask(&h)));
            }
            _ = tokio::time::sleep_until(again.as_ref().map_or(timer.next_at, |a| a.1)),
                if again.is_some() && !line.is(&line.end_known) =>
            {
                if let Some((end, at, gap)) = again.as_mut() {
                    send.push(end.clone());
                    *gap *= 2;
                    *at = tokio::time::Instant::now() + *gap;
                }
            }
            _ = tokio::time::sleep_until(timer.next_at), if hdr.is_some() => {
                if let Some(h) = hdr {
                    send.push(timer.ping(&h));
                }
            }
            _ = sleep => {
                flush_at = None;
                if let Some(p) = enc.finish() {
                    let _ = udp.send_to(&p, peer.to, peer.from).await;
                }
            }
            _ = input.pass_on(), if !input.is_free() => {}
            r = rx.recv(), if input.is_free() => {
                let Some(pkt) = r else { break };
                failing = None;
                *line.heard.lock().unwrap() = tokio::time::Instant::now();
                for d in dec.push(&pkt, fec) {
                    if d.len() < KCP_HDR {
                        continue;
                    }
                    if timer.on_reply(&d, &hdr, &rtt.own) {
                        continue;
                    }
                    if let Some(r) = probe_reply(&d, rtt.peer_ms()) {
                        send.push(r);
                        continue;
                    }
                    if d[FLAG_AT] == SYN_FLAG && line.conn.get().is_none() {
                        // Sent again: the answer was lost, and kcp-sys gives none twice. At most
                        // one datagram for each, without parity and smaller than the SYN, so
                        // repeating a SYN from a forged address brings no more than was sent. The
                        // first SYN brings much more: PINGs follow its answer until the handshake
                        // times out. Measured, for a single SYN: 13 times its bytes, 26 times with
                        // FEC 4. The same up to b81; only `PER_IP_NEW` limits the total.
                        // SYN 又来一次，说明应答丢了，而 kcp-sys 不会再答。每个 SYN 最多答一个数据报，不带
                        // 校验包，也比 SYN 小，所以用伪造的来源地址反复发 SYN，回出的不会比收到的多。首个 SYN
                        // 引出的多得多：应答之后还会发 PING，直到握手超时。只发 1 个 SYN 时实测回出 13 倍的
                        // 字节，FEC 4 时 26 倍。b81 及以前相同；总量只靠 `PER_IP_NEW` 限制。
                        if let Some((a, at, times)) =
                            syn_ack.as_mut().filter(|(a, ..)| a[..12] == d[..12])
                        {
                            if *times < SYN_AGAIN_MAX && at.elapsed() >= SYN_AGAIN_GAP {
                                *times += 1;
                                *at = tokio::time::Instant::now();
                                let pkt = FecEncoder::alone(a, fec_k);
                                let _ = udp.send_to(&pkt, peer.to, peer.from).await;
                            }
                            continue;
                        }
                    }
                    closing.note_in(&d);
                    if !line.note_in(&d) {
                        if d[FLAG_AT] & F_FIN != 0 && line.is(&line.peer_fin) {
                            let mut known = d[..KCP_HDR].to_vec();
                            known[FLAG_AT] = F_PING | F_PONG;
                            known.extend_from_slice(END_KNOWN);
                            send.push(known);
                        }
                        continue;
                    }
                    input.give(&d);
                }
                if closing.fin.is_some() {
                    send.extend(closing.release(line.is_over()));
                }
            }
        }
        let mut dead = false;
        for data in send {
            let (pkt, parity) = enc.push(&data);
            if let Err(e) = udp.send_to(&pkt, peer.to, peer.from).await {
                let since = failing.get_or_insert_with(tokio::time::Instant::now);
                if since.elapsed() >= FAILING_MAX && !line.is(&line.peer_fin) {
                    log::debug!("relay udp {}: given up: {e}", peer.to);
                    dead = true;
                    break;
                }
            }
            if let Some(p) = parity {
                let _ = udp.send_to(&p, peer.to, peer.from).await;
                flush_at = None;
            } else if fec && flush_at.is_none() {
                flush_at = Some(tokio::time::Instant::now() + flush);
            }
            let end =
                data[FLAG_AT] & F_FIN != 0 || (data[FLAG_AT] & F_RST != 0 && line.is(&line.cut));
            if end && !line.is(&line.fin_sent) {
                // Up to b81 nobody asks for it again if it is lost.
                let _ = udp.send_to(&pkt, peer.to, peer.from).await;
                again = Some((data, tokio::time::Instant::now() + END_GAP, END_GAP));
                line.set(&line.fin_sent);
            }
        }
        if dead {
            break;
        }
    }
    if dec.repaired > 0 {
        log::debug!(
            "relay udp {}: FEC repaired {} datagrams without retransmission",
            peer.to,
            dec.repaired
        );
    }
}

// ---------------------------------------------------------------------------
// XOR FEC, copied from QRDesk `src/kcp_stream.rs`. Keep the two in
// step: `fec_wire_vector` below and its twin in the client pin the format.
//   [0xF1][group u16 BE][index u8][count u8] payload
// index < count: data; index == count: parity = XOR of (len u16 BE || data).
// ---------------------------------------------------------------------------

const FEC_MAGIC: u8 = 0xF1;
const FEC_HDR: usize = 5;
const FEC_FLUSH_MS: u64 = 5;
const FEC_KEEP_GROUPS: usize = 64;

/// Adds one XOR parity datagram per group of `k` data datagrams.
pub(crate) struct FecEncoder {
    k: u8,
    group: u16,
    count: u8,
    parity: Vec<u8>,
}

impl FecEncoder {
    /// An encoder with group size `k` (0 = FEC off, datagrams pass through).
    pub(crate) fn new(k: u8) -> Self {
        Self {
            k,
            group: 0,
            count: 0,
            parity: Vec::new(),
        }
    }

    fn hdr(group: u16, index: u8, count: u8) -> [u8; FEC_HDR] {
        let g = group.to_be_bytes();
        [FEC_MAGIC, g[0], g[1], index, count]
    }

    /// Frames `data` in a group of its own that never gets a parity. The number is random, to be
    /// far from the groups of the session.
    fn alone(data: &[u8], k: u8) -> Vec<u8> {
        if k == 0 {
            return data.to_vec();
        }
        [&Self::hdr(hbb_common::rand::random(), 0, k), data].concat()
    }

    /// Frames `data`; returns it and, when a group completes, its parity datagram.
    pub(crate) fn push(&mut self, data: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
        if self.k == 0 {
            return (data.to_vec(), None);
        }
        let mut out = Vec::with_capacity(FEC_HDR + data.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.k));
        out.extend_from_slice(data);
        xor_into(&mut self.parity, data);
        self.count += 1;
        let parity = if self.count >= self.k {
            self.finish()
        } else {
            None
        };
        (out, parity)
    }

    /// Parity for a partly filled group (flushed after a short idle).
    pub(crate) fn finish(&mut self) -> Option<Vec<u8>> {
        if self.count == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(FEC_HDR + self.parity.len());
        out.extend_from_slice(&Self::hdr(self.group, self.count, self.count));
        out.extend_from_slice(&self.parity);
        self.parity.clear();
        self.count = 0;
        self.group = self.group.wrapping_add(1);
        Some(out)
    }
}

/// XORs a 2-byte big-endian length plus `data` into the parity accumulator,
/// growing it as needed (so payloads of different lengths can be recovered).
fn xor_into(acc: &mut Vec<u8>, data: &[u8]) {
    let need = 2 + data.len();
    if acc.len() < need {
        acc.resize(need, 0);
    }
    let l = (data.len() as u16).to_be_bytes();
    acc[0] ^= l[0];
    acc[1] ^= l[1];
    for (a, b) in acc[2..].iter_mut().zip(data) {
        *a ^= *b;
    }
}

#[derive(Default)]
struct FecGroup {
    data: HashMap<u8, Vec<u8>>,
    parity: Option<(u8, Vec<u8>)>,
    repaired: bool,
}

/// Recovers one lost datagram per group from its parity.
pub(crate) struct FecDecoder {
    groups: VecDeque<(u16, FecGroup)>,
    repaired: u64,
}

impl FecDecoder {
    /// An empty decoder.
    pub(crate) fn new() -> Self {
        Self {
            groups: Default::default(),
            repaired: 0,
        }
    }

    /// The FEC group `id`, created if new; only the newest `FEC_KEEP_GROUPS` are
    /// kept.
    fn group(&mut self, id: u16) -> &mut FecGroup {
        if let Some(i) = self.groups.iter().position(|g| g.0 == id) {
            return &mut self.groups[i].1;
        }
        if self.groups.len() >= FEC_KEEP_GROUPS {
            self.groups.pop_front();
        }
        self.groups.push_back((id, FecGroup::default()));
        &mut self.groups.back_mut().unwrap().1
    }

    /// Takes one received datagram; returns the payloads now deliverable.
    pub(crate) fn push(&mut self, pkt: &[u8], fec: bool) -> Vec<Vec<u8>> {
        if !fec {
            return vec![pkt.to_vec()];
        }
        if pkt.len() <= FEC_HDR || pkt[0] != FEC_MAGIC {
            return vec![];
        }
        let id = u16::from_be_bytes([pkt[1], pkt[2]]);
        let (index, count) = (pkt[3], pkt[4]);
        let body = &pkt[FEC_HDR..];
        let mut out = Vec::new();
        let g = self.group(id);
        if index < count {
            if g.data.contains_key(&index) {
                return out;
            }
            g.data.insert(index, body.to_vec());
            out.push(body.to_vec());
        } else if index == count && g.parity.is_none() {
            g.parity = Some((count, body.to_vec()));
        } else {
            return out;
        }
        if !g.repaired {
            if let Some((count, parity)) = &g.parity {
                if g.data.len() + 1 == *count as usize {
                    let mut acc = parity.clone();
                    for d in g.data.values() {
                        xor_into(&mut acc, d);
                    }
                    if acc.len() >= 2 {
                        let len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
                        if len > 0 && 2 + len <= acc.len() {
                            let missing = (0..*count).find(|i| !g.data.contains_key(i));
                            if let Some(m) = missing {
                                let d = acc[2..2 + len].to_vec();
                                g.data.insert(m, d.clone());
                                g.repaired = true;
                                out.push(d);
                                self.repaired += 1;
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A leg that has ended waits for a client that is there, not for one that is gone.
    #[tokio::test(start_paused = true)]
    async fn a_leg_that_has_ended_waits_for_a_client_that_is_there() {
        let took = |line: Arc<Line>| async move {
            let start = tokio::time::Instant::now();
            line.delivered().await;
            start.elapsed().as_secs()
        };
        assert_eq!(took(Line::new()).await, LINGER_SILENCE.as_secs());
        let line = Line::new();
        let l = line.clone();
        let client = tokio::spawn(async move {
            loop {
                tokio::time::sleep(LEG_GAP).await;
                *l.heard.lock().unwrap() = tokio::time::Instant::now();
            }
        });
        assert_eq!(took(line).await, LINGER_MAX.as_secs());
        client.abort();
        let line = Line::new();
        line.set(&line.fin_sent);
        assert_eq!(took(line).await, 0);
    }

    /// Legs whose clients are there. `moves`: they take something every second.
    #[derive(Default)]
    struct Legs {
        lingering: Arc<Kept>,
        stops: Vec<(char, oneshot::Receiver<()>)>,
    }

    impl Legs {
        async fn end(&mut self, source: char, count: usize, moves: bool) {
            for _ in 0..count {
                let (tx, rx) = oneshot::channel();
                let line = Line::new();
                let l = line.clone();
                tokio::spawn(async move {
                    while Arc::strong_count(&l) > 1 {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        *l.heard.lock().unwrap() = tokio::time::Instant::now();
                        if moves {
                            *l.moved.lock().unwrap() = tokio::time::Instant::now();
                        }
                    }
                });
                self.stops.push((source, rx));
                drop(SessionGuard {
                    kept: Some((KcpEndpoint::new(), tx)),
                    line,
                    source: source.to_string(),
                    lingering: self.lingering.clone(),
                });
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        /// How many of a source are still kept.
        fn left(&mut self, source: char) -> usize {
            self.stops.retain_mut(|s| s.1.try_recv().is_err());
            self.stops.iter().filter(|s| s.0 == source).count()
        }
    }

    /// Clients that take nothing: one source cannot push out what another waits for, and has a limit
    /// of its own.
    #[tokio::test(start_paused = true)]
    async fn one_source_does_not_push_out_the_last_part_of_another() {
        let mut legs = Legs::default();
        // Before all the others, so the oldest.
        legs.end('a', 3, false).await;
        legs.end('b', 60, false).await;
        tokio::time::sleep(LINGER_STALLED).await;
        legs.end('c', 1, false).await;
        assert_eq!(['a', 'b', 'c'].map(|s| legs.left(s)), [3, 60, 1]);
        legs.end('b', 4, false).await;
        assert_eq!(legs.left('a'), 3);
        // The last four, and as many of the older ones as it may have.
        assert_eq!(legs.left('b'), LINGER_PER_SOURCE);
        // Many sources with a little each: the largest gives way.
        for source in 'd'..='n' {
            legs.end(source, 3, false).await;
        }
        assert_eq!(legs.left('a'), 3);
        assert!(legs.left('b') < LINGER_PER_SOURCE);
        assert!(legs.lingering.waiting().len() <= LINGER_SESSIONS);
        tokio::time::sleep(LINGER_MAX * 2).await;
        assert!(legs.lingering.waiting().is_empty());
    }

    /// Clients that still take the last part keep their place, several devices behind one address
    /// too, up to half of the table.
    #[tokio::test(start_paused = true)]
    async fn a_leg_that_still_delivers_keeps_its_place() {
        let mut legs = Legs::default();
        legs.end('a', 60, true).await;
        tokio::time::sleep(LINGER_STALLED).await;
        legs.end('b', 60, true).await;
        assert_eq!(['a', 'b'].map(|s| legs.left(s)), [60, 60]);
        legs.end('c', 10, true).await;
        assert_eq!(legs.left('c'), 10);
        assert_eq!(legs.left('a') + legs.left('b'), LINGER_SESSIONS_HARD - 10);
    }

    /// Many sources with one leg each that takes nothing cannot push out those of one address that
    /// still deliver, also when they all come at once.
    #[tokio::test(start_paused = true)]
    async fn many_that_stand_still_do_not_push_out_who_delivers() {
        for wait in [LINGER_STALLED, Duration::ZERO] {
            for others in [80, 100, 200] {
                let mut legs = Legs::default();
                legs.end('a', 40, true).await;
                for n in 0..others {
                    // Some time apart, so that what delivers has moved since.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    if n == others / 2 {
                        tokio::time::sleep(wait).await;
                    }
                    legs.end(char::from_u32(0x4e00 + n).unwrap(), 1, false)
                        .await;
                }
                assert_eq!(legs.left('a'), 40, "{others}, {wait:?}");
                assert!(legs.lingering.waiting().len() <= LINGER_SESSIONS_HARD);
            }
        }
    }

    struct Leg {
        client: kcp_sys::stream::KcpStream,
        _endpoint: KcpEndpoint,
        /// The client's way to the network.
        pump: tokio::task::JoinHandle<()>,
        relay: FramedStream,
        guard: SessionGuard,
    }

    async fn leg() -> Leg {
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = relay.local_addr().unwrap();
        let (tx, mut legs) = mpsc::channel(1);
        tokio::spawn(serve(relay, |_| false, tx));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.connect(addr).await.unwrap();
        let mut endpoint = KcpEndpoint::new();
        endpoint.set_kcp_config_factory(kcp_factory());
        endpoint.run().await;
        let input = endpoint.input_sender();
        let mut output = endpoint.output_receiver().unwrap();
        let pump = tokio::spawn(async move {
            let mut buf = vec![0; 2048];
            loop {
                tokio::select! {
                    Some(d) = output.recv() => { udp.send(&d.inner()).await.ok(); }
                    Ok(n) = udp.recv(&mut buf) => {
                        input.send(BytesMut::from(&buf[..n]).into()).await.ok();
                    }
                    else => break,
                }
            }
        });
        let hello = [&HELLO[..], &[0]].concat().into();
        let conn = endpoint.connect(Duration::from_secs(20), 0, 0, hello);
        let client = kcp_sys::stream::KcpStream::new(&endpoint, conn.await.unwrap());
        let Accepted { stream, guard, .. } = legs.recv().await.unwrap();
        Leg {
            client: client.unwrap(),
            _endpoint: endpoint,
            pump,
            relay: stream,
            guard,
        }
    }

    /// The client has sent all and left, and the other leg takes nothing for more than a minute: then
    /// kcp-sys used to drop what waited, and the relay took that for a proper end.
    #[tokio::test]
    async fn a_long_pause_after_the_end_loses_nothing() {
        const ALL: usize = 700;
        let mut leg = leg().await;
        // Each a frame of 900 bytes.
        let frame = [&[0x11, 0x0e][..], &[5; 900]].concat();
        for _ in 0..ALL {
            tokio::io::AsyncWriteExt::write_all(&mut leg.client, &frame)
                .await
                .unwrap();
        }
        tokio::io::AsyncWriteExt::shutdown(&mut leg.client)
            .await
            .unwrap();
        let line = leg.guard.line.clone();
        let over = async {
            while !line.is(&line.peer_fin) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), over)
            .await
            .unwrap();
        leg.pump.abort();
        assert_eq!(leg.relay.next().await.unwrap().unwrap().len(), 900);
        tokio::time::sleep(Duration::from_secs(75)).await;
        let mut got = 1;
        while let Some(b) = leg.relay.next().await {
            assert_eq!(b.unwrap().len(), 900);
            got += 1;
        }
        assert_eq!(got, ALL);
    }

    /// A busy machine: the client's FIN is here, and KCP takes longer than usual to hand over what came
    /// before it. The relay passes that on first; if it never comes, that is no proper end.
    #[tokio::test]
    async fn an_end_waits_for_what_kcp_still_has() {
        let one = |comes: bool| async move {
            let mut leg = leg().await;
            // Noted, but KCP has not got it: the first segment, 1 + 60 bytes, and the FIN.
            let mut d = vec![0; KCP_HDR + KCP_SEGMENT + 61];
            d[KCP_HDR + 4] = KCP_PUSH;
            d[KCP_HDR + 20] = 61;
            let line = leg.guard.line.clone();
            let conn = *line.conn.get().unwrap();
            line.came.lock().unwrap().note(conn, &d);
            line.set(&line.peer_fin);
            let (first, _) = tokio::join!(leg.relay.next(), async {
                tokio::time::sleep(END_QUIET * 8).await;
                if comes {
                    let frame = [&[60 << 2][..], &[5; 60]].concat();
                    tokio::io::AsyncWriteExt::write_all(&mut leg.client, &frame)
                        .await
                        .unwrap();
                }
            });
            if comes {
                assert_eq!(first.unwrap().unwrap().len(), 60);
                assert!(leg.relay.next().await.is_none());
                assert_eq!(line.came.lock().unwrap().bytes, 61);
            } else {
                let kind = first.map(|r| r.unwrap_err().kind());
                assert_eq!(kind, Some(std::io::ErrorKind::UnexpectedEof));
            }
        };
        tokio::join!(one(true), one(false));
    }

    /// What counts as progress: the client has got more of the session's own data.
    #[test]
    fn progress_is_what_the_client_has_got() {
        let line = Line::new();
        let mut d = vec![0; KCP_HDR + KCP_SEGMENT];
        d[FLAG_AT] = F_DATA | F_ACK;
        line.begin(Line::conn_of(&d).unwrap());
        let start = *line.moved.lock().unwrap();
        let mut says = |una: u32, conn: u8| {
            d[0] = conn;
            d[KCP_HDR + 16..KCP_HDR + 20].copy_from_slice(&una.to_le_bytes());
            assert!(line.note_in(&d));
            *line.moved.lock().unwrap()
        };
        assert_eq!(says(0, 0), start);
        assert_eq!(says(9, 1), start, "another connection");
        let first = says(5, 0);
        assert!(first > start);
        assert_eq!(says(5, 0), first);
        assert_eq!(says(4, 0), first);
        assert!(says(6, 0) > first);
    }

    /// b45 fix: on a wildcard IPv6 socket the destination of each datagram is
    /// learnt, and a reply sent from it reaches a connected client.
    #[tokio::test]
    async fn replies_from_the_address_the_client_used() {
        let Ok(srv) = UdpSocket::bind("[::]:0").await else {
            return;
        };
        let port = srv.local_addr().unwrap().port();
        let srv = RelaySocket::new(Arc::new(srv));
        let Ok(cli) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        cli.connect(("::1", port)).await.unwrap();
        cli.send(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from, local) =
            tokio::time::timeout(Duration::from_secs(2), srv.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"ping");
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            assert_eq!(local.map(|l| l.addr), Some(std::net::Ipv6Addr::LOCALHOST));
        }
        srv.send_to(b"pong", from, local).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"pong");
        // IPv4 through the same dual-stack socket: no pinning, plain send. A Mac also gives out a
        // port that a socket at 127.0.0.1 has, and then that one gets it all: so several tries.
        for _ in 0..10 {
            let srv = RelaySocket::new(Arc::new(UdpSocket::bind("[::]:0").await.unwrap()));
            let port = srv.udp.local_addr().unwrap().port();
            let Ok(c4) = UdpSocket::bind("127.0.0.1:0").await else {
                return;
            };
            c4.connect(("127.0.0.1", port)).await.unwrap();
            c4.send(b"v4").await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), srv.recv_from(&mut buf));
            let Ok(got) = got.await else { continue };
            let (_, from, local) = got.unwrap();
            assert!(local.is_none());
            srv.send_to(b"ok", from, local).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), c4.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"ok");
            return;
        }
        panic!("nothing arrives over IPv4");
    }

    #[test]
    fn new_sessions_are_counted_per_64() {
        let now = Instant::now();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let live: Vec<(IpAddr, Instant)> = (1..=8)
            .map(|i| (ip(&format!("2001:db8:5:6::{i}")), now))
            .chain([(ip("2001:db8:5:7::1"), now), (ip("198.51.100.4"), now)])
            .collect();
        // A ninth address of the same /64 counts the eight before it.
        assert_eq!(
            recent_from(live.iter().copied(), ip("2001:db8:5:6::ffff")),
            PER_IP_NEW
        );
        assert_eq!(recent_from(live.iter().copied(), ip("2001:db8:5:7::2")), 1);
        assert_eq!(
            recent_from(live.iter().copied(), ip("::ffff:198.51.100.4")),
            1
        );
        assert_eq!(recent_from(live.iter().copied(), ip("198.51.100.5")), 0);
        let ips = || live.iter().map(|(a, _)| *a);
        assert_eq!(live_from(ips(), ip("2001:db8:5:6::ffff")), 8);
        assert_eq!(live_from(ips(), ip("198.51.100.4")), 1);
    }

    /// The same vector is asserted in QRDesk `kcp_stream.rs`
    /// (`fec_tests::fec_wire_vector`); a change on one side fails both.
    #[test]
    fn fec_wire_vector() {
        let mut enc = FecEncoder::new(2);
        let (a, p0) = enc.push(b"abc");
        let (b, p1) = enc.push(b"de");
        assert_eq!(a, [0xF1, 0, 0, 0, 2, b'a', b'b', b'c']);
        assert_eq!(b, [0xF1, 0, 0, 1, 2, b'd', b'e']);
        assert!(p0.is_none());
        // parity = (00 03 'a' 'b' 'c') ^ (00 02 'd' 'e' 00)
        assert_eq!(
            p1.unwrap(),
            [0xF1, 0, 0, 2, 2, 0, 1, b'a' ^ b'd', b'b' ^ b'e', b'c']
        );
    }

    #[test]
    fn single_loss_is_repaired() {
        let data: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 50 + i as usize * 31]).collect();
        for lost in 0..4 {
            let mut enc = FecEncoder::new(4);
            let mut dec = FecDecoder::new();
            let mut wire = vec![];
            for d in &data {
                let (p, par) = enc.push(d);
                wire.push(p);
                wire.extend(par);
            }
            let mut got = vec![];
            for (i, p) in wire.iter().enumerate() {
                if i != lost {
                    got.extend(dec.push(p, true));
                }
            }
            got.sort();
            let mut want = data.clone();
            want.sort();
            assert_eq!(got, want);
            assert_eq!(dec.repaired, 1);
        }
    }

    fn syn(k: u8) -> Vec<u8> {
        let mut p = vec![7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, SYN_FLAG, 0];
        p.extend_from_slice(HELLO);
        p.push(k);
        p
    }

    #[test]
    fn hello_parsing() {
        assert_eq!(parse_hello(&syn(0)), Some(0));
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(4)).0), Some(4));
        // FEC header and hello disagree on k.
        let mut enc = FecEncoder::new(4);
        assert_eq!(parse_hello(&enc.push(&syn(3)).0), None);
        // Plain hello that claims FEC.
        assert_eq!(parse_hello(&syn(4)), None);
        // Not a SYN.
        let mut p = syn(0);
        p[12] = 0x08;
        assert_eq!(parse_hello(&p), None);
        // Wrong magic, short, empty.
        let mut p = syn(0);
        p[KCP_HDR] = b'X';
        assert_eq!(parse_hello(&p), None);
        assert_eq!(parse_hello(&[0xF1, 0, 0, 0, 1]), None);
        assert_eq!(parse_hello(&[]), None);
    }
}
