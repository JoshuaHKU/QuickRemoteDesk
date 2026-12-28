//! KCP over UDP as a `Stream`: upstream's plain wrapper (`accept` / `connect`) and, LOCAL FORK,
//! the tuned sessions of candidates and relay legs (`accept_fast` / `connect_qrd_data`) with an
//! XOR error-correction layer and a path probe under KCP.
//!
//! `KcpStream` owns the task that pumps datagrams: dropping it stops the pump, so it has to live
//! as long as the `Stream` made with it. Where the last bytes count, drop the `Stream` first and
//! then call [`KcpStream::finish`]. Nothing here authenticates the peer; callers do that with
//! their own preamble and the session's encryption.
//!
//! 把 UDP 上的 KCP 包装成 `Stream`：上游的普通封装（`accept` / `connect`），以及本项目为
//! 候选直连和中继段增加的调优会话（`accept_fast` / `connect_qrd_data`），KCP 之下多一层
//! XOR 纠错和路径探测。
//!
//! 收发数据报的任务归 `KcpStream` 所有，丢弃它收发就停止，所以它必须和配套的 `Stream`
//! 活得一样久。最后一段数据不能丢时，先丢弃 `Stream`，再调用 [`KcpStream::finish`]。这里不验证对方
//! 身份，由调用方的前导信息和会话加密负责。

use crate::qrd_kept;
use hbb_common::{
    anyhow,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::task::AtomicWaker,
    log,
    tcp::{DynTcpStream, FramedStream},
    tokio::{
        self,
        io::{AsyncRead, AsyncWrite, ReadBuf},
        net::UdpSocket,
        sync::{mpsc, oneshot, Notify},
        time::{sleep, sleep_until, Instant, Sleep},
    },
    tokio_util, ResultType, Stream,
};
use kcp_sys::{
    endpoint::{ConnId, KcpEndpoint},
    packet_def::{KcpPacket, KcpPacketHeader},
    stream,
};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    task::{ready, Context, Poll},
    time::Duration,
};

const FLAG_AT: usize = 12;
const FLAG_SYN: u8 = 0x01;
const FLAG_ACK: u8 = 0x02;
const FLAG_FIN: u8 = 0x04;
const FLAG_DATA: u8 = 0x08;
const FLAG_RST: u8 = 0x10;

/// After the other end's FIN: with nothing more to read for this long, everything has been read.
const END_QUIET: Duration = Duration::from_millis(100);
/// What KCP has got but not handed over is waited for so long at most, see [`Came`].
const END_STUCK: Duration = Duration::from_secs(5);
/// Far more than the window, so that no datagram can make [`Came`] grow.
const CAME_AHEAD: u32 = 4096;
const KCP_PUSH: u8 = 81;
/// [`KcpStream::finish`]: the other end has not been heard for this long, so it is gone. One that
/// is only slow to read may send nothing but kcp-sys' ping every ten seconds, and one of those may
/// be lost.
///
/// 对方这么久没有任何动静，就是已经离开。只是读得慢的对方，线上可能只剩 kcp-sys 每十秒一次的 PING，而且可能
/// 丢掉一个。
const FINISH_SILENCE: Duration = Duration::from_secs(25);
/// [`KcpStream::finish`]: the most it takes.
const FINISH_MAX: Duration = Duration::from_secs(120);
/// For the datagrams on their way and their parity.
const FINISH_LAST: Duration = Duration::from_millis(30);

/// The last datagrams of a session, the FIN above all, are sent again for this long, until the other
/// end has said that it knows ([`END_KNOWN`]). They used to go out twice in a row, and a receive
/// buffer that is full loses both; the port is closed then, so nobody answers the other end, which
/// noticed only after a minute. An end up to b81 does not say so, and gets all of them.
///
/// 会话最后的数据报（主要是 FIN）在这段时间内反复发送，直到对方表示已收到（[`END_KNOWN`]）。原来只是连发两份，
/// 接收缓冲满时会一起丢；此时端口已关，没有谁再应答，对方要一分钟后才发现。b81 及以前的一端不会表示，会收到全部。
const END_REPEAT: Duration = Duration::from_secs(1);
/// The first gap; each is twice the one before.
const END_GAP: Duration = Duration::from_millis(15);
/// The answer to a FIN: a PONG, which every version ignores, with this payload.
const END_KNOWN: &[u8] = b"QEND";

/// kcp-sys sends each part of the handshake once. The SYN, and at the listening end the SYN-ACK, go
/// out again after this long until the other end has answered; each gap is twice the one before,
/// up to [`HAND_GAP_MAX`]. An end up to b81 passes over a repeated one, so against it only a lost
/// SYN is made up for: it does not send its SYN-ACK again.
///
/// 握手的每一步 kcp-sys 只发一次。对方应答之前，SYN（监听一端是 SYN-ACK）按这个间隔重发，每次加倍，最长
/// [`HAND_GAP_MAX`]。b81 及以前的一端会忽略重复的包，所以对它只能补上丢失的 SYN：它不会重发 SYN-ACK。
const HAND_GAP: Duration = Duration::from_millis(50);
const HAND_GAP_MAX: Duration = Duration::from_millis(800);

/// How long the socket may go on failing, with nothing coming in, before a session is given up. One
/// error means little: a queue that is full for a moment, a route that is gone for a moment, or an
/// ICMP message about a single datagram. KCP sends again what was lost.
///
/// 套接字持续出错、又收不到任何内容时，多久之后放弃会话。单次错误说明不了什么：发送队列一时满了、路由短暂
/// 消失，或某一个数据报引来的 ICMP。丢掉的内容 KCP 会重发。
const FAILING_MAX: Duration = Duration::from_secs(3);

/// While the other end's receive window is shut it is asked for after this long, then after twice as
/// long each time, up to [`SHUT_GAP_MAX`]. The other end says only once that the window is open again;
/// kcp-sys asks only after 7 s, and the session stood still for so long when that datagram was lost.
/// Every version answers. At most two small datagrams a second each way, for as long as the other end
/// reads nothing. The relay does the same (`relay_udp.rs`).
///
/// 对方的接收窗口关着时，过这么久询问一次，之后间隔每次加倍，最长 [`SHUT_GAP_MAX`]。窗口重新打开时，对方只通知
/// 一次；而 kcp-sys 要 7 秒后才询问，那个数据报一丢，会话就停这么久。所有版本都会应答。对方一直不读时，每个方向
/// 每秒最多两个很小的数据报。中继也这样做（`relay_udp.rs`）。
const SHUT_GAP: Duration = Duration::from_millis(100);
const SHUT_GAP_MAX: Duration = Duration::from_millis(500);
/// A KCP segment: conv u32, cmd u8, frg u8, wnd u16, ts u32, sn u32, una u32, len u32, all LE.
const KCP_SEGMENT: usize = 24;
const KCP_ASK_WINDOW: u8 = 83;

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
        let mut rest = d.get(PROBE_HDR..).unwrap_or_default();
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

/// What is needed to ask for the other end's window.
#[derive(Default)]
struct Window {
    /// The latest segment header sent. The question repeats what it said about this end.
    segment: Option<[u8; KCP_SEGMENT]>,
    /// While the window is shut: when to ask next, and the gap before that.
    ask: Option<(Instant, Duration)>,
    /// The first segment number the other end has not got.
    una: u32,
    /// The first one that has not been sent.
    next: u32,
}

impl Window {
    /// `s` begins a datagram that goes out. If more segments follow in it, the last ones are not
    /// counted, which does no harm.
    fn sent(&mut self, s: [u8; KCP_SEGMENT]) {
        self.segment = Some(s);
        let after = u32::from_le_bytes([s[12], s[13], s[14], s[15]]).wrapping_add(1);
        if s[4] == KCP_PUSH && (after.wrapping_sub(self.next) as i32) > 0 {
            self.next = after;
        }
    }

    /// Whether the other end has yet to get something that was sent, or has no room for more.
    fn is_open(&self) -> bool {
        self.ask.is_some() || (self.next.wrapping_sub(self.una) as i32) > 0
    }
}

/// The part of the handshake that waits for its answer.
struct Hand {
    datagram: Vec<u8>,
    at: Instant,
    gap: Duration,
}

/// How a session ends, as its pump sees it.
///
/// kcp-sys sends its FIN once, after the other end has acknowledged all data. When a FIN or an RST
/// comes in it stops reading, even if acknowledged data still waits for a slow reader. So neither
/// is passed on once the session is up: the reader takes what is there and then sees the end.
///
/// An RST means one of two things. An end that has closed answers every PING with one, and has sent
/// its FIN before: nothing is missing. One without a FIN comes from an end that does not know the
/// session (any more), and then the reader is told that the end is not a proper one. To keep the
/// two apart, this end answers with its FIN again once that is out ([`Line::note_out`]); up to b81
/// it was an RST.
///
/// 会话怎样结束，由收发任务记录。kcp-sys 在对方确认全部数据之后发一次 FIN；收到 FIN 或 RST 就停止读取，哪怕
/// 已确认的数据还在等读得慢的一方。所以会话建立之后，这两种都不交给它：读取方先读完已有的数据，再看到结束。
///
/// RST 有两种含义。已经关闭的一端对每个 PING 都回 RST，而它之前发过 FIN：什么都没有少。没有 FIN 的 RST 来自
/// 不认识（或不再认识）这条会话的一端，这时要让读取方知道不是正常结束。为了能区分，本端的 FIN 发出之后，改用
/// 重发 FIN 来应答（见 [`Line::note_out`]）；b81 及以前回的是 RST。
struct Line {
    udp: Arc<UdpSocket>,
    fec_k: u8,
    /// This connection's KCP header (conv + session ids), learnt from our own packets.
    hdr: Mutex<Option<[u8; FLAG_AT]>>,
    /// The session, once the handshake is over.
    conn: OnceLock<ConnId>,
    hand: Mutex<Option<Hand>>,
    /// The connection a FIN came for before that.
    early_fin: Mutex<Option<ConnId>>,
    window: Mutex<Window>,
    came: Mutex<Came>,
    /// The stream was dropped in the middle of writing, so the session cannot end properly.
    cut: AtomicBool,
    /// Our FIN is out: the other end has all our data.
    fin_sent: AtomicBool,
    /// The other end has got our FIN.
    end_known: AtomicBool,
    peer_fin: AtomicBool,
    /// An RST came, see above.
    peer_rst: AtomicBool,
    /// The pump has stopped. Nothing comes or goes any more.
    stopped: AtomicBool,
    heard: Mutex<Instant>,
    /// Since when the socket only reports errors.
    failing: Mutex<Option<Instant>>,
    changed: Notify,
    /// Moves when the other end says that it has got more.
    progress: qrd_kept::Progress,
    /// The same, but nothing else moves it.
    taken: qrd_kept::Progress,
    reader: AtomicWaker,
    writer: AtomicWaker,
    #[cfg(test)]
    seen: Arc<diag::Seen>,
}

impl Line {
    fn new(udp: Arc<UdpSocket>, fec_k: u8) -> Arc<Self> {
        Arc::new(Self {
            fec_k,
            hdr: Default::default(),
            conn: OnceLock::new(),
            hand: Default::default(),
            early_fin: Default::default(),
            window: Default::default(),
            came: Default::default(),
            cut: AtomicBool::new(false),
            fin_sent: AtomicBool::new(false),
            end_known: AtomicBool::new(false),
            peer_fin: AtomicBool::new(false),
            peer_rst: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            heard: Mutex::new(Instant::now()),
            failing: Default::default(),
            changed: Notify::new(),
            progress: Default::default(),
            taken: Default::default(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
            #[cfg(test)]
            seen: diag::Seen::new(&udp),
            udp,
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

    /// The socket has reported an error; whether to give up, see [`FAILING_MAX`].
    fn failed(&self, what: &str, e: &std::io::Error) -> bool {
        #[cfg(test)]
        self.seen.error(what, e);
        let mut since = self.failing.lock().unwrap();
        if since.is_none() {
            log::debug!("KCP: {what}: {e}");
        }
        // One that has left refuses everything; what has come from it is still to be read.
        let over = since.get_or_insert_with(Instant::now).elapsed() >= FAILING_MAX
            && !self.is(&self.peer_fin);
        if over {
            log::info!("KCP: given up, the socket keeps failing: {what}: {e}");
        }
        over
    }

    /// What became of sending a datagram; whether to give up. Every kind of datagram counts: the
    /// system tells of a refusal once, to whichever comes next.
    ///
    /// 发送一个数据报的结果，返回是否该放弃。每种数据报都要算：被拒绝的消息系统只报一次，报给紧接着的那次操作。
    fn sent(&self, res: std::io::Result<usize>) -> bool {
        res.is_err_and(|e| self.failed("send", &e))
    }

    /// A datagram has come in.
    fn works(&self) {
        *self.failing.lock().unwrap() = None;
    }

    /// Which connection a datagram belongs to. One endpoint may see several: a SYN that is answered
    /// late is sent again as another connection, and what comes for the first must not touch the
    /// second.
    ///
    /// 数据报属于哪条连接。一个端点可能见到几条：SYN 的应答来得太晚时，会以另一条连接重发，发给前一条的内容
    /// 不能影响后一条。
    fn conn_of(d: &[u8]) -> Option<ConnId> {
        let header = d.get(..PROBE_HDR)?;
        Some(ConnId::from(&KcpPacket::from(BytesMut::from(header))))
    }

    /// The handshake is over, and `conn` is the session.
    fn begin(&self, conn: ConnId) {
        let early = self.early_fin.lock().unwrap();
        self.conn.set(conn).ok();
        *self.hand.lock().unwrap() = None;
        if *early == Some(conn) {
            self.set(&self.peer_fin);
        }
    }

    /// Notes a datagram about to go out; whether it is the FIN. An RST after the FIN becomes the FIN
    /// once more: kcp-sys answers a PING so, and the other end may not have got the first one.
    ///
    /// 记下即将发出的数据报，返回它是不是 FIN。FIN 之后的 RST 改成再发一次 FIN：那是 kcp-sys 对 PING 的
    /// 应答，而对方也许没收到前一个 FIN。
    fn note_out(&self, d: &mut BytesMut) -> bool {
        #[cfg(test)]
        self.seen.datagram(d, true);
        let Some(hdr) = d.first_chunk::<FLAG_AT>() else {
            return false;
        };
        if d.get(FLAG_AT).is_some_and(|f| f & FLAG_SYN != 0) {
            *self.hand.lock().unwrap() = Some(Hand {
                datagram: d.to_vec(),
                at: Instant::now() + HAND_GAP,
                gap: HAND_GAP,
            });
        }
        let mut known = self.hdr.lock().unwrap();
        if *known != Some(*hdr) {
            if self
                .conn
                .get()
                .is_some_and(|c| Self::conn_of(d) != Some(*c))
            {
                return false;
            }
            *known = Some(*hdr);
        }
        let flags = d.get(FLAG_AT).copied().unwrap_or_default();
        if flags & FLAG_RST != 0 && self.is(&self.fin_sent) {
            d[FLAG_AT] = FLAG_FIN;
            d.truncate(PROBE_HDR);
        }
        if flags & FLAG_DATA != 0 {
            if let Some(s) = d[PROBE_HDR.min(d.len())..].first_chunk() {
                self.window.lock().unwrap().sent(*s);
            }
        }
        flags & FLAG_FIN != 0
    }

    /// Notes what a datagram of the session says about the other end's window.
    fn note_window(&self, d: &[u8]) {
        let Some(s) = d.get(PROBE_HDR..PROBE_HDR + KCP_SEGMENT) else {
            return;
        };
        let mut window = self.window.lock().unwrap();
        // How far the other end has got everything.
        let una = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        if (una.wrapping_sub(window.una) as i32) > 0 {
            window.una = una;
            self.progress.moved();
            self.taken.moved();
        }
        if s[6..8] != [0, 0] {
            window.ask = None;
        } else if window.ask.is_none() {
            window.ask = Some((Instant::now() + SHUT_GAP, SHUT_GAP));
        }
    }

    /// Notes a datagram that came in; false if kcp-sys must not see it.
    fn note_in(&self, d: &[u8]) -> bool {
        #[cfg(test)]
        self.seen.datagram(d, false);
        *self.heard.lock().unwrap() = Instant::now();
        let flags = d.get(FLAG_AT).copied().unwrap_or_default();
        let (fin, rst) = (flags & FLAG_FIN != 0, flags & FLAG_RST != 0);
        if flags == PROBE_PING | PROBE_PONG && d[PROBE_HDR..] == *END_KNOWN {
            if self.conn.get().copied() == Self::conn_of(d) {
                self.set(&self.end_known);
            }
            return false;
        }
        if flags & (PROBE_PING | PROBE_PONG) == 0 {
            // Anything but the other end's own SYN again answers what we have sent.
            let conn = Self::conn_of(d);
            if let (true, Some(conn)) = (flags & FLAG_DATA != 0, conn) {
                if self.conn.get().map_or(true, |c| *c == conn) {
                    self.came.lock().unwrap().note(conn, d);
                }
            }
            let mut hand = self.hand.lock().unwrap();
            let answered = |h: &Hand| flags != FLAG_SYN && Self::conn_of(&h.datagram) == conn;
            if hand.as_ref().is_some_and(answered) {
                *hand = None;
            }
            drop(hand);
            if flags & FLAG_DATA != 0 && self.conn.get().copied() == conn {
                self.note_window(d);
            }
            if flags == FLAG_SYN | FLAG_ACK && self.conn.get().copied() == conn {
                // Our answer to it was lost.
                self.send_bare(FLAG_ACK | FLAG_DATA, &[]);
                return false;
            }
        }
        if flags == PROBE_PING && d.len() == PROBE_HDR && self.conn.get().is_none() {
            // It may overtake the SYN. kcp-sys would answer with an RST, as it does not know the
            // connection yet, and that ends the other end's handshake. Another PING comes in 10 s.
            // PING 可能赶在 SYN 前面到。kcp-sys 这时还不认识这条连接，会回 RST，使对方的握手失败。
            // 10 秒后还会有下一个 PING。
            return false;
        }
        if !fin && !rst {
            return true;
        }
        let conn = Self::conn_of(d);
        let mut early = self.early_fin.lock().unwrap();
        match self.conn.get() {
            Some(mine) if conn == Some(*mine) => {
                self.set(if fin { &self.peer_fin } else { &self.peer_rst });
                if fin {
                    self.send_bare(PROBE_PING | PROBE_PONG, END_KNOWN);
                }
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

    /// Nothing more comes from the other end.
    fn is_over(&self) -> bool {
        self.is(&self.peer_fin) || self.is(&self.peer_rst) || self.is(&self.stopped)
    }

    /// kcp-sys drops a connection, with all that nobody has read, once nothing has come for a minute. The
    /// other end leaves when it is done, while the reader here may pause for longer. So then kcp-sys gets
    /// the answer to its PING from here. True: `d` is that answer now, and is not to go out.
    ///
    /// kcp-sys 一分钟收不到任何内容，就丢掉连接和还没读走的部分。对方发完就离开，而本端读的一方可能暂停更久，
    /// 所以这时由本端应答 kcp-sys 的 PING。返回 true：`d` 已改成这个应答，不要发出去。
    fn answers(&self, d: &mut [u8]) -> bool {
        let ping = d.len() == PROBE_HDR && d[FLAG_AT] == PROBE_PING;
        if !ping || !self.is_over() || self.conn.get().copied() != Self::conn_of(d) {
            return false;
        }
        d[FLAG_AT] = PROBE_PING | PROBE_PONG;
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
            "the other end is gone",
        ))
    }

    /// Sends a datagram of the session without the pump and kcp-sys.
    fn send_bare(&self, flags: u8, payload: &[u8]) {
        let Some(hdr) = *self.hdr.lock().unwrap() else {
            return;
        };
        self.send_alone(&[&hdr[..], &[flags, 0], payload].concat());
    }

    /// Sends a whole KCP datagram, in an error correction group of its own.
    fn send_alone(&self, datagram: &[u8]) {
        let mut d = Vec::with_capacity(FEC_HDR + datagram.len());
        if self.fec_k > 0 {
            // Far from those the pump uses.
            let group = hbb_common::rand::random();
            d.extend_from_slice(&FecEncoder::hdr(group, 0, self.fec_k));
        }
        d.extend_from_slice(datagram);
        #[cfg(test)]
        self.seen.datagram(datagram, true);
        if let Err(e) = self.udp.try_send(&d) {
            if e.kind() != std::io::ErrorKind::WouldBlock {
                self.failed("send", &e);
            }
        }
    }

    /// Sends the part of the handshake that is not answered again, whenever it is time. Never
    /// returns; may be dropped at any time.
    async fn repeat_hand(&self) {
        loop {
            let at = self.hand.lock().unwrap().as_ref().map(|h| h.at);
            let Some(at) = at else {
                // A new one goes out through the pump, which then calls this again.
                return std::future::pending().await;
            };
            sleep_until(at).await;
            let datagram = {
                let mut hand = self.hand.lock().unwrap();
                let Some(h) = hand.as_mut().filter(|h| h.at <= Instant::now()) else {
                    continue;
                };
                h.gap = (h.gap * 2).min(HAND_GAP_MAX);
                h.at = Instant::now() + h.gap;
                h.datagram.clone()
            };
            self.send_alone(&datagram);
        }
    }

    /// Asks for the other end's window whenever it is time, see [`SHUT_GAP`]. Never returns; may be
    /// dropped at any time.
    async fn ask_window(&self) {
        loop {
            let ask = self.window.lock().unwrap().ask;
            let Some((at, _)) = ask.filter(|_| !self.is_over()) else {
                // What changes this comes in through the pump, which then calls this again.
                return std::future::pending().await;
            };
            sleep_until(at).await;
            let question = {
                let mut window = self.window.lock().unwrap();
                let Some((at, gap)) = window.ask.as_mut().filter(|a| a.0 <= Instant::now()) else {
                    continue;
                };
                *gap = (*gap * 2).min(SHUT_GAP_MAX);
                *at = Instant::now() + *gap;
                window.segment.map(|mut s| {
                    s[4..6].copy_from_slice(&[KCP_ASK_WINDOW, 0]);
                    // Neither time, number nor content.
                    s[8..16].fill(0);
                    s[20..].fill(0);
                    s
                })
            };
            if let Some(s) = question {
                self.send_bare(FLAG_DATA | FLAG_ACK, &s);
            }
        }
    }

    /// Sends the end again and again, see [`END_REPEAT`].
    async fn repeat_end(&self, flags: u8) {
        let last = Instant::now() + END_REPEAT;
        let mut gap = END_GAP;
        loop {
            let next = last.min(Instant::now() + gap);
            while !self.is_over() && !self.is(&self.end_known) {
                tokio::select! {
                    _ = self.changed.notified() => {}
                    _ = sleep_until(next) => break,
                }
            }
            // One that is over itself waits for nothing.
            if next >= last || self.is_over() || self.is(&self.end_known) {
                return;
            }
            self.send_bare(flags, &[]);
            gap *= 2;
        }
    }

    /// Without the pump: tells the other end that this one is gone. It would notice only after a
    /// minute otherwise. An RST, not a FIN, as it may not have got everything.
    ///
    /// 不经收发任务，直接告诉对方本端已离开；否则对方要一分钟后才发现。发的是 RST 而不是 FIN，因为对方可能
    /// 没有收全。
    fn hang_up(self: &Arc<Self>) {
        // The pump may have stopped first, as when the runtime ends.
        if self.is(&self.peer_fin) || self.is(&self.peer_rst) || self.is(&self.fin_sent) {
            return;
        }
        for _ in 0..2 {
            self.send_bare(FLAG_RST, &[]);
        }
        // Nobody answers an RST, and the pump that would hear it stops.
        let line = self.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let mut gap = END_GAP;
                while gap < END_REPEAT / 2 {
                    sleep(gap).await;
                    line.send_bare(FLAG_RST, &[]);
                    gap *= 2;
                }
            });
        }
    }
}

/// The way into kcp-sys. It takes nothing while it waits for room in its output, so whoever waits
/// for it has to go on emptying that; otherwise both wait for good.
///
/// 交给 kcp-sys 的入口。它在等输出队列有空位时不会再收，所以等它的一方必须继续取走输出，否则两边永远互等。
struct Intake {
    to: mpsc::Sender<KcpPacket>,
    waiting: VecDeque<KcpPacket>,
}

impl Intake {
    fn new(to: mpsc::Sender<KcpPacket>) -> Self {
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

/// Marks the line when the pump ends, however it ends.
struct Pumping(Arc<Line>);

impl Drop for Pumping {
    fn drop(&mut self) {
        #[cfg(test)]
        self.0.seen.at("the pump has ended");
        self.0.set(&self.0.stopped);
    }
}

/// The byte stream of a session, which ends as described at [`Line`].
struct Ending {
    inner: stream::KcpStream,
    line: Arc<Line>,
    /// Runs while the session is over and nothing more has come.
    quiet: Option<Pin<Box<Sleep>>>,
    /// How often it has run out while KCP still had something.
    waited: u32,
    /// How much has been read.
    taken: u64,
    /// Something is to be written that KCP has not taken.
    writing: bool,
}

/// Whether what `stream` sent gets through, if it runs over KCP.
pub fn progress(stream: &Stream) -> Option<qrd_kept::Progress> {
    stream.carrier::<Ending>().map(|e| e.line.progress.clone())
}

/// The other end takes what was sent as long as it does not stand still for longer. On a line that is
/// full it says nothing new until a lost datagram has come again, and that took 250 ms and more.
///
/// 对方停住不超过这么久，就算还在接收。线路占满时，丢失的数据报重新到达之前，对方的确认不会前进，实测会超过
/// 250 毫秒。
pub const STILL_TAKES: Duration = Duration::from_secs(1);
/// The same when it has got all that was sent, as more may follow in a moment.
/// 已发出的都已收齐时用这个：后面的内容可能马上就发。
pub const HAS_ALL: Duration = Duration::from_millis(200);

/// Tells whether the other end is still taking what `stream` has sent. Once it has got everything,
/// stood still or closed, the answer stays no. Only over KCP; the others do not tell, and then it is
/// always no. `limits`: [`STILL_TAKES`] and [`HAS_ALL`], longer in tests.
///
/// 判断对方是否还在接收 `stream` 发出的内容。一旦已收齐、停住过或已关闭，之后一直回答否。只有 KCP 能判断，
/// 其他承载一直回答否。`limits`：[`STILL_TAKES`] 和 [`HAS_ALL`]，测试里用更长的。
pub fn still_takes(
    stream: &Stream,
    limits: (Duration, Duration),
) -> impl Fn() -> bool + Send + Sync {
    let line = stream.carrier::<Ending>().map(|e| e.line.clone());
    let over = AtomicBool::new(line.is_none());
    let start = Instant::now();
    move || {
        let takes = |l: &Arc<Line>| {
            let limit = if l.window.lock().unwrap().is_open() {
                limits.0
            } else {
                limits.1
            };
            !l.is_over() && l.taken.last().max(start).elapsed() < limit
        };
        if !line.as_ref().is_some_and(takes) {
            over.store(true, Ordering::SeqCst);
        }
        !over.load(Ordering::SeqCst)
    }
}

/// Whoever drops the stream while it is writing has given up: the other end must not take what came
/// so far for everything.
///
/// 写到一半就丢弃流，说明已经放弃：不能让对方把已收到的部分当成全部。
impl Drop for Ending {
    fn drop(&mut self) {
        if self.writing {
            self.line.set(&self.line.cut);
        }
    }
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
            let quiet = self.quiet.get_or_insert_with(|| Box::pin(sleep(END_QUIET)));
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
        self.writing = false;
        if self.line.is(&self.line.peer_fin) {
            // Nobody reads it, nor makes room for more. The reader is about to see the end.
            // 已经没有人读，也不会再腾出空间；读取方马上会看到结束。
            return Poll::Ready(Ok(buf.len()));
        }
        if self.line.is_over() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.writing = res.is_pending();
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct KcpStream {
    _endpoint: KcpEndpoint,
    line: Arc<Line>,
    stop_sender: Option<oneshot::Sender<()>>,
    /// LOCAL FORK (1.9): path probe requests to the FEC pump; only the
    /// fast (candidate / relay) sessions have one.
    probe_tx: Option<mpsc::Sender<ProbeReq>>,
}

impl KcpStream {
    fn create_framed(
        stream: stream::KcpStream,
        local_addr: Option<SocketAddr>,
        line: Arc<Line>,
    ) -> Stream {
        let stream = Ending {
            inner: stream,
            line,
            quiet: None,
            waited: 0,
            taken: 0,
            writing: false,
        };
        Stream::Tcp(FramedStream(
            tokio_util::codec::Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
            local_addr.unwrap_or(config::Config::get_any_listen_addr(true)),
            None,
            0,
        ))
    }

    pub async fn accept(
        udp_socket: Arc<UdpSocket>,
        timeout: std::time::Duration,
        init_packet: Option<BytesMut>,
    ) -> ResultType<(Self, Stream)> {
        let mut endpoint = KcpEndpoint::new();
        endpoint.run().await;

        let (input, output) = (
            endpoint.input_sender(),
            endpoint
                .output_receiver()
                .ok_or_else(|| anyhow::anyhow!("Failed to get output receiver"))?,
        );
        let (stop_sender, stop_receiver) = oneshot::channel();
        let line = Line::new(udp_socket.clone(), 0);
        if let Some(packet) = init_packet {
            if packet.len() >= std::mem::size_of::<KcpPacketHeader>() && line.note_in(&packet) {
                input.send(packet.into()).await?;
            }
        }
        Self::kcp_io(line.clone(), input, output, stop_receiver).await;

        let conn_id = tokio::time::timeout(timeout, endpoint.accept()).await??;
        line.begin(conn_id);
        if let Some(stream) = stream::KcpStream::new(&endpoint, conn_id) {
            Ok((
                Self {
                    _endpoint: endpoint,
                    line: line.clone(),
                    stop_sender: Some(stop_sender),
                    probe_tx: None,
                },
                Self::create_framed(stream, udp_socket.local_addr().ok(), line),
            ))
        } else {
            Err(anyhow::anyhow!("Failed to create KcpStream"))
        }
    }

    pub async fn connect(
        udp_socket: Arc<UdpSocket>,
        timeout: std::time::Duration,
    ) -> ResultType<(Self, Stream)> {
        let mut endpoint = KcpEndpoint::new();
        endpoint.run().await;

        let (input, output) = (
            endpoint.input_sender(),
            endpoint
                .output_receiver()
                .ok_or_else(|| anyhow::anyhow!("Failed to get output receiver"))?,
        );
        let (stop_sender, stop_receiver) = oneshot::channel();
        let line = Line::new(udp_socket.clone(), 0);
        Self::kcp_io(line.clone(), input, output, stop_receiver).await;

        let conn_id = endpoint.connect(timeout, 0, 0, Bytes::new()).await?;
        line.begin(conn_id);
        if let Some(stream) = stream::KcpStream::new(&endpoint, conn_id) {
            Ok((
                Self {
                    _endpoint: endpoint,
                    line: line.clone(),
                    stop_sender: Some(stop_sender),
                    probe_tx: None,
                },
                Self::create_framed(stream, udp_socket.local_addr().ok(), line),
            ))
        } else {
            Err(anyhow::anyhow!("Failed to create KcpStream"))
        }
    }

    /// Ends the session properly: waits until the other end has everything that was sent. The
    /// `Stream` must have been dropped before. Returns at once if the other end has closed. If the
    /// stream was dropped in the middle of writing, the other end is told that something is missing.
    ///
    /// 正常结束会话：等对方收齐已发出的全部内容。调用前必须先丢弃 `Stream`。对方已先关闭时立即返回。如果流是
    /// 写到一半被丢弃的，就告诉对方少了内容。
    ///
    /// Only so many wait at a time, see `qrd_kept`; one that is given up hangs up.
    pub async fn finish(self) {
        let progress = &self.line.progress;
        if !qrd_kept::STREAMS.keep(progress, self.delivered()).await {
            log::info!(
                "KCP: too many sessions wait for their end, one that stands still is given up"
            );
        }
    }

    async fn delivered(&self) {
        let line = &self.line;
        if line.is(&line.cut) {
            // Dropping this hangs up.
            return;
        }
        let last = Instant::now() + FINISH_MAX;
        while !line.is_over() && !line.is(&line.fin_sent) {
            let gone = *line.heard.lock().unwrap() + FINISH_SILENCE;
            tokio::select! {
                // Keeps one notice, so none is missed between the check and here.
                _ = line.changed.notified() => {}
                _ = sleep_until(gone.min(last)) => {
                    if Instant::now() >= last || line.heard.lock().unwrap().elapsed() >= FINISH_SILENCE {
                        log::debug!("KCP: the other end did not take everything");
                        break;
                    }
                }
            }
        }
        if line.is(&line.fin_sent) {
            line.repeat_end(FLAG_FIN).await;
        }
        sleep(FINISH_LAST).await;
    }

    async fn kcp_io(
        line: Arc<Line>,
        input: mpsc::Sender<KcpPacket>,
        mut output: mpsc::Receiver<KcpPacket>,
        mut stop_receiver: oneshot::Receiver<()>,
    ) {
        let udp = line.udp.clone();
        tokio::spawn(async move {
            let pumping = Pumping(line);
            let line = &pumping.0;
            let mut input = Intake::new(input);
            let mut buf = vec![0; 1500];
            loop {
                tokio::select! {
                    _ = &mut stop_receiver => {
                        log::debug!("KCP io loop received stop signal");
                        break;
                    }
                    Some(data) = output.recv() => {
                        let mut data = data.inner();
                        if line.answers(&mut data) {
                            input.give(&data);
                            continue;
                        }
                        let fin = line.note_out(&mut data);
                        if line.sent(udp.send(&data).await) {
                            break;
                        }
                        if fin {
                            // Nobody asks for it again if it is lost.
                            line.sent(udp.send(&data).await);
                            line.set(&line.fin_sent);
                        }
                    }
                    _ = line.repeat_hand() => {}
                    _ = line.ask_window() => {}
                    _ = input.pass_on(), if !input.is_free() => {}
                    result = udp.recv_from(&mut buf), if input.is_free() => {
                        match result {
                            Ok((size, _)) => {
                                line.works();
                                if size < std::mem::size_of::<KcpPacketHeader>() {
                                    continue;
                                }
                                if !line.note_in(&buf[..size]) {
                                    continue;
                                }
                                input.give(&buf[..size]);
                            }
                            Err(e) => {
                                if line.failed("recv", &e) {
                                    break;
                                }
                                // Not in a tight loop, should it repeat at once.
                                sleep(Duration::from_millis(5)).await;
                            }
                        }
                    }
                    else => {
                        log::debug!("KCP endpoint input closed");
                        break;
                    }
                }
            }
        });
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.line.hang_up();
        if let Some(sender) = self.stop_sender.take() {
            let _ = sender.send(());
        }
    }
}

// ---------------------------------------------------------------------------
// LOCAL FORK (legacy 1.9): KCP for private-address candidates,
// with an XOR forward-error-correction layer under it.
//
// KCP alone keeps throughput on a lossy path (2.84 Mbps of 2.9 at 15 % loss
// each way in `qrd_candidates::tests::kcp_under_loss`), but every lost
// datagram still costs a retransmission round trip, and a frame is ~10
// datagrams: latency p50 172 ms, p99 497 ms. Parsec's ~20 ms on the same path
// comes from FEC. Here every `k` datagrams are followed by one parity
// datagram (XOR of the length-prefixed payloads), so one loss per group is
// repaired on arrival, without a round trip. A group that is not full after
// FEC_FLUSH_MS gets its parity early, so the tail of a frame is covered too.
//
// Wire format (both ends of a candidate KCP session are 1.9+, so it is never
// mixed with upstream's plain KCP):
//   [0xF1][group u16 BE][index u8][count u8] payload
// index < count: data (payload = KCP datagram);
// index == count: parity over `count` data datagrams,
//   payload = XOR of (len u16 BE || datagram), zero-padded to the longest.
// ---------------------------------------------------------------------------

// KCP 之下的前向纠错：每 k 个数据报后加一个 XOR 校验数据报，一组内丢一个可以在到达
// 时直接补回，不用等一次往返重传；一组没凑满时 FEC_FLUSH_MS 后提前发校验，一帧的
// 尾部也有保护。线上格式见上，两端必须都用这个格式，不与上游的普通 KCP 混用。
const FEC_MAGIC: u8 = 0xF1;
const FEC_HDR: usize = 5;
const FEC_FLUSH_MS: u64 = 5;
/// Groups kept for repair (by id, newest last).
const FEC_KEEP_GROUPS: usize = 64;

/// Parameters of a candidate KCP session.
#[derive(Debug, Clone, Copy)]
pub struct QrdKcpOpts {
    /// Data datagrams per parity datagram; 0 = no FEC.
    pub fec_k: u8,
    /// KCP fast-resend threshold (duplicate acks).
    pub resend: i32,
    /// KCP internal tick, ms.
    pub interval: i32,
}

impl Default for QrdKcpOpts {
    fn default() -> Self {
        Self {
            fec_k: 4,
            resend: 2,
            interval: 10,
        }
    }
}

impl QrdKcpOpts {
    /// Defaults, overridable with `qrd-kcp-fec` (0..=16) and
    /// `qrd-kcp-resend` (1..=5). Both ends must agree on whether FEC is on;
    /// the option is meant for experiments on paired test machines.
    ///
    /// 两端是否启用纠错必须一致，否则互相读不懂；这两个选项只供成对的测试机做实验。
    pub fn from_config() -> Self {
        let mut o = Self::default();
        if let Ok(k) = config::Config::get_option("qrd-kcp-fec").parse::<u8>() {
            o.fec_k = k.min(16);
        }
        if let Ok(r) = config::Config::get_option("qrd-kcp-resend").parse::<i32>() {
            o.resend = r.clamp(1, 5);
        }
        o
    }

    fn factory(self) -> kcp_sys::endpoint::KcpConfigFactory {
        Box::new(move |conv| {
            let mut c = kcp_sys::ffi_safe::KcpConfig::new_turbo(conv);
            c.resend = Some(self.resend);
            c.interval = Some(self.interval);
            c
        })
    }
}

/// Sender half of the FEC layer.
struct FecEncoder {
    k: u8,
    group: u16,
    count: u8,
    parity: Vec<u8>,
}

impl FecEncoder {
    fn new(k: u8) -> Self {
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

    /// Wraps one datagram; returns it, plus the parity datagram when this
    /// one completed a group. Without FEC (k = 0) the datagram is sent bare.
    fn push(&mut self, data: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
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

    /// Parity for the data sent so far in this group (possibly fewer than k),
    /// and start a new group. `None` if the group is empty.
    fn finish(&mut self) -> Option<Vec<u8>> {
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

/// XOR `len u16 BE || data` into `acc`, growing it as needed.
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
    /// index -> datagram (data only).
    data: std::collections::HashMap<u8, Vec<u8>>,
    /// (count, parity payload).
    parity: Option<(u8, Vec<u8>)>,
    repaired: bool,
}

/// Receiver half: passes data through at once and repairs a single loss per
/// group from its parity.
///
/// 收到的数据立即上交，不等整组；每组只能补回一个丢失的数据报，丢得更多就由 KCP 重传。
struct FecDecoder {
    groups: std::collections::VecDeque<(u16, FecGroup)>,
    repaired: u64,
}

impl FecDecoder {
    fn new() -> Self {
        Self {
            groups: Default::default(),
            repaired: 0,
        }
    }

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

    /// One received datagram -> the KCP datagrams to feed in (0, 1 or 2).
    fn push(&mut self, pkt: &[u8], fec: bool) -> Vec<Vec<u8>> {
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
        // Repair: parity present, exactly one data datagram missing.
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

// ---------------------------------------------------------------------------
// LOCAL FORK (legacy 1.9): path probe.
//
// kcp-sys answers a PING (flag 0x20) with a PONG (0x40) at the endpoint
// level, echoing the payload, for any established connection: the peer's
// application is not involved, so this works against every QRDesk
// candidate peer (96+) and against legacy server 1.9.1's relay. The probe sends
// `count` PINGs of `size` bytes, `gap` apart, below KCP (no retransmission),
// and reports how many came back and how fast: the raw round-trip loss and
// latency of the path, which KCP itself hides behind retransmissions.
//
// Relay far-leg round trip: legacy server 1.9.2's relay answers the probe itself and writes the
// round trip of the *other* leg of the relayed session into the reply
// (`PL || u32 BE ms` right after the sequence number), so the controller can
// add the two legs up. Other peers echo the padding unchanged.
// ---------------------------------------------------------------------------

// 路径探测：在 KCP 之下发一串 PING，量出路径本身的丢包和往返时间（KCP 的重传会把
// 它们掩盖掉）。对端应用不参与。中继会在回答里附上另一段的往返时间，两段可以相加。
const PROBE_HDR: usize = 14;
const PROBE_PING: u8 = 0x20;
const PROBE_PONG: u8 = 0x40;
const PROBE_MAGIC: &[u8; 4] = b"FRP1";
/// How long to wait for replies after the last probe left.
const PROBE_TAIL: std::time::Duration = std::time::Duration::from_millis(250);
/// Where a relay puts the other leg's round trip in its reply.
const PROBE_PEER_AT: usize = PROBE_HDR + 8;
const PROBE_PEER_UNKNOWN: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, Default)]
pub struct ProbeStats {
    pub sent: u32,
    pub received: u32,
    pub rtt_min_ms: u32,
    pub rtt_p50_ms: u32,
    pub rtt_p90_ms: u32,
    pub rtt_max_ms: u32,
    /// The far leg's round trip, as reported by a relay.
    pub peer_leg_ms: Option<u32>,
}

impl ProbeStats {
    /// Round-trip loss, 0.0..=1.0.
    pub fn loss(&self) -> f32 {
        if self.sent == 0 {
            return 1.0;
        }
        1.0 - self.received as f32 / self.sent as f32
    }

    /// Queueing under the probe's load: how far the slow replies fall
    /// behind the fastest one.
    pub fn queueing_ms(&self) -> u32 {
        self.rtt_p90_ms.saturating_sub(self.rtt_min_ms)
    }

    /// The typical round trip end to end: this leg plus, for a relay that
    /// reports it, the far leg. None when the far leg is unknown.
    pub fn end_to_end_ms(&self, relayed: bool) -> Option<u32> {
        if relayed {
            self.peer_leg_ms.map(|p| self.rtt_p50_ms + p)
        } else {
            Some(self.rtt_p50_ms)
        }
    }
}

pub struct ProbeReq {
    count: u32,
    size: usize,
    gap: std::time::Duration,
    reply: oneshot::Sender<Option<ProbeStats>>,
}

struct ProbeRun {
    req: ProbeReq,
    hdr: [u8; 12],
    sent_at: Vec<tokio::time::Instant>,
    rtts: Vec<u32>,
    got: Vec<bool>,
    next_at: tokio::time::Instant,
    peer_leg_ms: Option<u32>,
}

fn is_probe_reply(d: &[u8]) -> bool {
    d.len() >= PROBE_HDR + 8
        && d[12] & PROBE_PONG != 0
        && &d[PROBE_HDR..PROBE_HDR + 4] == PROBE_MAGIC
}

impl ProbeRun {
    fn new(req: ProbeReq, hdr: [u8; 12]) -> Self {
        let n = req.count as usize;
        Self {
            req,
            hdr,
            sent_at: Vec::with_capacity(n),
            rtts: Vec::with_capacity(n),
            got: vec![false; n],
            next_at: tokio::time::Instant::now(),
            peer_leg_ms: None,
        }
    }

    fn wake_at(&self) -> tokio::time::Instant {
        if (self.sent_at.len() as u32) < self.req.count {
            self.next_at
        } else {
            *self.sent_at.last().unwrap_or(&self.next_at) + PROBE_TAIL
        }
    }

    /// The next PING datagram, if any are left to send.
    fn next_probe(&mut self) -> Option<Vec<u8>> {
        let seq = self.sent_at.len() as u32;
        if seq >= self.req.count {
            return None;
        }
        let mut p = Vec::with_capacity(self.req.size.max(PROBE_HDR + 8));
        p.extend_from_slice(&self.hdr);
        p.push(PROBE_PING);
        p.push(0);
        p.extend_from_slice(PROBE_MAGIC);
        p.extend_from_slice(&seq.to_be_bytes());
        p.resize(self.req.size.max(PROBE_HDR + 8), 0x5a);
        self.sent_at.push(tokio::time::Instant::now());
        self.next_at += self.req.gap;
        Some(p)
    }

    fn is_done(&self) -> bool {
        self.sent_at.len() as u32 >= self.req.count && tokio::time::Instant::now() >= self.wake_at()
    }

    fn all_back(&self) -> bool {
        self.rtts.len() as u32 >= self.req.count
    }

    /// Consumes `d` if it is a reply to this probe.
    fn on_reply(&mut self, d: &[u8]) -> bool {
        if !is_probe_reply(d) || d[..12] != self.hdr {
            return is_probe_reply(d);
        }
        let seq = u32::from_be_bytes([d[18], d[19], d[20], d[21]]) as usize;
        if seq < self.sent_at.len() && !self.got[seq] {
            self.got[seq] = true;
            self.rtts
                .push(self.sent_at[seq].elapsed().as_millis() as u32);
        }
        if d.len() >= PROBE_PEER_AT + 6 && &d[PROBE_PEER_AT..PROBE_PEER_AT + 2] == b"PL" {
            let b = &d[PROBE_PEER_AT + 2..PROBE_PEER_AT + 6];
            let ms = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            if ms != PROBE_PEER_UNKNOWN {
                self.peer_leg_ms = Some(ms);
            }
        }
        true
    }

    fn finish(mut self) {
        self.rtts.sort_unstable();
        let n = self.rtts.len();
        let stats = ProbeStats {
            sent: self.sent_at.len() as u32,
            received: n as u32,
            rtt_min_ms: self.rtts.first().copied().unwrap_or(0),
            rtt_p50_ms: self.rtts.get(n / 2).copied().unwrap_or(0),
            rtt_p90_ms: self.rtts.get(n * 9 / 10).copied().unwrap_or(0),
            rtt_max_ms: self.rtts.last().copied().unwrap_or(0),
            peer_leg_ms: self.peer_leg_ms,
        };
        let _ = self.req.reply.send(Some(stats));
    }
}

impl KcpStream {
    /// Measure this session's path (quality-based path choice). `None` if the session has no
    /// probe support (upstream KCP) or has sent nothing yet.
    ///
    /// 量这条会话的路径质量。普通 KCP 会话、还没有发过数据的会话返回 `None`。
    pub async fn probe(
        &self,
        count: u32,
        size: usize,
        gap: std::time::Duration,
    ) -> Option<ProbeStats> {
        let tx = self.probe_tx.as_ref()?;
        let (reply, rx) = oneshot::channel();
        tx.send(ProbeReq {
            count,
            size,
            gap,
            reply,
        })
        .await
        .ok()?;
        let budget = gap * count + PROBE_TAIL + std::time::Duration::from_millis(500);
        tokio::time::timeout(budget, rx).await.ok()?.ok()?
    }
}

impl KcpStream {
    fn endpoint_with(opts: QrdKcpOpts) -> KcpEndpoint {
        let mut endpoint = KcpEndpoint::new();
        endpoint.set_kcp_config_factory(opts.factory());
        endpoint
    }

    /// Candidate session, controlled side. `first` is the raw first datagram
    /// (it fixed the peer, so `udp_socket` is already connected).
    ///
    /// `udp_socket` 必须已经 connect 到对方：之后只与发来第一个数据报的地址通信。
    pub async fn accept_fast(
        udp_socket: Arc<UdpSocket>,
        timeout: std::time::Duration,
        first: &[u8],
        opts: QrdKcpOpts,
    ) -> ResultType<(Self, Stream)> {
        let mut endpoint = Self::endpoint_with(opts);
        endpoint.run().await;
        let (input, output) = (
            endpoint.input_sender(),
            endpoint
                .output_receiver()
                .ok_or_else(|| anyhow::anyhow!("Failed to get output receiver"))?,
        );
        let (stop_sender, stop_receiver) = oneshot::channel();
        let mut dec = FecDecoder::new();
        let line = Line::new(udp_socket.clone(), opts.fec_k);
        for d in dec.push(first, opts.fec_k > 0) {
            if d.len() >= std::mem::size_of::<KcpPacketHeader>() && line.note_in(&d) {
                input.send(BytesMut::from(&d[..]).into()).await?;
            }
        }
        let (probe_tx, probe_rx) = mpsc::channel(1);
        Self::kcp_io_fec(line.clone(), input, output, stop_receiver, dec, probe_rx).await;
        let conn_id = tokio::time::timeout(timeout, endpoint.accept()).await??;
        line.begin(conn_id);
        let stream = stream::KcpStream::new(&endpoint, conn_id)
            .ok_or_else(|| anyhow::anyhow!("Failed to create KcpStream"))?;
        Ok((
            Self {
                _endpoint: endpoint,
                line: line.clone(),
                stop_sender: Some(stop_sender),
                probe_tx: Some(probe_tx),
            },
            Self::create_framed(stream, udp_socket.local_addr().ok(), line),
        ))
    }

    /// Candidate session, controller side (`udp_socket` connected to the
    /// candidate address).
    pub async fn connect_fast(
        udp_socket: Arc<UdpSocket>,
        timeout: std::time::Duration,
        opts: QrdKcpOpts,
    ) -> ResultType<(Self, Stream)> {
        Self::connect_qrd_data(udp_socket, timeout, 1, opts, Bytes::new()).await
    }

    /// `connect_fast` with connection data in the SYN (the relay's hello,
    /// 1.9 KCP relay legs) and up to `attempts` SYNs of `timeout` each: kcp-sys does not
    /// retransmit a SYN, so one lost datagram would otherwise fail the leg.
    ///
    /// kcp-sys 不重传 SYN，丢一个数据报整段就会失败，所以最多发 `attempts` 次。
    pub async fn connect_qrd_data(
        udp_socket: Arc<UdpSocket>,
        timeout: std::time::Duration,
        attempts: u32,
        opts: QrdKcpOpts,
        conn_data: Bytes,
    ) -> ResultType<(Self, Stream)> {
        let mut endpoint = Self::endpoint_with(opts);
        endpoint.run().await;
        let (input, output) = (
            endpoint.input_sender(),
            endpoint
                .output_receiver()
                .ok_or_else(|| anyhow::anyhow!("Failed to get output receiver"))?,
        );
        let (stop_sender, stop_receiver) = oneshot::channel();
        let (probe_tx, probe_rx) = mpsc::channel(1);
        let line = Line::new(udp_socket.clone(), opts.fec_k);
        Self::kcp_io_fec(
            line.clone(),
            input,
            output,
            stop_receiver,
            FecDecoder::new(),
            probe_rx,
        )
        .await;
        let mut conn_id = None;
        let mut last_err = None;
        for _ in 0..attempts.max(1) {
            match endpoint.connect(timeout, 0, 0, conn_data.clone()).await {
                Ok(c) => {
                    conn_id = Some(c);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let conn_id = match conn_id {
            Some(c) => c,
            None => {
                let _ = stop_sender.send(());
                return Err(anyhow::anyhow!("KCP connect failed: {:?}", last_err));
            }
        };
        line.begin(conn_id);
        let stream = stream::KcpStream::new(&endpoint, conn_id)
            .ok_or_else(|| anyhow::anyhow!("Failed to create KcpStream"))?;
        Ok((
            Self {
                _endpoint: endpoint,
                line: line.clone(),
                stop_sender: Some(stop_sender),
                probe_tx: Some(probe_tx),
            },
            Self::create_framed(stream, udp_socket.local_addr().ok(), line),
        ))
    }

    /// Starts the task that moves datagrams between the socket and the endpoint, through the
    /// error-correction layer, and runs path probes. It ends on `stop_receiver` (also when the
    /// sender is dropped) or on a socket error.
    ///
    /// 启动收发任务：在套接字与 KCP 端点之间搬运数据报，经过纠错层，并执行路径探测。收到
    /// 停止信号（发送端被丢弃也算）或套接字出错时结束。
    async fn kcp_io_fec(
        line: Arc<Line>,
        input: mpsc::Sender<KcpPacket>,
        mut output: mpsc::Receiver<KcpPacket>,
        mut stop_receiver: oneshot::Receiver<()>,
        mut dec: FecDecoder,
        mut probe_rx: mpsc::Receiver<ProbeReq>,
    ) {
        let udp = line.udp.clone();
        let fec_k = line.fec_k;
        let fec = fec_k > 0;
        tokio::spawn(async move {
            let pumping = Pumping(line);
            let line = &pumping.0;
            let mut input = Intake::new(input);
            let mut enc = FecEncoder::new(fec_k);
            let mut buf = vec![0; 2048];
            let flush = std::time::Duration::from_millis(FEC_FLUSH_MS);
            let mut flush_at: Option<tokio::time::Instant> = None;
            // 1.9 path probe.
            let mut probe: Option<ProbeRun> = None;
            loop {
                let flush_tick = async {
                    match flush_at {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                };
                let probe_tick = async {
                    match probe.as_ref().map(|p| p.wake_at()) {
                        Some(t) => tokio::time::sleep_until(t).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = &mut stop_receiver => break,
                    Some(req) = probe_rx.recv(), if probe.is_none() => {
                        let hdr = *line.hdr.lock().unwrap();
                        match hdr {
                            Some(h) => probe = Some(ProbeRun::new(req, h)),
                            None => { let _ = req.reply.send(None); }
                        }
                    }
                    _ = probe_tick => {
                        let mut finished = false;
                        if let Some(p) = probe.as_mut() {
                            if let Some(pkt) = p.next_probe() {
                                let (wire, parity) = enc.push(&pkt);
                                line.sent(udp.send(&wire).await);
                                if let Some(par) = parity {
                                    line.sent(udp.send(&par).await);
                                    flush_at = None;
                                } else if fec && flush_at.is_none() {
                                    flush_at = Some(tokio::time::Instant::now() + flush);
                                }
                            } else {
                                finished = p.is_done();
                            }
                        }
                        if finished {
                            if let Some(p) = probe.take() {
                                p.finish();
                            }
                        }
                    }
                    Some(data) = output.recv() => {
                        let mut data = data.inner();
                        if line.answers(&mut data) {
                            input.give(&data);
                            continue;
                        }
                        let fin = line.note_out(&mut data);
                        let (pkt, parity) = enc.push(&data);
                        #[cfg(test)]
                        line.seen.at("send");
                        let sent = udp.send(&pkt).await;
                        #[cfg(test)]
                        line.seen.at("select");
                        if line.sent(sent) {
                            break;
                        }
                        if let Some(p) = parity {
                            if line.sent(udp.send(&p).await) {
                                break;
                            }
                            flush_at = None;
                        } else if fec && flush_at.is_none() {
                            flush_at = Some(tokio::time::Instant::now() + flush);
                        }
                        if fin {
                            // Nobody asks for it again if it is lost. The parity does not help
                            // when its whole group is lost.
                            line.sent(udp.send(&pkt).await);
                            line.set(&line.fin_sent);
                        }
                    }
                    _ = flush_tick => {
                        flush_at = None;
                        if let Some(p) = enc.finish() {
                            if line.sent(udp.send(&p).await) {
                                break;
                            }
                        }
                    }
                    _ = line.repeat_hand() => {}
                    _ = line.ask_window() => {}
                    _ = input.pass_on(), if !input.is_free() => {}
                    result = udp.recv(&mut buf), if input.is_free() => {
                        match result {
                            Ok(size) => {
                                line.works();
                                for d in dec.push(&buf[..size], fec) {
                                    if d.len() < std::mem::size_of::<KcpPacketHeader>() {
                                        continue;
                                    }
                                    if let Some(p) = probe.as_mut() {
                                        if p.on_reply(&d) {
                                            continue;
                                        }
                                    } else if is_probe_reply(&d) {
                                        // A late reply to a finished probe.
                                        continue;
                                    }
                                    if !line.note_in(&d) {
                                        continue;
                                    }
                                    input.give(&d);
                                }
                                if probe.as_ref().map(|p| p.all_back()).unwrap_or(false) {
                                    if let Some(p) = probe.take() {
                                        p.finish();
                                    }
                                }
                            }
                            Err(e) => {
                                if line.failed("recv", &e) {
                                    break;
                                }
                                // Not in a tight loop, should it repeat at once.
                                sleep(Duration::from_millis(5)).await;
                            }
                        }
                    }
                }
            }
            if dec.repaired > 0 {
                log::info!(
                    "KCP FEC: {} datagrams repaired without retransmission",
                    dec.repaired
                );
            }
        });
    }
}

#[cfg(test)]
mod fec_tests {
    use super::*;

    /// The same vector is asserted in QRDeskServer `relay_udp.rs`
    /// (`tests::fec_wire_vector`): the relay speaks this format too (1.9 KCP relay legs).
    #[test]
    fn fec_wire_vector() {
        let mut enc = FecEncoder::new(2);
        let (a, p0) = enc.push(b"abc");
        let (b, p1) = enc.push(b"de");
        assert_eq!(a, [0xF1, 0, 0, 0, 2, b'a', b'b', b'c']);
        assert_eq!(b, [0xF1, 0, 0, 1, 2, b'd', b'e']);
        assert!(p0.is_none());
        assert_eq!(
            p1.unwrap(),
            [0xF1, 0, 0, 2, 2, 0, 1, b'a' ^ b'd', b'b' ^ b'e', b'c']
        );
    }

    #[test]
    fn any_single_loss_in_a_group_is_repaired() {
        let data: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 100 + i as usize * 37]).collect();
        for lost in 0..4 {
            let mut enc = FecEncoder::new(4);
            let mut dec = FecDecoder::new();
            let mut wire = vec![];
            for d in &data {
                let (p, par) = enc.push(d);
                wire.push(p);
                if let Some(par) = par {
                    wire.push(par);
                }
            }
            assert_eq!(wire.len(), 5);
            let mut got = vec![];
            for (i, p) in wire.iter().enumerate() {
                if i != lost {
                    got.extend(dec.push(p, true));
                }
            }
            got.sort();
            let mut want = data.clone();
            want.sort();
            assert_eq!(got, want, "lost {}", lost);
            assert_eq!(dec.repaired, 1);
        }
    }

    #[test]
    fn partial_group_parity_and_duplicates() {
        let mut enc = FecEncoder::new(4);
        let mut dec = FecDecoder::new();
        let (a, _) = enc.push(b"first datagram");
        let (b, _) = enc.push(b"second, longer datagram");
        let par = enc.finish().unwrap();
        // Lose `b`; parity of the partial group (count 2) repairs it.
        assert_eq!(dec.push(&a, true), vec![b"first datagram".to_vec()]);
        assert_eq!(dec.push(&a, true), Vec::<Vec<u8>>::new()); // duplicate
        assert_eq!(
            dec.push(&par, true),
            vec![b"second, longer datagram".to_vec()]
        );
        // Late arrival of the repaired datagram is a duplicate.
        assert!(dec.push(&b, true).is_empty());
        // Next group starts fresh.
        let (c, _) = enc.push(b"third");
        assert_eq!(dec.push(&c, true), vec![b"third".to_vec()]);
        // Garbage and two losses: nothing invented.
        assert!(dec.push(b"\x00junk", true).is_empty());
    }

    #[test]
    fn no_fec_passes_through() {
        let mut enc = FecEncoder::new(0);
        let (p, par) = enc.push(b"x");
        assert_eq!(p, b"x");
        assert!(par.is_none());
        assert_eq!(FecDecoder::new().push(b"x", false), vec![b"x".to_vec()]);
    }
}

#[cfg(test)]
pub(crate) mod probe_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// What the UDP hop between the two ends does, besides passing datagrams on.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Hop {
        Plain,
        /// Sends both ends a PING every 20 ms, as a relay does at the start of a leg.
        Pings,
        /// Sends both ends, now and then, an RST for another connection.
        Strays,
        /// Loses every FIN and RST in the first 100 ms after the first, as a full buffer does. Counts
        /// the FINs that come from the client after it was told that its end is known.
        LateEnd,
        /// The client's first PING overtakes its SYN.
        PingFirst,
        /// Loses the first so many SYNs, SYN-ACKs, or datagrams of the client after its SYN.
        LoseSyn(u32),
        LoseSynAck(u32),
        LoseAck(u32),
        /// Loses the first so many datagrams that say that a window is open again after it was shut.
        LoseWindow(u32),
        /// Puts the RST with which an end up to b81 answers such a PING right after its FIN.
        RstAfterFin,
        /// The same, but the RST comes first, as may happen.
        RstBeforeFin,
        /// Every FIN is lost, and the RST is all that comes.
        RstForFin,
        /// Every datagram takes 50 ms.
        Slow,
    }

    impl Hop {
        fn has_timer(self) -> bool {
            matches!(self, Hop::Pings | Hop::Strays)
        }

        /// Whether `d` counts among those lost at the start; `client`: it comes from the client.
        fn loses(self, client: bool, d: &[u8]) -> Option<u32> {
            let syn = d.get(FLAG_AT).is_some_and(|f| f & 1 != 0);
            match self {
                Hop::LoseSyn(n) if client && syn => Some(n),
                Hop::LoseSynAck(n) if !client && syn => Some(n),
                Hop::LoseAck(n) if client && !syn => Some(n),
                _ => None,
            }
        }
    }

    /// Whether the sender of a datagram says that its window is open. All segments of one say the
    /// same.
    fn window_is_open(d: &[u8]) -> Option<bool> {
        let segment = d.get(PROBE_HDR..PROBE_HDR + KCP_SEGMENT)?;
        (d[FLAG_AT] & FLAG_DATA != 0).then(|| segment[6..8] != [0, 0])
    }

    /// One datagram as it goes over the wire, in a FEC group of its own.
    fn alone(fec_k: u8, d: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if fec_k > 0 {
            let group = hbb_common::rand::random();
            out.extend_from_slice(&FecEncoder::hdr(group, 0, fec_k));
        }
        out.extend_from_slice(d);
        out
    }

    /// Server and client KCP sessions, the client going through a UDP hop
    /// that drops `loss` of the datagrams each way.
    pub(crate) async fn pair(loss: f64, fec_k: u8) -> (KcpStream, KcpStream, Stream, Stream) {
        let (kc, ks, sc, ss, _) = pair_via(loss, Some(fec_k), Hop::Plain).await;
        (kc, ks, sc, ss)
    }

    /// [`pair`] over a path on which every datagram takes 50 ms.
    pub(crate) async fn slow_pair() -> (KcpStream, KcpStream, Stream, Stream) {
        let (kc, ks, sc, ss, _) = pair_via(0.0, Some(4), Hop::Slow).await;
        (kc, ks, sc, ss)
    }

    /// `fec`: `None` for a session as over IPv6 or a punched hole, otherwise one of candidates and
    /// relays. The last item counts the RSTs the two ends send, except in `LoseWindow` (dropped
    /// window-open notices) and `LateEnd` (late FINs it counts instead).
    async fn pair_via(
        loss: f64,
        fec: Option<u8>,
        kind: Hop,
    ) -> (
        KcpStream,
        KcpStream,
        Stream,
        Stream,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let fec_k = fec.unwrap_or(0);
        let resets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = resets.clone();
        let lo = |p| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
        let server = UdpSocket::bind(lo(0)).await.unwrap();
        let hop = Arc::new(UdpSocket::bind(lo(0)).await.unwrap());
        let client = UdpSocket::bind(lo(0)).await.unwrap();
        let (sa, ha, ca) = (
            server.local_addr().unwrap(),
            hop.local_addr().unwrap(),
            client.local_addr().unwrap(),
        );
        client.connect(ha).await.unwrap();
        let (server, client) = (Arc::new(server), Arc::new(client));
        {
            let hop = hop.clone();
            let ends = [(ca, Arc::downgrade(&client)), (sa, Arc::downgrade(&server))];
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let mut seed: u64 = std::env::var("QRD_TEST_LOSS_SEED")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0x9E3779B97F4A7C15);
                let mut is_up = false;
                let mut lost = 0;
                let mut hdr = None;
                let mut first_end: Option<Instant> = None;
                let mut end_known = false;
                // Whether each end has said that its window is shut.
                let mut shut = [false; 2];
                let mut pings = hbb_common::tokio::time::interval(Duration::from_millis(20));
                let at = if fec_k > 0 { FEC_HDR } else { 0 };
                loop {
                    let (n, from) = tokio::select! {
                        got = hop.recv_from(&mut buf) => match got {
                            // Not from a hop of an earlier pair, whose ends had these ports.
                            Ok((_, from)) if from != ca && from != sa => continue,
                            Ok(got) => got,
                            // See `qrd_fake_net::recv_from`.
                            Err(_) => {
                                sleep(Duration::from_millis(5)).await;
                                continue;
                            }
                        },
                        _ = pings.tick(), if kind.has_timer() && hdr.is_some() => {
                            let mut ping: Vec<u8> = hdr.unwrap_or([0; FLAG_AT]).to_vec();
                            let stray = kind == Hop::Strays;
                            // Not one of the next numbers: a repeated SYN may have those.
                            ping[3] ^= (stray as u8) << 7;
                            ping.extend_from_slice(&[if stray { FLAG_RST } else { PROBE_PING }, 0]);
                            ping.extend_from_slice(b"FRS1");
                            ping.resize(32, 0);
                            // Somebody else may get the port of an end that is gone.
                            let there = ends.iter().filter(|(_, s)| s.strong_count() > 0);
                            for (to, _) in there {
                                hop.send_to(&alone(fec_k, &ping), *to).await.ok();
                            }
                            continue;
                        }
                    };
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    // kcp-sys sends nothing of the handshake again, so that is not lost here. It is
                    // over with the client's first datagram that is neither its SYN nor a PING.
                    let head = buf[at..n].get(FLAG_AT).copied().unwrap_or(1);
                    let up = is_up;
                    is_up |= from == ca
                        && (fec_k == 0 || buf[3] < buf[4])
                        && head & (1 | PROBE_PING) == 0;
                    if up && ((seed % 10_000) as f64) / 10_000.0 < loss {
                        continue;
                    }
                    let to = if from == ca { sa } else { ca };
                    // Of a parity datagram this is not the header.
                    let data = fec_k == 0 || buf[3] < buf[4];
                    if !data && kind == Hop::RstForFin {
                        // It would bring the FIN back.
                        continue;
                    }
                    let d = &buf[at..n];
                    // The parity would bring it back.
                    let client = from == ca;
                    let all = kind.loses(client, if data { d } else { &[] });
                    let all = all.or(kind.loses(client, &[1; PROBE_HDR]).filter(|_| !data));
                    if all.is_some_and(|all| lost < all) {
                        lost += data as u32;
                        continue;
                    }
                    let flags = d.get(FLAG_AT).copied().filter(|_| data).unwrap_or(0);
                    if data && flags & 1 == 0 {
                        hdr = d.first_chunk::<FLAG_AT>().copied();
                    }
                    // In `LoseWindow` mode this counter stands for the dropped window-open notices,
                    // so an RST at the end of a session must not be added to it.
                    // `LoseWindow` 模式下这个计数器表示丢掉的窗口开放通知数，会话结束时的 RST 不能混进来。
                    if flags & FLAG_RST != 0 && !matches!(kind, Hop::LateEnd | Hop::LoseWindow(_)) {
                        seen.fetch_add(1, Ordering::SeqCst);
                    }
                    if let Hop::LoseWindow(n) = kind {
                        // The parity would bring it back.
                        if !data {
                            continue;
                        }
                        let shut = &mut shut[(from == ca) as usize];
                        match window_is_open(d) {
                            Some(false) => *shut = true,
                            Some(true) if *shut && lost < n => {
                                lost += 1;
                                seen.fetch_add(1, Ordering::SeqCst);
                                continue;
                            }
                            Some(true) => *shut = false,
                            None => {}
                        }
                    }
                    let fin = flags & FLAG_FIN != 0;
                    if kind == Hop::LateEnd {
                        // Also the parity, which would bring it back.
                        let end = flags & (FLAG_FIN | FLAG_RST) != 0;
                        if end && first_end.is_none() {
                            first_end = Some(Instant::now());
                        }
                        let early = first_end.is_some_and(|t| t.elapsed().as_millis() < 100);
                        if early && (end || !data) {
                            continue;
                        }
                        end_known |= !client && d.windows(END_KNOWN.len()).any(|w| w == END_KNOWN);
                        if client && fin && end_known {
                            seen.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    let mut out = vec![buf[..n].to_vec()];
                    if kind == Hop::PingFirst && from == ca && data && flags & 1 != 0 {
                        let mut ping = d[..FLAG_AT].to_vec();
                        ping.extend_from_slice(&[PROBE_PING, 0]);
                        out.insert(0, alone(fec_k, &ping));
                    }
                    if fin && matches!(kind, Hop::RstAfterFin | Hop::RstBeforeFin | Hop::RstForFin)
                    {
                        let mut rst = d[..FLAG_AT].to_vec();
                        rst.extend_from_slice(&[FLAG_RST, 0]);
                        rst.extend_from_slice(b"FRS1");
                        rst.resize(32, 0);
                        let rst = alone(fec_k, &rst);
                        match kind {
                            Hop::RstBeforeFin => out.insert(0, rst),
                            Hop::RstForFin => out = vec![rst],
                            _ => out.push(rst),
                        }
                    }
                    if kind == Hop::Slow {
                        let hop = hop.clone();
                        tokio::spawn(async move {
                            sleep(Duration::from_millis(50)).await;
                            for d in out {
                                let _ = hop.send_to(&d, to).await;
                            }
                        });
                        continue;
                    }
                    for d in out {
                        let _ = hop.send_to(&d, to).await;
                    }
                }
            });
        }
        let opts = QrdKcpOpts {
            fec_k,
            ..Default::default()
        };
        let srv = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let n = loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                if from == ha {
                    break n;
                }
            };
            server.connect(ha).await.unwrap();
            if fec.is_none() {
                let first = Some(BytesMut::from(&buf[..n]));
                return KcpStream::accept(server, Duration::from_secs(20), first)
                    .await
                    .unwrap();
            }
            KcpStream::accept_fast(server, Duration::from_secs(20), &buf[..n], opts)
                .await
                .unwrap()
        });
        let connected = match fec {
            None => KcpStream::connect(client, Duration::from_secs(20)).await,
            Some(_) => {
                // Another try is another connection. These have to do with one.
                let one = matches!(kind, Hop::LoseSyn(_) | Hop::LoseSynAck(_) | Hop::LoseAck(_));
                KcpStream::connect_qrd_data(
                    client,
                    Duration::from_millis(if one { 20_000 } else { 300 }),
                    if one { 1 } else { 60 },
                    opts,
                    Bytes::new(),
                )
                .await
            }
        };
        let (kc, sc) = connected.unwrap_or_else(|e| panic!("{kind:?}, {fec:?}: {e}"));
        let (ks, ss) = srv.await.unwrap();
        (kc, ks, sc, ss, resets)
    }

    /// Whether the other end still takes what was sent: it does while it reads, however slowly, and no
    /// more once it stands still or has everything.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_still_takes_until_it_stands_still_or_has_all() {
        for stands_still in [true, false] {
            let (_kc, _ks, mut a, mut b) = pair(0.0, 4).await;
            let part = vec![1; 60_000];
            for _ in 0..80 {
                a.queue_bytes(part.clone().into()).unwrap();
            }
            // Where it goes on reading, a pause of this computer must not pass for standing still.
            // Nor for having everything: KCP may have nothing for a moment when the writer pauses.
            let limits = match stands_still {
                true => (STILL_TAKES, HAS_ALL),
                false => (Duration::from_secs(60), HAS_ALL * 25),
            };
            let busy = still_takes(&a, limits);
            let write = tokio::spawn(async move {
                std::future::poll_fn(|cx| a.poll_flush(cx)).await.unwrap();
                a
            });
            // KCP has something from the start.
            sleep(Duration::from_millis(50)).await;
            for i in 0..80 {
                b.next().await.unwrap().unwrap();
                sleep(Duration::from_millis(20)).await;
                assert!(busy() || i > 40 || stands_still, "{i}");
                if stands_still && i == 20 {
                    sleep(STILL_TAKES * 2).await;
                    break;
                }
            }
            let over = async {
                while busy() {
                    sleep(Duration::from_millis(20)).await;
                }
            };
            let over = tokio::time::timeout(Duration::from_secs(20), over).await;
            assert!(over.is_ok(), "{stands_still}");
            write.abort();
        }
        // Over TCP it does not tell.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(!still_takes(&Stream::from(s, addr), (STILL_TAKES, HAS_ALL))());
    }

    /// The reason a session ends still arrives when datagrams are lost, for the endpoint is kept
    /// until the last words are over (doc 70 item 10).
    #[tokio::test]
    async fn qrd_last_words_arrive_over_a_lossy_path() {
        let (kc, ks, mut controller, mut host) = pair(0.3, 0).await;
        for _ in 0..50 {
            controller.send_raw(vec![5; 1000]).await.unwrap();
        }
        let reader = tokio::spawn(async move {
            while let Some(Ok(b)) = controller.next().await {
                let msg = <hbb_common::message_proto::Message as hbb_common::protobuf::Message>::parse_from_bytes(&b);
                if msg.is_ok_and(|m| m.misc().close_reason() == "stopped") {
                    drop((controller, kc));
                    return true;
                }
            }
            false
        });
        let mut misc = hbb_common::message_proto::Misc::new();
        misc.set_close_reason("stopped".to_owned());
        let mut why = hbb_common::message_proto::Message::new();
        why.set_misc(misc);
        host.say_last(&why).unwrap();
        let start = std::time::Instant::now();
        host.last_words(std::time::Duration::from_secs(4)).await;
        // The limit, one second after closing the sending side, and some slack. KCP may not learn
        // that the controller has left, so it may well take all of it.
        assert!(start.elapsed() < std::time::Duration::from_millis(5_500));
        drop(ks);
        assert!(reader.await.unwrap());
    }

    #[tokio::test]
    async fn probe_on_a_clean_path() {
        let (kc, _ks, _sc, _ss) = pair(0.0, 4).await;
        let p = kc
            .probe(40, 1000, std::time::Duration::from_millis(5))
            .await
            .expect("probe");
        assert_eq!(p.sent, 40);
        assert_eq!(p.received, 40, "{:?}", p);
        assert!(p.loss() == 0.0);
        // A plain peer echoes the padding: no far-leg report.
        assert!(p.peer_leg_ms.is_none());
        assert!(
            p.rtt_min_ms <= p.rtt_p50_ms
                && p.rtt_p50_ms <= p.rtt_p90_ms
                && p.rtt_p90_ms <= p.rtt_max_ms
        );
    }

    #[tokio::test]
    async fn probe_sees_loss_kcp_would_hide() {
        // 15 % each way: round trip ~28 %.
        let (kc, _ks, mut sc, mut ss) = pair(0.15, 0).await;
        let p = kc
            .probe(40, 1000, std::time::Duration::from_millis(5))
            .await
            .expect("probe");
        assert!(p.loss() > 0.10 && p.loss() < 0.55, "{:?}", p);
        // The session still works: the probe consumed only its own replies.
        sc.send_raw(b"hello".to_vec()).await.unwrap();
        let got = ss.next_timeout(3000).await.unwrap().unwrap();
        assert_eq!(&got[..], b"hello");
    }

    #[tokio::test]
    async fn upstream_sessions_have_no_probe() {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let k = KcpStream {
            _endpoint: KcpEndpoint::new(),
            line: Line::new(udp, 0),
            stop_sender: None,
            probe_tx: None,
        };
        assert!(k
            .probe(4, 100, std::time::Duration::from_millis(1))
            .await
            .is_none());
    }

    fn much() -> Vec<u8> {
        (0..3_000_000u32).map(|i| (i >> 5) as u8).collect()
    }

    /// Everything that comes until the end, read slowly.
    async fn read_to_end(s: &mut Stream) -> Vec<u8> {
        let mut got = Vec::new();
        while let Some(Ok(b)) = s.next_timeout(20_000).await {
            got.extend_from_slice(&b);
            sleep(Duration::from_micros(500)).await;
        }
        got
    }

    /// One end sends much and closes. The other, reading slowly, gets all of it and then sees the
    /// end, also when datagrams are lost.
    #[tokio::test]
    async fn qrd_the_last_part_arrives() {
        for (loss, fec_k) in [(0.0, 0), (0.0, 4), (0.05, 0), (0.05, 4)] {
            let (kc, _ks, mut sc, mut ss) = pair(loss, fec_k).await;
            sc.set_raw();
            ss.set_raw();
            let closing = tokio::spawn(async move {
                sc.send_bytes(Bytes::from(much())).await.unwrap();
                drop(sc);
                kc.finish().await;
            });
            let got = read_to_end(&mut ss).await;
            assert_eq!(got.len(), much().len(), "loss {loss}, fec {fec_k}");
            assert!(got == much());
            tokio::time::timeout(Duration::from_secs(5), closing)
                .await
                .expect("still finishing")
                .unwrap();
        }
    }

    /// The same while PINGs come, which one that has closed answered with an RST up to b81. Either
    /// end may be the one that closes.
    #[tokio::test]
    async fn qrd_an_rst_does_not_cut_off_the_last_part() {
        let mut failed = Vec::new();
        for kind in [Hop::Pings, Hop::Strays, Hop::RstAfterFin, Hop::RstBeforeFin] {
            let fecs = [None, Some(0), Some(4)];
            for (fec, upload) in fecs.into_iter().flat_map(|f| [(f, true), (f, false)]) {
                let (kc, ks, sc, ss, resets) = pair_via(0.0, fec, kind).await;
                let (from, mut near, mut far, _to) = match upload {
                    true => (kc, sc, ss, ks),
                    false => (ks, ss, sc, kc),
                };
                near.set_raw();
                far.set_raw();
                let closing = tokio::spawn(async move {
                    near.send_bytes(Bytes::from(much())).await.unwrap();
                    drop(near);
                    from.finish().await;
                    // Is still asked for a while.
                    sleep(Duration::from_millis(100)).await;
                });
                let mut got = Vec::new();
                let end = loop {
                    match far.next_timeout(20_000).await {
                        Some(Ok(b)) => got.extend_from_slice(&b),
                        end => break end,
                    }
                    sleep(Duration::from_micros(500)).await;
                };
                closing.await.unwrap();
                let resets = resets.load(Ordering::SeqCst);
                if got != much() || end.is_some() || resets > 0 {
                    failed.push((kind, fec, upload, got.len(), end, resets));
                }
            }
        }
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// An end that does not know the session, or that hangs up: what has come is read, and then the
    /// end is seen soon, as an error. Neither end waits for the other.
    #[tokio::test]
    async fn qrd_a_real_rst_ends_the_session_soon_and_as_an_error() {
        for fec in [None, Some(0), Some(4)] {
            let (kc, ks, sc, mut ss, _) = pair_via(0.0, fec, Hop::RstForFin).await;
            let mut sc = sc;
            sc.set_raw();
            ss.set_raw();
            let closing = tokio::spawn(async move {
                sc.send_bytes(Bytes::from(much())).await.unwrap();
                drop(sc);
                kc.finish().await;
            });
            let mut got = Vec::new();
            let end = loop {
                match timeout_at_most(ss.next()).await {
                    Some(Ok(b)) => got.extend_from_slice(&b),
                    end => break end,
                }
            };
            assert!(got == much(), "{}", got.len());
            let kind = end.unwrap().unwrap_err().kind();
            assert_eq!(kind, std::io::ErrorKind::UnexpectedEof);
            closing.await.unwrap();
            // What this end still wanted to say goes nowhere.
            let start = Instant::now();
            assert!(ss.send_bytes(Bytes::from(much())).await.is_err());
            drop(ss);
            ks.finish().await;
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    async fn timeout_at_most<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("no end")
    }

    /// An end that is stuck writing to one that has closed gets on.
    #[tokio::test]
    async fn qrd_a_writer_does_not_wait_for_an_end_that_has_closed() {
        let (kc, _ks, sc, mut ss) = pair(0.0, 0).await;
        let mut wrote = tokio::spawn(async move {
            for _ in 0..20_000 {
                ss.send_bytes(Bytes::from(vec![7; 1000])).await?;
            }
            ResultType::<()>::Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_secs(1), &mut wrote)
            .await
            .is_err());
        drop(sc);
        kc.finish().await;
        timeout_at_most(wrote).await.unwrap().unwrap();
    }

    /// `qrd_kept::STREAMS` is one for the whole process. The test with a hundred sessions has it to
    /// itself: with so many, whoever stands still is given up, and rightly so.
    static CROWD: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    /// The other end reads nothing for a long time, and then the rest. All that comes from it
    /// meanwhile is a ping now and then.
    #[tokio::test]
    async fn qrd_a_reader_that_pauses_gets_the_rest() {
        let _calm = CROWD.read().await;
        let (kc, _ks, mut sc, mut ss) = pair(0.0, 0).await;
        sc.set_raw();
        ss.set_raw();
        let (tx, mut rx) = oneshot::channel();
        let closing = tokio::spawn(async move {
            sc.send_bytes(Bytes::from(much())).await.unwrap();
            drop(sc);
            tx.send(()).unwrap();
            kc.finish().await;
        });
        // Until only what KCP itself holds is left.
        let mut got = Vec::new();
        while rx.try_recv().is_err() {
            got.extend_from_slice(&ss.next_timeout(20_000).await.unwrap().unwrap());
        }
        sleep(Duration::from_secs(35)).await;
        assert!(!closing.is_finished(), "gave up");
        got.append(&mut read_to_end(&mut ss).await);
        assert_eq!(got.len(), much().len());
        assert!(got == much());
        closing.await.unwrap();
    }

    /// kcp-sys says only once that a full window is open again, and asks only after 7 s. Up to b81 a
    /// transfer stood still for so long when that one datagram was lost.
    #[tokio::test]
    async fn qrd_an_open_window_is_noticed_when_its_notice_is_lost() {
        let mut all = tokio::task::JoinSet::new();
        for n in [1, 3] {
            for (fec, upload) in [None, Some(0), Some(4)]
                .into_iter()
                .flat_map(|f| [(f, true), (f, false)])
            {
                all.spawn(async move {
                    let what = format!("{n} lost, {fec:?}, upload {upload}");
                    let (kc, ks, sc, ss, lost) = pair_via(0.0, fec, Hop::LoseWindow(n)).await;
                    let (from, mut near, mut far, _to) = match upload {
                        true => (kc, sc, ss, ks),
                        false => (ks, ss, sc, kc),
                    };
                    near.set_raw();
                    far.set_raw();
                    let line = from.line.clone();
                    let sending = tokio::spawn(async move {
                        for part in much().chunks(10_000) {
                            near.send_bytes(part.to_vec().into()).await.unwrap();
                        }
                        drop(near);
                        from.finish().await;
                    });
                    // Until the window is shut and everything is acknowledged: nothing else that is
                    // on its way brings the news then. Where the sockets hold little (Linux, Windows)
                    // much is lost on the way there, and it takes a while.
                    let start = Instant::now();
                    while line.window.lock().unwrap().ask.is_none() || line.seen.open() > 0 {
                        let long = start.elapsed() > Duration::from_secs(60);
                        assert!(!long, "{what}: never shut\n{}", line.seen.report());
                        sleep(Duration::from_millis(10)).await;
                    }
                    let mut got = Vec::new();
                    let mut took = Duration::ZERO;
                    loop {
                        let start = Instant::now();
                        let Some(Ok(b)) = far.next_timeout(20_000).await else {
                            break;
                        };
                        took = took.max(start.elapsed());
                        got.extend_from_slice(&b);
                    }
                    assert!(got == much(), "{what}: {}", got.len());
                    let lost = lost.load(Ordering::SeqCst);
                    assert_eq!(lost, n as usize, "{what}: not lost");
                    assert!(took < Duration::from_secs(5), "{what}: {took:?}");
                    sending.await.unwrap();
                });
            }
        }
        let mut bad = Vec::new();
        while let Some(res) = all.join_next().await {
            bad.extend(res.err().map(|e| e.to_string()));
        }
        assert!(bad.is_empty(), "{} of 12: {bad:#?}", bad.len());
    }

    /// A hundred sessions end at the same moment, as when a program that fetches many files is done.
    /// All of them go on delivering, so none is given up for the others.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_many_sessions_may_end_at_once() {
        const SESSIONS: usize = 100;
        let _crowd = CROWD.write().await;
        let data: Bytes = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut pairs = Vec::new();
        while pairs.len() < SESSIONS {
            let some = (0..20).map(|_| pair_via(0.0, Some(4), Hop::Slow));
            pairs.extend(hbb_common::futures::future::join_all(some).await);
        }
        let mut readers = tokio::task::JoinSet::new();
        for (kc, ks, mut sc, mut ss, _) in pairs {
            sc.set_raw();
            ss.set_raw();
            let data = data.clone();
            tokio::spawn(async move {
                ss.send_bytes(data).await.unwrap();
                drop(ss);
                ks.finish().await;
            });
            readers.spawn(async move {
                let mut n = 0;
                loop {
                    match sc.next_timeout(60_000).await {
                        Some(Ok(b)) => n += b.len(),
                        end => {
                            drop((sc, kc));
                            return (n, end.is_none());
                        }
                    }
                }
            });
        }
        let mut whole = 0;
        while let Some(res) = readers.join_next().await {
            whole += (res.unwrap() == (200_000, true)) as usize;
        }
        assert_eq!(whole, SESSIONS);
    }

    /// Much data over a lossy path to a reader that stops now and then, so that the window shuts
    /// again and again.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_a_long_transfer_over_a_lossy_path_does_not_stand_still() {
        const SIZE: usize = 12_000_000;
        let mut all = tokio::task::JoinSet::new();
        for fec in [None, Some(0), Some(0), Some(0), Some(4), Some(4)] {
            all.spawn(async move {
                let (kc, _ks, mut sc, mut ss, _) = pair_via(0.05, fec, Hop::Plain).await;
                sc.set_raw();
                ss.set_raw();
                let data: Vec<u8> = (0..SIZE as u32).map(|i| (i >> 5) as u8).collect();
                let sent = Bytes::from(data.clone());
                let sending = tokio::spawn(async move {
                    for i in (0..SIZE).step_by(10_000) {
                        sc.send_bytes(sent.slice(i..(i + 10_000).min(SIZE)))
                            .await
                            .unwrap();
                    }
                    drop(sc);
                    kc.finish().await;
                });
                let mut got = Vec::new();
                let mut stop_at = 1_000_000;
                let mut longest = Duration::ZERO;
                loop {
                    let start = Instant::now();
                    let Some(Ok(b)) = ss.next_timeout(20_000).await else {
                        break;
                    };
                    longest = longest.max(start.elapsed());
                    got.extend_from_slice(&b);
                    if got.len() >= stop_at {
                        stop_at += 1_000_000;
                        sleep(Duration::from_millis(400)).await;
                    }
                }
                assert!(got == data, "{fec:?}: {} of {SIZE}", got.len());
                assert!(longest < Duration::from_secs(5), "{fec:?}: {longest:?}");
                sending.await.unwrap();
            });
        }
        while let Some(res) = all.join_next().await {
            res.unwrap();
        }
    }

    /// A busy machine: the FIN is here, and KCP takes longer than usual to hand over what came before
    /// it. The reader gets that first; if it never comes, that is no proper end.
    #[tokio::test]
    async fn qrd_an_end_waits_for_what_kcp_still_has() {
        let one = |comes: bool| async move {
            let (kc, _ks, mut near, mut far, _) = pair_via(0.0, None, Hop::Plain).await;
            // Noted, but KCP has not got it: the first segment, 2 + 500 bytes, and the FIN.
            let conn = *kc.line.conn.get().unwrap();
            let mut d = vec![0; PROBE_HDR + KCP_SEGMENT + 502];
            d[PROBE_HDR + 4] = KCP_PUSH;
            d[PROBE_HDR + 20..PROBE_HDR + 24].copy_from_slice(&502u32.to_le_bytes());
            kc.line.came.lock().unwrap().note(conn, &d);
            kc.line.set(&kc.line.peer_fin);
            tokio::spawn(async move {
                sleep(END_QUIET * 8).await;
                if comes {
                    far.send_raw(vec![5; 500]).await.unwrap();
                    far.send_raw(vec![5; 300]).await.unwrap();
                }
                sleep(END_STUCK * 2).await;
            });
            let first = timeout_at_most(near.next()).await;
            if !comes {
                let kind = first.map(|r| r.unwrap_err().kind());
                assert_eq!(kind, Some(std::io::ErrorKind::UnexpectedEof));
                return;
            }
            assert_eq!(first.unwrap().unwrap().len(), 500);
            let second = timeout_at_most(near.next()).await;
            assert_eq!(second.unwrap().unwrap().len(), 300);
            assert_eq!(kc.line.came.lock().unwrap().bytes, 502 + 302);
            assert!(timeout_at_most(near.next()).await.is_none());
        };
        tokio::join!(one(true), one(false));
    }

    /// The reader pauses for more than a minute. The other end has sent all and left: kcp-sys used to
    /// drop what waited, and that looked like a proper end. Or it is still there, with more to send
    /// than fits.
    #[tokio::test]
    async fn qrd_a_long_pause_loses_nothing() {
        let _calm = CROWD.read().await;
        let one = |fec: Option<u8>, leaves: bool| async move {
            let all = if leaves { 700 } else { 4_000 };
            let (kc, ks, mut near, mut far, _) = pair_via(0.0, fec, Hop::Plain).await;
            let (done, read) = oneshot::channel::<()>();
            let far = tokio::spawn(async move {
                for _ in 0..all {
                    far.send_raw(vec![5; 900]).await.unwrap();
                }
                if !leaves {
                    // Not at its end yet, where only so many wait at a time.
                    read.await.ok();
                }
                drop(far);
                ks.finish().await;
            });
            if leaves {
                timeout_at_most(far).await.unwrap();
                assert!(kc.line.is(&kc.line.peer_fin));
            }
            assert_eq!(near.next().await.unwrap().unwrap().len(), 900);
            sleep(Duration::from_secs(75)).await;
            let (mut got, mut done) = (1, Some(done));
            loop {
                if got == all {
                    done.take();
                }
                match timeout_at_most(near.next()).await {
                    Some(Ok(b)) if b.len() == 900 => got += 1,
                    end => break assert!(end.is_none(), "{fec:?} {leaves}, after {got}: {end:?}"),
                }
            }
            assert_eq!(got, all, "{fec:?} {leaves}");
        };
        tokio::join!(
            one(None, true),
            one(Some(4), true),
            one(None, false),
            one(Some(4), false)
        );
    }

    /// kcp-sys has given up with something still to come: no proper end, though the FIN was here.
    #[tokio::test]
    async fn qrd_what_kcp_drops_is_missed() {
        for missing in [false, true] {
            let (kc, _ks, mut near, _far, _) = pair_via(0.0, None, Hop::Plain).await;
            let line = kc.line.clone();
            if missing {
                let mut d = vec![0; PROBE_HDR + KCP_SEGMENT + 9];
                (d[PROBE_HDR + 4], d[PROBE_HDR + 20]) = (KCP_PUSH, 9);
                let conn = *line.conn.get().unwrap();
                line.came.lock().unwrap().note(conn, &d);
            }
            line.set(&line.peer_fin);
            drop(kc);
            let end = timeout_at_most(near.next()).await;
            let kind = end.map(|r| r.unwrap_err().kind());
            assert_eq!(kind, missing.then_some(std::io::ErrorKind::UnexpectedEof));
        }
    }

    /// What has come, whatever the order, the repeats and other connections.
    #[test]
    fn qrd_what_has_come_is_counted() {
        let conn = |n: u8| {
            let mut d = vec![0; PROBE_HDR];
            d[0] = n;
            Line::conn_of(&d).unwrap()
        };
        let datagram = |segments: &[(u32, u8, u32)]| {
            let mut d = vec![0; PROBE_HDR];
            for (sn, cmd, len) in segments {
                let mut s = vec![0; KCP_SEGMENT + *len as usize];
                s[4] = *cmd;
                s[12..16].copy_from_slice(&sn.to_le_bytes());
                s[20..24].copy_from_slice(&len.to_le_bytes());
                d.extend(s);
            }
            d
        };
        let mut came = Came::default();
        let mut bytes = |c: u8, segments: &[(u32, u8, u32)]| {
            came.note(conn(c), &datagram(segments));
            (came.bytes, came.later.len())
        };
        assert_eq!(bytes(1, &[(0, KCP_PUSH, 10), (2, KCP_PUSH, 30)]), (10, 1));
        // An acknowledgement, a repeat, one that is far off.
        assert_eq!(bytes(1, &[(1, 82, 0), (0, KCP_PUSH, 10)]), (10, 1));
        assert_eq!(bytes(1, &[(5_000, KCP_PUSH, 10)]), (10, 1));
        assert_eq!(bytes(1, &[(1, KCP_PUSH, 20)]), (60, 0));
        assert_eq!(bytes(2, &[(0, KCP_PUSH, 7)]), (7, 0));
        let mut cut = datagram(&[(1, KCP_PUSH, 7)]);
        cut.pop();
        came.note(conn(2), &cut);
        assert_eq!(came.bytes, 7);
    }

    /// An end that gives up in the middle of writing has not sent everything, and the other one must
    /// not take that for a proper end.
    #[tokio::test]
    async fn qrd_an_end_in_the_middle_of_writing_is_an_error() {
        for fec in [None, Some(0), Some(4)] {
            let (_kc, ks, mut sc, mut ss, _) = pair_via(0.0, fec, Hop::Plain).await;
            sc.set_raw();
            ss.set_raw();
            let stuck = async {
                loop {
                    ss.send_bytes(vec![7; 10_000].into()).await.unwrap();
                }
            };
            let stuck: Result<(), _> =
                tokio::time::timeout(Duration::from_millis(1_500), stuck).await;
            assert!(stuck.is_err());
            drop(ss);
            let start = Instant::now();
            let ending = tokio::spawn(ks.finish());
            let end = loop {
                match timeout_at_most(sc.next()).await {
                    Some(Ok(_)) => {}
                    end => break end,
                }
            };
            let kind = end.map(|r| r.unwrap_err().kind());
            assert_eq!(kind, Some(std::io::ErrorKind::UnexpectedEof), "{fec:?}");
            ending.await.unwrap();
            assert!(start.elapsed() < Duration::from_secs(3), "{fec:?}");
        }
    }

    /// Nothing is left of a session that has ended.
    #[tokio::test]
    async fn qrd_an_ended_session_is_released() {
        let (kc, ks, sc, mut ss) = pair(0.0, 0).await;
        let udp = [Arc::downgrade(&kc.line.udp), Arc::downgrade(&ks.line.udp)];
        drop(sc);
        kc.finish().await;
        let end = tokio::time::timeout(Duration::from_secs(2), ss.next()).await;
        assert!(matches!(end, Ok(None)), "not told of the end");
        drop(ss);
        // The other end has closed: nothing to wait for.
        let start = Instant::now();
        ks.finish().await;
        assert!(start.elapsed() < Duration::from_secs(2));
        let gone = async {
            while udp.iter().any(|u| u.strong_count() > 0) {
                sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), gone)
            .await
            .expect("a socket is still open");
    }

    /// kcp-sys sends each part of the handshake once. Up to b81 a session whose only SYN, or the
    /// answer to it, was lost came to nothing, after all the time it was given.
    #[tokio::test]
    async fn qrd_a_handshake_survives_lost_datagrams() {
        let mut all = tokio::task::JoinSet::new();
        for n in 1..4 {
            for kind in [Hop::LoseSyn(n), Hop::LoseSynAck(n), Hop::LoseAck(n)] {
                for fec in [None, Some(0), Some(4)] {
                    all.spawn(async move {
                        let (_kc, _ks, mut sc, mut ss, _) = pair_via(0.0, fec, kind).await;
                        // The listening end may be the first to speak.
                        ss.send_bytes(Bytes::from_static(b"x")).await.unwrap();
                        let got = sc.next_timeout(20_000).await;
                        assert!(got.is_some_and(|r| r.is_ok()), "{kind:?} {fec:?}");
                    });
                }
            }
        }
        let mut bad = Vec::new();
        while let Some(res) = all.join_next().await {
            bad.extend(res.err().map(|e| e.to_string()));
        }
        assert!(bad.is_empty(), "{} of 27: {bad:#?}", bad.len());
    }

    /// Up to b81 the listening end answered the PING with an RST, and there was no session.
    #[tokio::test]
    async fn qrd_a_ping_that_overtakes_the_syn_does_no_harm() {
        for fec in [None, Some(0), Some(4)] {
            let (_kc, _ks, mut sc, mut ss, resets) = pair_via(0.0, fec, Hop::PingFirst).await;
            sc.send_bytes(Bytes::from_static(b"x")).await.unwrap();
            let got = ss.next_timeout(2_000).await;
            assert!(got.is_some_and(|r| r.is_ok()), "{fec:?}");
            assert_eq!(resets.load(Ordering::SeqCst), 0, "{fec:?}");
        }
    }

    /// The end is noticed soon even if the first datagrams that tell it are lost, and an end that is
    /// gone answers nothing any more.
    #[tokio::test]
    async fn qrd_an_end_that_is_lost_at_first_still_arrives() {
        for (fec, proper) in [None, Some(0), Some(4)]
            .into_iter()
            .flat_map(|f| [(f, true), (f, false)])
        {
            let (kc, ks, mut sc, mut ss, again) = pair_via(0.0, fec, Hop::LateEnd).await;
            sc.send_bytes(Bytes::from_static(b"x")).await.unwrap();
            assert!(ss.next_timeout(2_000).await.unwrap().is_ok());
            drop(sc);
            let start = Instant::now();
            let leaving = tokio::spawn(async move {
                if proper {
                    kc.finish().await;
                } else {
                    drop(kc);
                }
            });
            let end = ss.next_timeout(10_000).await;
            let took = start.elapsed();
            assert!(took < Duration::from_secs(5), "{fec:?} {proper}: {took:?}");
            assert_eq!(end.is_none(), proper, "{fec:?}: {end:?}");
            let left = tokio::time::timeout(Duration::from_secs(10), leaving).await;
            left.expect("it does not end").unwrap();
            // It has been told, so it does not say it again. One may have been on its way; going on for
            // all of `END_REPEAT` it would be two at least.
            let again = again.load(Ordering::SeqCst);
            assert!(again < 2, "{fec:?}: told, and {again} times again");
            drop(ks);
        }
    }

    /// kcp-sys may wait for room in its output before it takes anything more in.
    #[tokio::test]
    async fn qrd_the_output_is_emptied_while_kcp_takes_nothing_in() {
        // As data (8): FIN and RST are kept back.
        let datagram = |i: u8| {
            let mut d = [i; 20];
            d[FLAG_AT] = 8;
            d
        };
        for fec in [false, true] {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.connect(peer.local_addr().unwrap()).await.unwrap();
            peer.connect(udp.local_addr().unwrap()).await.unwrap();
            let line = Line::new(Arc::new(udp), 0);
            let (input, mut taken) = mpsc::channel(1);
            let (out, output) = mpsc::channel(1);
            let (_stop, stop) = oneshot::channel();
            let (_probe, probe) = mpsc::channel(1);
            if fec {
                KcpStream::kcp_io_fec(line, input, output, stop, FecDecoder::new(), probe).await;
            } else {
                KcpStream::kcp_io(line, input, output, stop).await;
            }
            for i in 0..5u8 {
                peer.send(&datagram(i)).await.unwrap();
            }
            sleep(Duration::from_millis(200)).await;
            for i in 0..5u8 {
                let sent = out.send(BytesMut::from(&datagram(i)[..]).into());
                let sent = tokio::time::timeout(Duration::from_secs(5), sent).await;
                sent.expect("both wait").unwrap();
            }
            // Nothing that waited is lost or out of order.
            for i in 0..5u8 {
                let got = tokio::time::timeout(Duration::from_secs(5), taken.recv()).await;
                assert_eq!(got.unwrap().unwrap().inner()[..], datagram(i));
            }
        }
    }

    /// An end up to b81 never says that it knows; that costs no more than [`END_REPEAT`].
    #[tokio::test]
    async fn qrd_an_end_that_nobody_answers_is_repeated_for_a_second() {
        let mut took = Vec::new();
        // A busy machine may hold one of them up.
        for _ in 0..4 {
            let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let start = Instant::now();
            Line::new(udp, 0).repeat_end(FLAG_FIN).await;
            took.push(start.elapsed());
        }
        let least = took.iter().min().copied().unwrap_or_default();
        assert!(
            least >= END_REPEAT && least < END_REPEAT * 3 / 2,
            "{took:?}"
        );
    }

    /// Changes where a session sends to. An earlier refusal may be reported here, and only once.
    async fn aim(k: &KcpStream, to: SocketAddr) {
        for _ in 0..100 {
            if k.line.udp.connect(to).await.is_ok() {
                return;
            }
        }
        panic!("cannot connect to {to}");
    }

    /// The other end's port is closed for a moment: the errors that brings (ECONNREFUSED here,
    /// WSAECONNRESET on Windows) do not end the session. If it stays closed, they do, and soon.
    #[tokio::test]
    async fn qrd_a_few_socket_errors_do_not_end_a_session() {
        // With 1 a parity datagram follows each other one at once, and hears of its refusal.
        for fec in [None, Some(0), Some(1), Some(4)] {
            let (kc, ks, mut sc, mut ss, _) = pair_via(0.0, fec, Hop::Plain).await;
            let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let nobody = gone.local_addr().unwrap();
            drop(gone);
            let there = kc.line.udp.peer_addr().unwrap();
            // The socket's peer is what the pump sends to.
            aim(&kc, nobody).await;
            for _ in 0..20 {
                sc.send_bytes(Bytes::from_static(b"x")).await.unwrap();
                sleep(Duration::from_millis(20)).await;
            }
            let errors = kc.line.failing.lock().unwrap().is_some();
            assert!(errors, "{fec:?}: no errors, so this tests nothing");
            aim(&kc, there).await;
            for _ in 0..20 {
                let got = ss.next_timeout(5_000).await;
                got.unwrap_or_else(|| panic!("{fec:?}: it stands still"))
                    .unwrap();
            }
            // Until something has come back, the time of the first errors counts.
            let deadline = Instant::now() + Duration::from_secs(10);
            while kc.line.failing.lock().unwrap().is_some() {
                assert!(Instant::now() < deadline, "{fec:?}: nothing comes back");
                sleep(Duration::from_millis(5)).await;
            }
            aim(&kc, nobody).await;
            // There is always something to send, so this does not depend on when KCP tries again.
            let start = Instant::now();
            loop {
                sc.send_bytes(Bytes::from_static(b"x")).await.ok();
                if let Some(end) = sc.next_timeout(50).await {
                    assert!(end.is_err(), "{fec:?}");
                    break;
                }
                let all = format!("{fec:?}: {}", diag::report());
                assert!(start.elapsed() < Duration::from_secs(30), "{all}");
            }
            assert!(start.elapsed() >= FAILING_MAX, "{fec:?}");
            drop(ks);
        }
    }

    /// The other end learns of it at once if a session is dropped without further ado.
    #[tokio::test]
    async fn qrd_a_dropped_session_hangs_up() {
        for fec_k in [0, 4] {
            let (kc, _ks, mut sc, mut ss) = pair(0.0, fec_k).await;
            sc.send_bytes(Bytes::from_static(b"x")).await.unwrap();
            assert!(ss.next_timeout(2_000).await.unwrap().is_ok());
            drop(kc);
            let start = Instant::now();
            assert!(ss.next_timeout(5_000).await.is_some_and(|r| r.is_err()));
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    /// Also if the whole runtime goes, as at the end of a port forwarding session.
    #[tokio::test]
    async fn qrd_a_runtime_that_ends_hangs_up() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let session = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                udp.connect(addr).await.unwrap();
                let (k, mut s) = KcpStream::connect_fast(
                    Arc::new(udp),
                    Duration::from_secs(5),
                    Default::default(),
                )
                .await
                .unwrap();
                s.send_bytes(Bytes::from_static(b"x")).await.unwrap();
                tokio::spawn(async move {
                    let _k = k;
                    s.next().await;
                });
                sleep(Duration::from_millis(300)).await;
            });
        });
        let mut buf = [0u8; 2048];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        udp.connect(from).await.unwrap();
        let wait = Duration::from_secs(5);
        let (_k, mut s) =
            KcpStream::accept_fast(Arc::new(udp), wait, &buf[..n], Default::default())
                .await
                .unwrap();
        assert!(s.next_timeout(5_000).await.unwrap().is_ok());
        assert!(s.next_timeout(2_000).await.is_some_and(|r| r.is_err()));
        session.join().unwrap();
    }
}

/// What the sessions of a test have seen, for a failure that only one platform shows. The numbers
/// come from the datagrams, as kcp-sys gives no other access to them.
#[cfg(test)]
pub(crate) mod diag {
    use super::*;
    use std::{cell::RefCell, fmt::Write};

    #[derive(Default)]
    struct Side {
        datagrams: u64,
        bytes: u64,
        pushes: u64,
        /// The highest segment number sent, plus one.
        next: u32,
        /// All below this have arrived at the sender of these datagrams.
        una: u32,
        /// The receive window of the sender of these datagrams.
        window: u16,
        /// WASK, WINS, FIN, RST, PING, PONG.
        others: [u32; 6],
        last: Option<Instant>,
    }

    pub struct Seen {
        name: String,
        born: Instant,
        sides: Mutex<[Side; 2]>,
        at: Mutex<(&'static str, Instant)>,
        errors: Mutex<Vec<String>>,
    }

    thread_local!(static ALL: RefCell<Vec<Arc<Seen>>> = Default::default());
    thread_local!(static NOTES: RefCell<Vec<(Instant, String)>> = Default::default());

    /// Something else that happened, for the report.
    pub fn note(what: String) {
        NOTES.with(|n| n.borrow_mut().push((Instant::now(), what)));
    }

    impl Seen {
        pub fn new(udp: &UdpSocket) -> Arc<Self> {
            let seen = Arc::new(Self {
                name: format!("{:?} -> {:?}", udp.local_addr().ok(), udp.peer_addr().ok()),
                born: Instant::now(),
                sides: Default::default(),
                at: Mutex::new(("select", Instant::now())),
                errors: Default::default(),
            });
            ALL.with(|a| a.borrow_mut().push(seen.clone()));
            seen
        }

        pub fn at(&self, what: &'static str) {
            *self.at.lock().unwrap() = (what, Instant::now());
        }

        pub fn error(&self, what: &str, e: &std::io::Error) {
            let at = self.born.elapsed().as_millis();
            self.errors
                .lock()
                .unwrap()
                .push(format!("{at} ms {what}: {e:?}"));
        }

        /// How many segments sent are not acknowledged.
        pub fn open(&self) -> u32 {
            let sides = self.sides.lock().unwrap();
            sides[0].next.saturating_sub(sides[1].una)
        }

        pub fn report(&self) -> String {
            let mut r = String::new();
            self.write(&mut r);
            r
        }

        fn write(&self, r: &mut String) {
            let (at, since) = *self.at.lock().unwrap();
            let age = self.born.elapsed().as_millis();
            let since = since.elapsed().as_millis();
            writeln!(r, "{} age {age} ms; pump: {at} for {since} ms", self.name).ok();
            let sides = self.sides.lock().unwrap();
            for (i, name) in ["out", "in "].iter().enumerate() {
                let (x, other) = (&sides[i], &sides[1 - i]);
                writeln!(
                        r,
                        "  {name} {} datagrams {} bytes, {} pushes, next {} acked {} ({} open), own window {}, wask/wins/fin/rst/ping/pong {:?}, last {:?} ms ago",
                        x.datagrams, x.bytes, x.pushes, x.next, other.una,
                        x.next.saturating_sub(other.una), x.window, x.others,
                        x.last.map(|l| l.elapsed().as_millis())
                    )
                    .ok();
            }
            for e in self.errors.lock().unwrap().iter() {
                writeln!(r, "  error at {e}").ok();
            }
        }

        pub fn datagram(&self, d: &[u8], out: bool) {
            let mut sides = self.sides.lock().unwrap();
            let s = &mut sides[!out as usize];
            s.datagrams += 1;
            s.bytes += d.len() as u64;
            s.last = Some(Instant::now());
            let flags = d.get(FLAG_AT).copied().unwrap_or_default();
            for (i, f) in [FLAG_FIN, FLAG_RST, 0x20, 0x40].into_iter().enumerate() {
                s.others[2 + i] += (flags & f != 0) as u32;
            }
            if flags & 8 == 0 {
                return;
            }
            // conv 4, cmd 1, frg 1, wnd 2, ts 4, sn 4, una 4, len 4
            let mut rest = d.get(PROBE_HDR..).unwrap_or_default();
            while rest.len() >= 24 {
                let u32_at = |i: usize| u32::from_le_bytes(rest[i..i + 4].try_into().unwrap());
                s.window = u16::from_le_bytes([rest[6], rest[7]]);
                s.una = s.una.max(u32_at(16));
                match rest[4] {
                    81 => {
                        s.pushes += 1;
                        s.next = s.next.max(u32_at(12).wrapping_add(1));
                    }
                    83 => s.others[0] += 1,
                    84 => s.others[1] += 1,
                    _ => {}
                }
                rest = rest.get(24 + u32_at(20) as usize..).unwrap_or_default();
            }
        }
    }

    /// All sessions of this test so far.
    pub fn report() -> String {
        let mut r = String::new();
        ALL.with(|all| {
            for s in all.borrow().iter() {
                s.write(&mut r);
            }
        });
        NOTES.with(|n| {
            for (at, what) in n.borrow().iter() {
                writeln!(r, "  {} ms ago: {what}", at.elapsed().as_millis()).ok();
            }
        });
        r
    }
}
