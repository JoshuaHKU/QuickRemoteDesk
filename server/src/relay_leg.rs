//! One leg of a relayed session, whatever it runs over: TCP, KCP or WebSocket.
//!
//! A leg is read and written by poll functions, so that `relay_server` can do both at once. It also
//! says whether its client is still there ([`StreamTrait::is_gone`]),
//! and tells its client when the session was not finished ([`StreamTrait::cut`]).
//!
//! 中继会话的一段，不论走 TCP、KCP 还是 WebSocket。读写都用轮询函数，`relay_server` 因此可以同时读和写。
//! 它能说明客户端是否还在（[`StreamTrait::is_gone`]）；会话没有正常结束时，由它告诉客户端
//! （[`StreamTrait::cut`]）。

use async_trait::async_trait;
use hbb_common::{
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    futures_util::{sink::SinkExt, stream::StreamExt},
    tcp::{DynTcpStream, FramedStream},
    tokio::{
        self,
        net::TcpStream,
        time::{sleep, Duration, Instant},
    },
    tokio_util::codec::Framed,
    ResultType,
};
use std::{
    future::poll_fn,
    io::{Error, ErrorKind},
    net::SocketAddr,
    sync::{atomic::AtomicU32, Arc},
    task::{Context, Poll},
};
use tokio_tungstenite::{
    tungstenite::{Error as WsError, Message},
    WebSocketStream,
};

/// A client that has not answered for so long, while something waits for it, is gone.
///
/// 有内容等着送出，而客户端这么久没有任何应答，就算已经不在。
pub const GONE_AFTER: Duration = Duration::from_secs(30);
/// How long a client may leave questions of the system unanswered before it is gone (TCP and
/// WebSocket). More than [`GONE_AFTER`], as the system asks less and less often: after a break of 25 s
/// its next question comes 26 to 39 s after the first, at the usual delays of 200 to 300 ms before
/// something is sent again.
///
/// 客户端对系统的询问一直没有应答，超过这么久才算不在（TCP 和 WebSocket）。比 [`GONE_AFTER`] 长，因为系统
/// 询问的间隔越来越长：按通常 200 到 300 毫秒的重传等待，断网 25 秒后，下一次询问要到第一次之后的 26 到
/// 39 秒才发出。
const NO_ANSWER_MAX: Duration = Duration::from_secs(45);
/// A client that is there, but takes nothing: its program may pause for two minutes, and here is a
/// little more, as the buffers on the way fill up late or early.
///
/// 客户端还在、只是不收时，最多等这么久：它的程序可以暂停两分钟，这里略长一些。
pub const PAUSE_MAX: Duration = Duration::from_secs(150);

/// Whose client is to be told that the session was not finished.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cut {
    /// Something is missing. A client that still reads gets what came before, and then learns it; it
    /// is waited for so long at most.
    Broken(Duration),
    /// The same, but nobody is waited for.
    Now,
    /// Nothing has come from either side for a while, and both are there. All may have arrived.
    Idle,
}

#[async_trait]
pub trait StreamTrait: Send + 'static {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<BytesMut, Error>>>;
    /// Takes `bytes` for sending; [`Self::poll_sent`] has to follow until it is ready.
    fn start_send(&mut self, bytes: Bytes) -> ResultType<()>;
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    /// Doc 29 (29b A1): the largest frame this leg may send (framed legs; a
    /// WebSocket's limit is fixed at its handshake).
    fn set_max_frame(&mut self, _n: usize) {}
    /// Transport of this leg, for the pairing log.
    fn kind(&self) -> &'static str {
        if self.is_ws() {
            "ws"
        } else {
            "tcp"
        }
    }
    /// legacy 1.9.2: this leg's measured round trip (KCP legs only).
    fn leg_rtt(&self) -> Option<Arc<AtomicU32>> {
        None
    }
    /// legacy 1.9.2: the paired leg's round trip, for path probe replies.
    fn set_peer_rtt(&mut self, _peer: Option<Arc<AtomicU32>>) {}
    /// Whether the client has been asked, and has not answered for [`GONE_AFTER`] (KCP) or
    /// [`NO_ANSWER_MAX`] (TCP). One that only takes nothing at the moment answers. False where that
    /// cannot be told.
    /// `waits`: what was seen before, always the same one for a leg. To be called about once a second.
    ///
    /// 客户端是否被询问过，却已有 [`GONE_AFTER`]（KCP）或 [`NO_ANSWER_MAX`]（TCP）没有应答。只是暂时不收数据的
    /// 客户端仍会应答。无法判断时返回假。`waits`：以前看到的情况，每段固定用同一个。大约每秒调用一次。
    fn is_gone(&self, _waits: &mut Unanswered) -> bool {
        false
    }
    /// Closes a leg whose session did not end properly, so that its client can tell. Clients of all
    /// versions with encrypted tunnels (b55 on) understand it. A client that breaks off a tunnel
    /// itself says so in the same way, see `relay_server`'s `ended`.
    ///
    /// 会话没有正常结束时关闭本段，并让客户端看得出来。隧道加密的各个版本（b55 起）都看得懂。客户端自己中断
    /// 隧道时用的是同样的表示，见 `relay_server` 的 `ended`。
    async fn cut(self: Box<Self>, how: Cut);
}

/// The next thing from a leg.
pub async fn recv(leg: &mut dyn StreamTrait) -> Option<Result<BytesMut, Error>> {
    poll_fn(|cx| leg.poll_recv(cx)).await
}

/// Reads and drops what still comes, until the client has closed, too: a socket that is closed with
/// something unread resets the connection, and then the client may lose the last part. For `limit` at
/// most, and not for a client that is gone.
///
/// 读掉并丢弃还在到来的内容，直到客户端也关闭：套接字里还有没读的内容就关闭，会重置连接，客户端可能丢失最后
/// 一部分。最多等 `limit`；客户端已经不在时不等。
async fn until_closed<T>(
    work: impl std::future::Future<Output = T>,
    limit: Duration,
    gone: impl Fn(&mut Unanswered) -> bool,
) {
    let last = Instant::now() + limit;
    let given_up = async {
        let mut waits = Unanswered::default();
        while Instant::now() < last && !gone(&mut waits) {
            sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::select! {
        _ = work => {}
        _ = given_up => {}
    }
}

/// A TCP leg.
pub struct TcpLeg {
    stream: FramedStream,
    socket: Socket,
}

impl TcpLeg {
    pub fn new(stream: TcpStream, addr: SocketAddr) -> Self {
        let socket = Socket::of(&stream);
        Self {
            stream: FramedStream::from(stream, addr),
            socket,
        }
    }
}

type Frames = Framed<DynTcpStream, BytesCodec>;

fn start_send(frames: &mut Frames, bytes: Bytes) -> ResultType<()> {
    Ok(frames.start_send_unpin(bytes)?)
}

fn poll_sent(frames: &mut Frames, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
    SinkExt::<Bytes>::poll_flush_unpin(frames, cx).map_err(Into::into)
}

#[async_trait]
impl StreamTrait for TcpLeg {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<BytesMut, Error>>> {
        self.stream.0.poll_next_unpin(cx)
    }

    fn start_send(&mut self, bytes: Bytes) -> ResultType<()> {
        start_send(&mut self.stream.0, bytes)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        poll_sent(&mut self.stream.0, cx)
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.stream.set_raw();
    }

    fn set_max_frame(&mut self, n: usize) {
        self.stream.codec_mut().set_max_packet_length(n);
    }

    fn is_gone(&self, waits: &mut Unanswered) -> bool {
        self.socket.is_gone(waits)
    }

    /// The last thing the client gets is the start of a frame that never comes, as from a device that
    /// breaks off a tunnel (`Stream::break_off` in the client). A reset would not do: up to b82 it
    /// counts as an end like any other, and it throws away what is under way.
    ///
    /// 客户端最后收到的是一个永远不会补全的帧头，与设备中断隧道时相同（客户端的 `Stream::break_off`）。不能用
    /// 重置：b82 及以前把它当成普通的结束，而且它会丢掉还在路上的内容。
    async fn cut(self: Box<Self>, how: Cut) {
        let Self { mut stream, socket } = *self;
        if how == Cut::Idle {
            return;
        }
        // The first of two bytes. If the last frame lacks just one byte, this fills it, and then an
        // encrypted session fails to open it.
        // 两字节帧头的第一个字节。如果最后一帧恰好只缺一个字节，它会把那一帧补满，加密的会话则会解密失败。
        stream.write_buffer_mut().extend_from_slice(&[1]);
        let Cut::Broken(limit) = how else {
            poll_fn(|cx| Poll::Ready(poll_sent(&mut stream.0, cx).is_ready())).await;
            return;
        };
        stream.set_raw();
        let end = async {
            if SinkExt::<Bytes>::close(&mut stream.0).await.is_ok() {
                while let Some(Ok(_)) = stream.0.next().await {}
            }
        };
        until_closed(end, limit, |waits| socket.is_gone(waits)).await;
    }
}

/// A relay leg over KCP/UDP (legacy 1.9.1). Behaves as a raw TCP leg; the guard
/// keeps its KCP endpoint and UDP pump alive for as long as the leg lives.
pub struct KcpLeg {
    pub stream: FramedStream,
    pub guard: crate::relay_udp::SessionGuard,
    pub rtt: crate::relay_udp::LegRtt,
}

#[async_trait]
impl StreamTrait for KcpLeg {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<BytesMut, Error>>> {
        self.stream.0.poll_next_unpin(cx)
    }

    fn start_send(&mut self, bytes: Bytes) -> ResultType<()> {
        start_send(&mut self.stream.0, bytes)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        poll_sent(&mut self.stream.0, cx)
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.stream.set_raw();
    }

    fn set_max_frame(&mut self, n: usize) {
        self.stream.codec_mut().set_max_packet_length(n);
    }

    fn kind(&self) -> &'static str {
        "kcp"
    }

    fn leg_rtt(&self) -> Option<Arc<AtomicU32>> {
        Some(self.rtt.own.clone())
    }

    fn set_peer_rtt(&mut self, peer: Option<Arc<AtomicU32>>) {
        if let Ok(mut p) = self.rtt.peer.lock() {
            *p = peer;
        }
    }

    /// Its KCP answers our pings every two seconds, whatever its program does.
    fn is_gone(&self, waits: &mut Unanswered) -> bool {
        let silent = self.guard.silent_for();
        waits.asked = unanswered_pings(silent);
        silent >= GONE_AFTER
    }

    /// The guard delivers the rest and says it, after this.
    async fn cut(self: Box<Self>, how: Cut) {
        self.guard.cut(match how {
            Cut::Broken(limit) => limit,
            Cut::Now | Cut::Idle => GONE_AFTER,
        });
    }
}

/// How many of our pings in a row a KCP client has left unanswered. One alone, which may get lost, is
/// four seconds without anything from it.
///
/// KCP 客户端连续没有应答的询问次数。单独丢失一次，是四秒没有动静。
pub(crate) fn unanswered_pings(silent: Duration) -> u32 {
    let gaps = silent.as_millis() / crate::relay_udp::LEG_GAP.as_millis();
    u32::try_from(gaps).unwrap_or(u32::MAX).saturating_sub(1)
}

/// A WebSocket leg.
pub type WsLeg = WebSocketStream<TcpStream>;

#[async_trait]
impl StreamTrait for WsLeg {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<BytesMut, Error>>> {
        loop {
            let Poll::Ready(got) = self.poll_next_unpin(cx) else {
                return Poll::Pending;
            };
            return Poll::Ready(match got {
                // An empty one is the sign of life of a tunnel. It is passed on and counts as traffic,
                // as over TCP, where it is a byte.
                // 空消息是隧道的存活信号，照样转发，也算有动静；在 TCP 上它就是一个字节。
                Some(Ok(Message::Binary(bytes))) => Some(Ok(bytes[..].into())), // to-do: poor performance
                // From a client that breaks off a tunnel (`Stream::break_off`), as `cut` below.
                // 来自中断隧道的客户端（`Stream::break_off`），与下面的 `cut` 相同。
                Some(Ok(Message::Text(text))) if text.is_empty() => Some(Err(Error::new(
                    ErrorKind::InvalidData,
                    "the client broke off",
                ))),
                // Control frames carry nothing, and are no traffic: anybody can send pings.
                Some(Ok(_)) => continue,
                Some(Err(WsError::Io(err))) => Some(Err(err)),
                Some(Err(err)) => Some(Err(Error::other(err.to_string()))),
                None => None,
            });
        }
    }

    fn start_send(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self.start_send_unpin(Message::Binary(bytes))?)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        self.poll_flush_unpin(cx).map_err(Into::into)
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}

    fn is_gone(&self, waits: &mut Unanswered) -> bool {
        Socket::of(self.get_ref()).is_gone(waits)
    }

    /// An empty text message: an encrypted session takes any text for an error, and to an unencrypted
    /// one it brings nothing.
    ///
    /// 一条空的文本消息：加密的会话把任何文本都当作错误，不加密的会话收到它等于什么都没有。
    async fn cut(mut self: Box<Self>, how: Cut) {
        if how == Cut::Idle {
            return;
        }
        let socket = Socket::of(self.get_ref());
        let said = self.start_send_unpin(Message::Text(Default::default()));
        // Not `let ... else`: `async_trait` does not see the `self` in there.
        let limit = match how {
            Cut::Broken(limit) => limit,
            _ => {
                poll_fn(|cx| Poll::Ready(self.poll_flush_unpin(cx).is_ready())).await;
                return;
            }
        };
        let end = async {
            if said.is_ok() && WsLeg::close(&mut self, None).await.is_ok() {
                while let Some(Ok(_)) = self.next().await {}
            }
        };
        until_closed(end, limit, |waits| socket.is_gone(waits)).await;
    }
}

/// The number of a socket, to ask the system about it while its stream is there.
#[derive(Clone, Copy)]
pub struct Socket(#[cfg(unix)] std::os::fd::RawFd);

/// What Linux knows about a connection.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Answers {
    /// How often it has asked since the last answer: sent something again, or asked whether the
    /// other side takes anything now.
    asked: u32,
    /// How long ago the last answer came.
    last: Duration,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Answers {
    /// `last_ack` and `last_data`: how many ms ago it confirmed something, and sent something. Either
    /// shows that it is there: some kernels do not count data as an answer, and then the number of
    /// questions may stay after a short break.
    ///
    /// `last_ack`、`last_data`：它上次确认、上次发来内容分别是多少毫秒以前。两者都说明它还在：有的内核不把
    /// 发来的内容算作应答，短暂断网之后，询问次数可能不清零。
    fn new(asked: u32, last_ack: u32, last_data: u32) -> Self {
        Self {
            asked,
            last: Duration::from_millis(last_ack.min(last_data).into()),
        }
    }
}

/// Since when a client has left questions unanswered. How long ago its last answer came does not tell
/// that: it may not have been asked for a while, and what it sends by itself need not count.
///
/// 客户端从什么时候起一直没有应答询问。只看上次应答离现在多久是不够的：可能已有一段时间没有问过它，而它自己
/// 发来的内容不一定算应答。
#[derive(Default)]
pub struct Unanswered {
    since: Option<Instant>,
    pub(crate) asked: u32,
}

impl Unanswered {
    /// More than one question is unanswered: one alone may get lost, or be under way.
    ///
    /// 不止一次询问没有应答；单独一次可能丢失，也可能还在路上。
    pub fn is_silent(&self) -> bool {
        self.asked >= 2
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn is_gone(&mut self, now: Answers) -> bool {
        self.asked = now.asked;
        if now.asked == 0 {
            self.since = None;
            return false;
        }
        // It may have answered since the last look, and have been asked again.
        // 上次查看之后，它可能已经应答，又被问了新的。
        let last = Instant::now().checked_sub(now.last);
        let since = self.since.unwrap_or_else(Instant::now);
        let since = last.map_or(since, |last| since.max(last));
        self.since = Some(since);
        self.is_silent() && since.elapsed() >= NO_ANSWER_MAX
    }
}

impl Socket {
    pub fn of(_s: &TcpStream) -> Self {
        Self(
            #[cfg(unix)]
            std::os::fd::AsRawFd::as_raw_fd(_s),
        )
    }

    /// Only Linux tells. Elsewhere a client that is gone is waited for as if it paused.
    #[cfg(target_os = "linux")]
    fn is_gone(self, waits: &mut Unanswered) -> bool {
        self.answers().is_some_and(|a| waits.is_gone(a))
    }

    #[cfg(not(target_os = "linux"))]
    fn is_gone(self, _: &mut Unanswered) -> bool {
        false
    }

    #[cfg(target_os = "linux")]
    fn answers(self) -> Option<Answers> {
        // SAFETY: plain numbers, for which all zeros is a value.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        // SAFETY: the descriptor belongs to a stream that its owner still has; `info` and `len` are
        // valid for the call, which writes at most `len` bytes.
        let res = unsafe {
            libc::getsockopt(
                self.0,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                &mut info as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        (res == 0).then(|| {
            let asked = info.tcpi_probes as u32 + info.tcpi_retransmits as u32;
            Answers::new(asked, info.tcpi_last_ack_recv, info.tcpi_last_data_recv)
        })
    }

    /// The system asks a client that is silent, and to which nothing is under way, whether it is still
    /// there. One that is gone then ends its session as an error after 30 s, about when an idle
    /// session ends.
    ///
    /// 客户端没有动静、也没有内容要送给它时，由系统询问它是否还在。已经不在的，30 秒后以出错结束会话，与空闲会话
    /// 结束的时间差不多。
    pub fn keep_alive(self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            #[cfg(target_os = "linux")]
            const IDLE: libc::c_int = libc::TCP_KEEPIDLE;
            #[cfg(target_os = "macos")]
            const IDLE: libc::c_int = libc::TCP_KEEPALIVE;
            let set = |level, name, value: libc::c_int| {
                let size = std::mem::size_of_val(&value) as libc::socklen_t;
                // SAFETY: the descriptor belongs to a stream that its owner still has, and `value` is
                // valid for `size` bytes.
                unsafe {
                    libc::setsockopt(
                        self.0,
                        level,
                        name,
                        &value as *const _ as *const libc::c_void,
                        size,
                    )
                }
            };
            set(libc::IPPROTO_TCP, IDLE, 15);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
            set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Looks once a second for `secs`, and tells after how many the client counted as gone.
    async fn look(secs: u64, answers: impl Fn(u64) -> (u32, u64)) -> Option<u64> {
        let silent = |i| {
            let (asked, last) = answers(i);
            (asked, last, last)
        };
        look_at(secs, silent).await
    }

    /// The same, with the last data and the last confirmation apart.
    async fn look_at(secs: u64, answers: impl Fn(u64) -> (u32, u64, u64)) -> Option<u64> {
        let mut waits = Unanswered::default();
        for i in 0..secs {
            let (asked, ack, data) = answers(i);
            if waits.is_gone(Answers::new(asked, ack as u32 * 1000, data as u32 * 1000)) {
                return Some(i);
            }
            sleep(Duration::from_secs(1)).await;
        }
        None
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_client_that_leaves_questions_unanswered_is_gone() {
        let limit = NO_ANSWER_MAX.as_secs();
        // Nothing was sent to it for ten minutes. The line then breaks for a moment, or for good.
        let broken = |i: u64| if i < 40 { (5, 600 + i) } else { (0, 0) };
        assert_eq!(look(100, broken).await, None);
        assert_eq!(look(100, |i| (2, 600 + i)).await, Some(limit));
        // It takes nothing: it is asked now and then, and answers.
        assert_eq!(look(300, |i| ((i % 20 == 0) as u32, i % 20)).await, None);
        // A bad line: there is always something to be sent again, but it answers.
        assert_eq!(look(300, |i| (2, i % 20)).await, None);
        assert_eq!(look(100, |i| (1, i)).await, None);
    }

    #[test]
    fn one_lost_answer_of_a_kcp_client_does_not_count() {
        let asked = |ms| unanswered_pings(Duration::from_millis(ms));
        assert_eq!([0, 2_000, 4_000, 5_999].map(asked), [0, 0, 1, 1]);
        assert_eq!([6_000, 30_000].map(asked), [2, 14]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_is_not_gone() {
        // It confirms nothing new, but its signs of life come.
        assert_eq!(look_at(300, |i| (5, 600 + i, i % 15)).await, None);
        // They stop after a minute.
        let stops = |i: u64| (5, 600 + i, i.saturating_sub(60));
        let limit = NO_ANSWER_MAX.as_secs();
        assert_eq!(look_at(300, stops).await, Some(60 + limit));
    }
}
