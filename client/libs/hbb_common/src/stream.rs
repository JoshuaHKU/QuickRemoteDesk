#[cfg(feature = "webrtc")]
use crate::webrtc;
use crate::{config, tcp, websocket, ResultType};
use futures::SinkExt;
use sodiumoxide::crypto::secretbox::Key;
use std::{
    future::Future,
    net::SocketAddr,
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::net::TcpStream;

/// [`Stream::last_words`] throws away this much of what the peer sends, then closes.
const LAST_WORDS_DISCARD: usize = 64 * 1024 * 1024;
/// How long [`Stream::last_words`] goes on after it has closed the sending side.
const LAST_WORDS_AFTER_CLOSE: Duration = Duration::from_secs(1);

/// How often [`Stream::wait_until_closed`] asks whether the other end is still busy.
const ASK_AGAIN: Duration = Duration::from_millis(10);

/// How a tunnel's sign of life looks. All of them bring the other end nothing.
///
/// A relay up to b83 neither passes on an empty frame nor takes it for traffic if one of its two legs
/// is a WebSocket, and then it ends an idle tunnel after half a minute. The others hold something.
///
/// 隧道存活信号的样子，对方收到后都等于没有内容。b83 及以前的中继，只要有一段是 WebSocket，就既不转发空帧，也
/// 不把它算作动静，空闲的隧道半分钟后就被断开。另外两种不是空的。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Sign {
    /// Known to every version.
    #[default]
    Empty,
    /// A sealed frame with nothing in it. From b83 on this says that the tunnel ends
    /// ([`Stream::queue_end`]), so only for older ones.
    Sealed,
    /// One zero byte, not sealed. Known from b84 on; an error to older ones.
    Byte,
}

// support Websocket and tcp.
pub enum Stream {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsFramedStream),
    Tcp(tcp::FramedStream),
    /// QRDesk 1.0 b32: a session that can move between paths.
    Mig(Box<crate::qrd_mig::MigStream>),
    /// QRDesk doc 53: the local link between a session agent and the session
    /// broker. Frames are length-prefixed protobuf messages in clear: the
    /// broker owns the network session, its encryption and path migration.
    /// The `u32` is the network session's encryption version, which decides
    /// how a tunnel's bytes are framed (always framed here, see `set_raw`).
    Local(tcp::FramedStream, u32),
}

impl Stream {
    #[inline]
    pub fn set_send_timeout(&mut self, ms: u64) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_send_timeout(ms),
            Stream::WebSocket(s) => s.set_send_timeout(ms),
            Stream::Tcp(s) => s.set_send_timeout(ms),
            Stream::Local(s, _) => s.set_send_timeout(ms),
            Stream::Mig(s) => s.set_send_timeout(ms),
        }
    }

    /// Waits (at most `ms`) until everything sent is written, for the last message before the
    /// stream is dropped. Only a migrating stream queues; the others write in `send`.
    pub async fn flush(&mut self, ms: u64) {
        if let Stream::Mig(s) = self {
            s.flush(ms).await;
        }
    }

    /// Leaves a dead stream in place of this one, for an owner that has to let go of everything
    /// else before the stream itself ends.
    pub fn take(&mut self) -> Self {
        let dead = Self::Tcp(tcp::FramedStream::from(
            tokio::io::duplex(1).0,
            config::Config::get_any_listen_addr(true),
        ));
        std::mem::replace(self, dead)
    }

    /// Sends the last message of a session without waiting for the network: what does not go out
    /// at once is written by [`Self::last_words`], which has to follow.
    ///
    /// 发出会话的最后一条消息，但不等网络：一时写不出去的，由随后必须调用的
    /// [`Self::last_words`] 写完。
    pub fn say_last(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        let bytes = msg.write_to_bytes()?;
        match self {
            // Its writer is a task of its own.
            Stream::Mig(s) => return s.seal_and_queue(&bytes),
            _ => self.queue_tunnel(bytes.into())?,
        }
        match self.poll_flush(&mut Context::from_waker(futures::task::noop_waker_ref())) {
            Poll::Ready(r) => r,
            Poll::Pending => Ok(()),
        }
    }

    /// The end of a stream whose last message must arrive (doc 70 item 10). A socket closed with
    /// unread data resets the connection on Linux, and what the peer has not read yet is lost; a
    /// KCP session loses what is not acknowledged. So this side does not close first: it writes the
    /// rest, and reads until the peer closes. What it reads is thrown away undecoded, and where the
    /// framing allows it, not even decrypted; nothing of it is ever acted on.
    ///
    /// Bounded: `limit`, then the sending side is closed and the peer gets one more second; and
    /// [`LAST_WORDS_DISCARD`] bytes.
    ///
    /// 最后一条消息必须送到时，用它结束流（文档 70 第 10 项）。Linux 上接收缓冲还有未读数据就关闭
    /// 套接字，会重置连接，对方还没读到的内容会丢；KCP 会丢掉尚未确认的包。所以本端不先关：把剩下
    /// 的写完，一直读到对方关闭。读到的内容不解析，分帧方式允许时连解密也不做，直接丢弃，绝不执行。
    ///
    /// 有上限：最多等 `limit`，然后关闭写方向，再给对方一秒；丢弃的数据最多
    /// [`LAST_WORDS_DISCARD`] 字节。
    pub async fn last_words(mut self, limit: Duration) {
        // What was queued is encoded already. From here on TCP, KCP and local links take the bytes
        // as they come: no frame is collected in memory, and a bad one does not end this early.
        // WebSocket still collects whole messages, within the limit of its library, but does not
        // decrypt them. A migrating stream collects and decrypts whole frames as before, because
        // it has to go on following path changes.
        //
        // 排队的内容已经编码好。从这里起，TCP、KCP 和本机链路按到达的字节直接丢弃：内存里不攒整帧，
        // 坏帧也不会让收尾提前结束。WebSocket 仍按整条消息收（受其库的长度上限约束），但不解密。可迁
        // 移的流照旧收整帧并解密，因为它还要跟随换路。
        self.throw_away();
        let mut left = LAST_WORDS_DISCARD;
        if tokio::time::timeout(limit, self.discard(&mut left, false, &|| {}, &|| false))
            .await
            .is_ok()
        {
            return;
        }
        let close = self.close_and_discard(&mut left, &|| {});
        tokio::time::timeout(LAST_WORDS_AFTER_CLOSE, close)
            .await
            .ok();
    }

    /// What still comes in is not even decrypted, see [`Self::last_words`].
    fn throw_away(&mut self) {
        match self {
            Stream::Tcp(s) | Stream::Local(s, _) => s.set_raw(),
            Stream::WebSocket(s) => s.set_raw(),
            _ => {}
        }
    }

    async fn close_and_discard(&mut self, left: &mut usize, moved: &(dyn Fn() + Sync)) {
        let closed = match self {
            Stream::Tcp(s) | Stream::Local(s, _) => s.close().await.map_err(Into::into),
            Stream::WebSocket(s) => s.close_write().await,
            // Closing one path would make the peer resume over another.
            _ => Ok(()),
        };
        if closed.is_ok() {
            self.discard(left, false, moved, &|| false).await;
        }
    }

    /// Writes what is queued while reading and dropping what comes. Returns when the peer has
    /// closed or [said](Self::queue_end) that it ends, on an error, or when `left` bytes are used up.
    /// `only_write`: when everything is written, too. `moved` is told of everything that gets through.
    /// Nothing is read as long as `busy` says so.
    async fn discard(
        &mut self,
        left: &mut usize,
        only_write: bool,
        moved: &(dyn Fn() + Sync),
        busy: &(dyn Fn() -> bool + Sync),
    ) {
        let (mut written, mut ended) = (false, false);
        let mut later = pin!(tokio::time::sleep(Duration::ZERO));
        std::future::poll_fn(|cx| loop {
            if !written {
                match self.poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        moved();
                        written = true;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }
            if written && only_write {
                return Poll::Ready(());
            }
            if ended {
                return if written {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                };
            }
            if busy() {
                later
                    .as_mut()
                    .reset(tokio::time::Instant::now() + ASK_AGAIN);
                if later.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                continue;
            }
            match self.poll_next(cx) {
                Poll::Ready(Some(Ok(b))) if b.is_empty() && self.is_end() => ended = true,
                Poll::Ready(Some(Ok(b))) => match left.checked_sub(b.len().max(1)) {
                    Some(n) => {
                        moved();
                        *left = n;
                    }
                    None => return Poll::Ready(()),
                },
                Poll::Ready(_) => ended = true,
                Poll::Pending => return Poll::Pending,
            }
        })
        .await
    }

    /// QRDesk doc 63 item 2: what arrives while [`Self::send`] is stuck. None where nothing is read
    /// meanwhile, so that silence cannot be told from not looking.
    pub fn inbound(&self) -> Option<crate::qrd_mig::Inbound> {
        match self {
            Stream::Mig(s) => Some(s.inbound()),
            _ => None,
        }
    }

    /// QRDesk doc 63 item 2: a counter that moves while a long frame is still arriving, so that
    /// a large file or clipboard is not taken for silence. Always 0 where it cannot be seen:
    /// WebSocket, and a session behind the broker, which passes on whole frames.
    pub fn partial_reads(&self) -> u64 {
        match self {
            Stream::Tcp(s) | Stream::Local(s, _) => s
                .codec()
                .partial_reads()
                .load(std::sync::atomic::Ordering::Relaxed),
            Stream::Mig(s) => s.partial_reads(),
            _ => 0,
        }
    }

    #[inline]
    pub fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_raw(),
            Stream::WebSocket(s) => s.set_raw(),
            Stream::Tcp(s) => s.set_raw(),
            Stream::Local(..) => {} // tunnel bytes stay framed on the local link
            Stream::Mig(_) => crate::log::warn!("set_raw on a migrating stream ignored"),
        }
    }

    /// QRD (doc 29c C-2): limit the frame length the peer may announce
    /// (`usize::MAX` = no limit). Only the length-prefixed TCP framing (which
    /// KCP streams use too) needs it: WebSocket frames are bounded by
    /// tungstenite's own message limit, WebRTC is not built, and a migrating
    /// stream exists only after login, when no limit applies.
    #[inline]
    pub fn set_max_packet_length(&mut self, n: usize) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(_) => {}
            Stream::WebSocket(_) => {}
            Stream::Tcp(s) => s.set_max_packet_length(n),
            Stream::Local(s, _) => s.set_max_packet_length(n),
            Stream::Mig(_) => {
                crate::log::warn!("set_max_packet_length on a migrating stream ignored")
            }
        }
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_bytes(bytes).await,
            Stream::WebSocket(s) => s.send_bytes(bytes).await,
            Stream::Tcp(s) => s.send_bytes(bytes).await,
            Stream::Local(s, _) => s.send_bytes(bytes).await,
            Stream::Mig(s) => s.send_bytes(bytes).await,
        }
    }

    #[inline]
    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_raw(bytes).await,
            Stream::WebSocket(s) => s.send_raw(bytes).await,
            Stream::Tcp(s) => s.send_raw(bytes).await,
            Stream::Local(s, _) => s.send_raw(bytes).await,
            Stream::Mig(s) => s.send_raw(bytes).await,
        }
    }

    #[inline]
    pub fn set_key(&mut self, key: Key) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_key(key),
            Stream::WebSocket(s) => s.set_key(key),
            Stream::Tcp(s) => s.set_key(key),
            Stream::Local(..) => crate::log::warn!("set_key on a local link ignored"),
            Stream::Mig(_) => crate::log::warn!("set_key on a migrating stream ignored"),
        }
    }

    /// Doc 44: [`Self::set_key`] with the version the handshake agreed on.
    #[inline]
    pub fn set_encrypt(&mut self, enc: tcp::Encrypt) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_encrypt(enc),
            Stream::WebSocket(s) => s.set_encrypt(enc),
            Stream::Tcp(s) => s.set_encrypt(enc),
            Stream::Local(..) => crate::log::warn!("set_encrypt on a local link ignored"),
            Stream::Mig(_) => crate::log::warn!("set_encrypt on a migrating stream ignored"),
        }
    }

    /// The session encryption version in use; 0 = not encrypted.
    #[inline]
    pub fn enc_version(&self) -> u32 {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured() as u32,
            Stream::WebSocket(s) => s.enc_version(),
            Stream::Tcp(s) => s.enc_version(),
            Stream::Local(_, v) => *v,
            Stream::Mig(s) => s.enc_version(),
        }
    }

    /// Doc 44 §4.4: from here on the stream carries a TCP tunnel's bytes. With
    /// version 2 they stay encrypted; older peers expect them bare. Returns
    /// whether they are encrypted.
    pub fn start_tunnel(&mut self) -> bool {
        let encrypted = self.enc_version() >= 2;
        if !encrypted {
            self.set_raw();
        }
        encrypted
    }

    /// Sends tunnel bytes, after [`Self::start_tunnel`].
    pub async fn send_tunnel(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        if !self.is_secured() {
            return self.send_bytes(bytes).await;
        }
        for c in tcp::tunnel_chunks(bytes) {
            self.send_raw(c.to_vec()).await?;
        }
        Ok(())
    }

    /// As [`Self::send_tunnel`], but the bytes are only put into the stream's buffer;
    /// [`Self::poll_flush`] writes them. So a tunnel can be read while it is written to.
    ///
    /// 只放进缓冲区，由 [`Self::poll_flush`] 写出，这样写隧道的同时还能读。
    pub fn queue_tunnel(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            Stream::WebSocket(s) => s.queue_tunnel(bytes),
            Stream::Tcp(s) | Stream::Local(s, _) => s.queue_tunnel(bytes),
            // Only a session with a screen moves between paths.
            _ => crate::bail!("not a tunnel's stream"),
        }
    }

    /// As [`Self::send_bytes`]: not encrypted. See [`Self::queue_tunnel`].
    pub fn queue_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            Stream::WebSocket(s) => s.queue_bytes(bytes),
            Stream::Tcp(s) | Stream::Local(s, _) => Ok(s.start_send_unpin(bytes)?),
            _ => crate::bail!("not a tunnel's stream"),
        }
    }

    /// The keys that seal this stream's frames end to end, where a tunnel can say that it ends.
    fn end_seal(&mut self) -> Option<&mut tcp::Encrypt> {
        match self {
            Stream::WebSocket(s) => s.encryption(),
            Stream::Tcp(s) => s.2.as_mut(),
            // The broker passes on the frames of a local link and seals each anew, so there an empty
            // frame that is sealed means no more than one that is not.
            _ => None,
        }
        .filter(|e| e.version() >= 2)
    }

    /// Whether a tunnel over this stream can say that it ends, see [`Self::queue_end`].
    pub fn can_say_end(&mut self) -> bool {
        self.end_seal().is_some()
    }

    /// Says that this end of a tunnel ends properly, with everything sent before: a sealed frame with
    /// nothing in it. Without that word an end is none: the way a connection closes tells nothing
    /// about it, as the system closes it too when a program is killed, and a relay in between when
    /// it likes. The word cannot be forged. Older versions take the frame for a sign of life. False:
    /// this stream cannot say it.
    ///
    /// 表示隧道的这一端正常结束，此前的内容都已发出：一个加密过的空帧。没有它就不算正常结束：连接怎样关闭说明
    /// 不了什么，程序被强行结束时系统也会关闭连接，中间的中继也可以随时关闭。这个标记无法伪造。旧版本把它当成
    /// 存活信号。返回假：这条流没法表示。
    pub fn queue_end(&mut self) -> bool {
        let Some(end) = self.end_seal().map(|e| e.enc(&[])) else {
            return false;
        };
        self.queue_bytes(end.into()).is_ok()
    }

    /// Queues a tunnel's sign of life. Empty where the kind asked for is not possible: the broker
    /// seals every frame of a local link anew, and anything in it would be data then.
    pub fn queue_sign(&mut self, sign: Sign) -> ResultType<()> {
        let frame = match (sign, self.end_seal()) {
            (Sign::Byte, Some(_)) => vec![0],
            (Sign::Sealed, Some(e)) => e.enc(&[]),
            _ => vec![],
        };
        self.queue_bytes(frame.into())
    }

    /// Whether the frame read last was the other end's [`Self::queue_end`].
    pub fn is_end(&mut self) -> bool {
        self.end_seal().is_some_and(|e| e.end)
    }

    /// Writes what was queued. The send timeout does not apply.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<ResultType<()>> {
        match self {
            Stream::WebSocket(s) => s.poll_flush(cx),
            Stream::Tcp(s) | Stream::Local(s, _) => s.poll_flush_unpin(cx).map_err(Into::into),
            _ => Poll::Ready(Ok(())),
        }
    }

    /// Whether what has been read ends in the middle of a frame. Once the stream has ended this
    /// means that something is missing. WebSocket only passes on whole ones, so never there; nor on
    /// a stream without frames, such as an unencrypted tunnel.
    ///
    /// 已读到的内容是否停在一帧中间；流结束之后，这说明少了内容。WebSocket 只交出整条消息，所以看不出来；
    /// 没有分帧的流（例如不加密的隧道）也看不出来。
    pub fn is_mid_frame(&self) -> bool {
        match self {
            Stream::Tcp(s) | Stream::Local(s, _) => {
                s.codec().wants_the_rest() || !s.read_buffer().is_empty()
            }
            _ => false,
        }
    }

    /// Makes what this end of a tunnel sends last tell the other one that it is not whole: the start of
    /// a frame that never comes, see [`Self::is_mid_frame`]. Any relay passes it on. It replaces what
    /// was not written yet, as the system may take a write as a whole or not at all (Windows), and what
    /// was sent then ends between two frames. Over WebSocket it is an empty text, which an encrypted
    /// session takes for an error and a relay from b84 on tells the other end about; an older one
    /// passes over it. [`Self::close_and_wait`] has to follow. False if there is no way to say so: an
    /// unencrypted tunnel.
    ///
    /// 让隧道这一端最后发出的内容告诉对方它不完整：一个永远不会补全的帧头，见 [`Self::is_mid_frame`]。任何
    /// 中继都会转发它。它取代还没写出的内容：系统可能整段接受一次写入，也可能完全不接受（Windows），这时已发出的
    /// 部分恰好停在两帧之间。经 WebSocket 时是一条空文本：加密的会话把它当作错误，b84 起的中继会告诉另一端，更早的
    /// 中继忽略它。之后必须调用 [`Self::close_and_wait`]。没有办法表达时返回假：不加密的隧道。
    pub fn break_off(&mut self) -> bool {
        if self.enc_version() < 2 {
            return false;
        }
        let s = match self {
            Stream::Tcp(s) | Stream::Local(s, _) => s,
            Stream::WebSocket(s) => return s.queue_break().is_ok(),
            _ => return false,
        };
        crate::bytes_codec::cut_mid_frame(s.write_buffer_mut());
        true
    }

    /// The end of a stream whose peer closes when this end does: writes the rest, closes the sending
    /// side, and waits until the peer has closed, for `limit` at most. A socket closed right away
    /// resets the connection if anything still comes in, and then the peer may lose what it has not
    /// read yet.
    ///
    /// 对方会随本端一起关闭的流，用它结束：写完剩余内容，关闭写方向，再等对方关闭，最多等 `limit`。如果立即
    /// 关闭套接字，之后再有数据到达就会重置连接，对方还没读到的内容可能丢失。
    ///
    /// `moved`: see [`Self::discard`].
    pub async fn close_and_wait(mut self, limit: Duration, moved: &(dyn Fn() + Sync)) {
        self.throw_away();
        // As much as comes: closing earlier would reset the connection after all.
        let mut left = usize::MAX;
        let end = self.close_and_discard(&mut left, moved);
        tokio::time::timeout(limit, end).await.ok();
    }

    /// [`Self::close_and_wait`] after [`Self::queue_end`], to a peer that knows it and closes then.
    /// This side does not close first: a relay ends a session as soon as one side has closed, and
    /// that resets the other one if it is still sending.
    ///
    /// 在 [`Self::queue_end`] 之后代替 [`Self::close_and_wait`]，用于认得这个标记、随后会关闭的对方。本端不先
    /// 关：中继在一方关闭后立即结束会话，另一方如果还在发送，连接就会被重置。
    ///
    /// Both sides may end at the same moment and wait for each other: the other one's word is enough,
    /// so what comes is still opened here.
    /// 两端可能同时结束、互相等待：收到对方的标记就够了，所以这里仍要解开收到的内容。
    ///
    /// `busy`: the other end is still taking what was sent. Nobody wants what it sends itself, so that
    /// is not read meanwhile: it would only take the line from the last part. It is read again when
    /// the other end stands still, as both may be waiting like this.
    ///
    /// `busy`：对方还在接收本端发出的内容。对方自己发来的已经没有人要，这期间先不读，否则只会与最后一部分争用
    /// 线路。对方停住时恢复读取，因为两端可能都在这样等。
    pub async fn wait_until_closed(
        mut self,
        limit: Duration,
        moved: &(dyn Fn() + Sync),
        busy: &(dyn Fn() -> bool + Sync),
    ) {
        let mut left = usize::MAX;
        tokio::time::timeout(limit, self.discard(&mut left, false, moved, busy))
            .await
            .ok();
    }

    /// Hands over the rest and ends, over a carrier that delivers it in any case (KCP). What comes
    /// meanwhile is dropped: the peer may not read before it has written.
    ///
    /// 交出剩余内容后结束，用于自己会负责送达的承载（KCP）。期间收到的内容丢弃：对方可能写完之前不读。
    pub async fn write_out(mut self, limit: Duration, moved: &(dyn Fn() + Sync)) {
        self.throw_away();
        let mut left = usize::MAX;
        tokio::time::timeout(limit, self.discard(&mut left, true, moved, &|| false))
            .await
            .ok();
    }

    /// What the stream runs over, if that is a `T`.
    pub fn carrier<T: 'static>(&self) -> Option<&T> {
        match self {
            Stream::Tcp(s) => s.get_ref().0.as_any().downcast_ref(),
            _ => None,
        }
    }

    /// [`Self::next`] for a poll function. `next` keeps nothing of its own between two polls, so a
    /// new one each time loses nothing.
    pub fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<bytes::BytesMut, std::io::Error>>> {
        pin!(self.next()).poll(cx)
    }

    /// 0 = none.
    pub fn send_timeout(&self) -> u64 {
        match self {
            Stream::WebSocket(s) => s.send_timeout(),
            Stream::Tcp(s) | Stream::Local(s, _) => s.3,
            _ => 0,
        }
    }

    #[inline]
    pub fn is_secured(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured(),
            Stream::WebSocket(s) => s.is_secured(),
            Stream::Tcp(s) => s.is_secured(),
            // Doc 53: in clear, but only between two processes of this program
            // on one Mac, over the broker's authorized socket; the network leg
            // is the broker's, and it is encrypted there.
            Stream::Local(..) => true,
            Stream::Mig(_) => true,
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        timeout: u64,
    ) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.next_timeout(timeout).await,
            Stream::WebSocket(s) => s.next_timeout(timeout).await,
            Stream::Tcp(s) => s.next_timeout(timeout).await,
            Stream::Local(s, _) => s.next_timeout(timeout).await,
            Stream::Mig(s) => s.next_timeout(timeout).await,
        }
    }

    /// establish connect from websocket
    #[inline]
    pub async fn connect_websocket(
        url: impl AsRef<str>,
        local_addr: Option<SocketAddr>,
        proxy_conf: Option<&config::Socks5Server>,
        timeout_ms: u64,
    ) -> ResultType<Self> {
        let ws_stream =
            websocket::WsFramedStream::new(url, local_addr, proxy_conf, timeout_ms).await?;
        log::debug!("WebSocket connection established");
        Ok(Self::WebSocket(ws_stream))
    }

    /// send message
    #[inline]
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.send(msg).await,
            Self::WebSocket(ws) => ws.send(msg).await,
            Self::Tcp(tcp) => tcp.send(msg).await,
            Self::Local(s, _) => s.send(msg).await,
            Self::Mig(s) => s.send(msg).await,
        }
    }

    /// receive message
    #[inline]
    pub async fn next(&mut self) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.next().await,
            Self::WebSocket(ws) => ws.next().await,
            Self::Tcp(tcp) => tcp.next().await,
            Self::Local(s, _) => s.next().await,
            Self::Mig(s) => s.next().await,
        }
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.local_addr(),
            Self::WebSocket(ws) => ws.local_addr(),
            Self::Tcp(tcp) => tcp.local_addr(),
            Self::Local(s, _) => s.local_addr(),
            Self::Mig(s) => s.local_addr(),
        }
    }

    #[inline]
    pub fn from(stream: TcpStream, stream_addr: SocketAddr) -> Self {
        // legacy 1.9 (send backpressure): accepted sessions get the same send backpressure.
        crate::tcp::set_notsent_lowat(&stream);
        Self::Tcp(tcp::FramedStream::from(stream, stream_addr))
    }

    /// QRDesk doc 53: a local link (see [`Stream::Local`]) over any byte
    /// stream, for a session whose network side uses encryption `enc_version`.
    pub fn local(
        io: impl tcp::TcpStreamTrait + Send + Sync + 'static,
        peer_addr: SocketAddr,
        enc_version: u32,
    ) -> Self {
        Self::Local(tcp::FramedStream::from(io, peer_addr), enc_version)
    }

    /// [`Self::local`] on a stream another framing has already read from:
    /// `read_buf` holds what it had read beyond its last frame.
    pub fn local_with_buffered(
        io: impl tcp::TcpStreamTrait + Send + Sync + 'static,
        peer_addr: SocketAddr,
        enc_version: u32,
        read_buf: bytes::BytesMut,
    ) -> Self {
        Self::Local(
            tcp::FramedStream::from_with_buffered(io, peer_addr, read_buf),
            enc_version,
        )
    }

    /// Whether this is a session agent's local link to the broker.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local(..))
    }

    /// QRDesk 1.0 b32: turns a secured framed stream into a migrating one.
    /// Returns the path finder's handle, or None (stream unchanged) when the
    /// stream cannot migrate (WebSocket, raw, not secured, already wrapped).
    pub fn qrd_wrap(&mut self, label: &str, controller: bool) -> Option<crate::qrd_mig::MigCtl> {
        match self {
            Self::Tcp(fs) if fs.is_secured() => {}
            _ => return None,
        }
        let Self::Tcp(fs) = self.take() else {
            unreachable!()
        };
        match crate::qrd_mig::MigStream::try_wrap(fs, label, controller) {
            Ok((m, ctl)) => {
                *self = Self::Mig(Box::new(m));
                Some(ctl)
            }
            Err((fs, e)) => {
                // Put the session's stream back: the placeholder is dead.
                *self = Self::Tcp(fs);
                crate::log::warn!("path migration not available: {}", e);
                None
            }
        }
    }

    /// Label of the path a migrating session currently uses.
    pub fn qrd_path_label(&self) -> Option<String> {
        match self {
            Self::Mig(s) => Some(s.path_label()),
            _ => None,
        }
    }

    #[inline]
    #[cfg(feature = "webrtc")]
    pub fn get_webrtc_stream(&self) -> Option<webrtc::WebRTCStream> {
        match self {
            Self::WebRTC(s) => Some(s.clone()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod last_words_tests {
    use super::*;
    use crate::protos::message::{Message, Misc};
    use std::time::Instant;
    use tokio::net::TcpListener;

    const WHY: &str = "sharing stopped";
    const LIMIT: Duration = Duration::from_secs(4);

    fn why() -> Message {
        let mut misc = Misc::new();
        misc.set_close_reason(WHY.to_owned());
        let mut msg = Message::new();
        msg.set_misc(misc);
        msg
    }

    fn is_why(b: &[u8]) -> bool {
        <Message as protobuf::Message>::parse_from_bytes(b)
            .is_ok_and(|m| m.misc().close_reason() == WHY)
    }

    /// The second one takes in little at a time, like a peer behind a slow network: the rest of
    /// what it is sent waits on the first one's side.
    async fn sockets() -> (TcpStream, TcpStream) {
        let l = tokio::net::TcpSocket::new_v4().unwrap();
        l.set_recv_buffer_size(16 * 1024).unwrap();
        l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let l: TcpListener = l.listen(1).unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap());
        let (c, s) = tokio::join!(c, l.accept());
        (c.unwrap(), s.unwrap().0)
    }

    async fn tcp() -> (Stream, Stream) {
        let (a, b) = sockets().await;
        let addr = a.local_addr().unwrap();
        (Stream::from(a, addr), Stream::from(b, addr))
    }

    /// The host's side first.
    async fn encrypted() -> (Stream, Stream) {
        let (mut a, mut b) = tcp().await;
        let t: [&[u8]; 1] = [b"handshake"];
        let enc = |controller| tcp::Encrypt::new_v2(Key([7; 32]), &t, controller).unwrap();
        a.set_encrypt(enc(false));
        b.set_encrypt(enc(true));
        (a, b)
    }

    /// A controller that sends input, is slow to read, and closes once it has the reason.
    async fn slow_peer(peer: Stream, frames: usize) -> bool {
        reads_after(peer, frames, tokio::time::sleep(Duration::from_millis(300))).await
    }

    async fn reads_after<F: std::future::Future>(mut peer: Stream, frames: usize, when: F) -> bool {
        for _ in 0..frames {
            if peer.send_raw(vec![5; 1000]).await.is_err() {
                break;
            }
        }
        when.await;
        while let Some(Ok(b)) = peer.next().await {
            if is_why(&b) {
                return true;
            }
        }
        false
    }

    /// The peer gets the reason, although its input is left unread and 1 MB is on the way to it.
    async fn arrives(mut host: Stream, peer: Stream) {
        let (read, may_read) = tokio::sync::oneshot::channel::<()>();
        let peer = tokio::spawn(reads_after(peer, 100, may_read));
        for _ in 0..20 {
            // Until one is stuck: the peer reads nothing yet. What is left of that one stays queued.
            let send = host.send_raw(vec![6; 50_000]);
            match tokio::time::timeout(Duration::from_millis(200), send).await {
                Ok(sent) => sent.unwrap(),
                Err(_) => break,
            }
        }
        let start = Instant::now();
        // It does not wait for the peer: that goes on only after this.
        host.say_last(&why()).unwrap();
        read.send(()).unwrap();
        host.last_words(LIMIT).await;
        assert!(peer.await.unwrap());
        // The peer closed, so the whole time was not needed.
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    /// While the other end is busy with the last part, nothing of what it sends is read; afterwards it
    /// is, until it says that it ends.
    #[tokio::test]
    async fn qrd_wait_until_closed_reads_nothing_while_busy() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (host, mut peer) = encrypted().await;
        let busy = std::sync::Arc::new(AtomicBool::new(true));
        let b = busy.clone();
        let wait = tokio::spawn(async move {
            let busy = || b.load(Ordering::SeqCst);
            host.wait_until_closed(Duration::from_secs(20), &|| {}, &busy)
                .await
        });
        let sends = tokio::spawn(async move {
            // More than any socket buffer.
            for _ in 0..1_000 {
                peer.send_raw(vec![1; 60_000]).await.unwrap();
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!sends.is_finished() && !wait.is_finished());
        busy.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(20), sends)
            .await
            .unwrap()
            .unwrap();
        // The peer is dropped now.
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn the_reason_arrives_over_tcp() {
        let (host, peer) = tcp().await;
        arrives(host, peer).await;
        let (host, peer) = encrypted().await;
        arrives(host, peer).await;
    }

    #[tokio::test]
    async fn the_reason_arrives_on_a_local_link() {
        let addr = "127.0.0.1:1".parse().unwrap();
        let (a, b) = tokio::io::duplex(8 * 1024 * 1024);
        arrives(Stream::local(a, addr, 2), Stream::local(b, addr, 2)).await;
    }

    #[tokio::test]
    async fn the_reason_arrives_on_a_migrating_stream() {
        let (mut host, mut peer) = encrypted().await;
        let _ctl = host.qrd_wrap("host", false).unwrap();
        let _ctl = peer.qrd_wrap("peer", true).unwrap();
        arrives(host, peer).await;
    }

    #[tokio::test]
    async fn the_reason_arrives_over_websocket() {
        let (a, b) = sockets().await;
        let addr = a.local_addr().unwrap();
        let host = websocket::WsFramedStream::from_tcp_stream(a, addr);
        let mut host = Stream::WebSocket(host.await.unwrap());
        let role = tungstenite::protocol::Role::Server;
        let mut peer = tokio_tungstenite::WebSocketStream::from_raw_socket(b, role, None).await;
        let peer = tokio::spawn(async move {
            use futures::StreamExt;
            for _ in 0..100 {
                let m = tungstenite::Message::Binary(vec![5; 1000].into());
                peer.send(m).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            while let Some(Ok(m)) = peer.next().await {
                if is_why(&m.into_data()) {
                    return true;
                }
            }
            false
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        host.say_last(&why()).unwrap();
        host.last_words(LIMIT).await;
        assert!(peer.await.unwrap());
    }

    /// Nothing the other side does keeps the stream longer than the limit and one second.
    #[tokio::test]
    async fn it_ends_whatever_the_peer_does() {
        let limit = Duration::from_millis(500);
        let ends = |mut host: Stream| async move {
            let start = Instant::now();
            host.say_last(&why()).unwrap();
            host.last_words(limit).await;
            start.elapsed()
        };
        let most = limit + LAST_WORDS_AFTER_CLOSE + Duration::from_millis(500);

        // Sends without end and never reads.
        let (host, mut peer) = encrypted().await;
        let flood = tokio::spawn(async move {
            while peer.send_raw(vec![5; 1000]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let took = ends(host).await;
        assert!(took >= limit && took < most, "{took:?}");
        flood.await.unwrap();

        // Silent, but it closes once this side has.
        let (host, mut peer) = tcp().await;
        let peer = tokio::spawn(async move { while let Some(Ok(_)) = peer.next().await {} });
        let took = ends(host).await;
        assert!(took >= limit && took < limit + LAST_WORDS_AFTER_CLOSE);
        peer.await.unwrap();

        // Already gone.
        let (host, peer) = tcp().await;
        drop(peer);
        assert!(ends(host).await < limit);

        // Reads nothing while much is still to be written.
        let (mut host, _peer) = tcp().await;
        host.queue_bytes(vec![0; 32 * 1024 * 1024].into()).unwrap();
        let took = ends(host).await;
        assert!(took >= limit && took < most, "{took:?}");
    }

    /// A header that announces 1 GB, then what is no frame: nothing is collected for it, and it
    /// does not end this early.
    #[tokio::test]
    async fn broken_frames_do_not_matter() {
        use tokio::io::AsyncWriteExt;
        let (host, mut peer) = sockets().await;
        let addr = host.local_addr().unwrap();
        peer.write_all(&[0xff; 9]).await.unwrap();
        let peer = tokio::spawn(slow_peer(Stream::from(peer, addr), 100));
        let mut host = Stream::from(host, addr);
        host.set_max_packet_length(1000);
        host.say_last(&why()).unwrap();
        host.last_words(LIMIT).await;
        assert!(peer.await.unwrap());
    }

    #[tokio::test]
    async fn the_amount_is_limited() {
        let (mut host, mut peer) = tcp().await;
        let flood = tokio::spawn(async move {
            let block = bytes::Bytes::from(vec![5; 1024 * 1024]);
            while peer.send_bytes(block.clone()).await.is_ok() {}
        });
        let mut left = 8 * 1024 * 1024;
        let all = tokio::time::timeout(
            Duration::from_secs(20),
            host.discard(&mut left, false, &|| {}, &|| false),
        )
        .await;
        assert!(all.is_ok());
        drop(host);
        flood.await.unwrap();
    }

    /// Why all of this is needed: on Linux the reason is lost if the socket is closed at once,
    /// with input unread and the reason not yet taken in by the peer. It depends on the system,
    /// so it is run by hand.
    ///
    /// 证明收尾是必需的：Linux 上若有输入没读、对方也还没收下原因，说完立刻关闭，原因就会丢。结果取决
    /// 于系统，只手工运行。
    #[tokio::test]
    #[ignore]
    async fn without_it_the_reason_is_lost_on_linux() {
        let mut lost = 0;
        for _ in 0..20 {
            let (mut host, peer) = encrypted().await;
            let peer = tokio::spawn(slow_peer(peer, 100));
            tokio::time::sleep(Duration::from_millis(100)).await;
            host.send_raw(vec![6; 60_000]).await.unwrap();
            host.say_last(&why()).unwrap();
            // All of it is in the system's hands.
            futures::future::poll_fn(|cx| host.poll_flush(cx))
                .await
                .unwrap();
            drop(host);
            lost += usize::from(!peer.await.unwrap());
        }
        println!("lost {lost} of 20");
        // macOS loses some too.
        if cfg!(target_os = "linux") {
            assert!(lost > 0);
        }
    }
}
