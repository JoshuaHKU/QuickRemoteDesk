//! Carries a tunnel's bytes between the local program and the session's stream, at both ends of a
//! tunnel.
//!
//! The two directions do not wait for each other. An end that writes and reads nothing until that
//! is done stops the other end's writing; when both do so at the same moment, with much going both
//! ways, the tunnel stands still for good. That happened up to b76.
//!
//! A program must not take the end of a tunnel for the end of the data if some may be missing: then
//! its connection is reset ([`Pump::whole`]). It is set up for that from the start: a process that is
//! killed or exits runs no code any more, and the system closes its sockets.
//!
//! 在本地程序与会话的流之间传送隧道的内容，隧道两端都用它。两个方向互不等待：一端如果写完之前什么都不读，
//! 对方的写也会停住；双向都有大量数据、两端又恰好同时这样做时，隧道就永远停在那里（b76 及以前会这样）。
//!
//! 可能少了内容时，不能让程序把隧道的结束当成数据的结尾：这时重置它的连接（[`Pump::whole`]）。这一点从一开始
//! 就设好：进程被强行结束或直接退出时不会再执行任何代码，套接字由系统关闭。

use crate::{kcp_stream, qrd_kept, qrd_tunnel_beats::Beats};
use hbb_common::{
    anyhow::{anyhow, Error},
    bytes::Bytes,
    futures::{FutureExt, SinkExt, StreamExt},
    log,
    stream::Sign,
    tokio::{
        self,
        net::TcpStream,
        time::{timeout_at, Instant},
    },
    tokio_util::codec::{BytesCodec, Framed},
    ResultType, Stream,
};
use std::{
    future::poll_fn,
    io::ErrorKind,
    task::{Context, Poll},
    time::Duration,
};

/// Each side of the pump takes nothing more in while it is still writing what came before, so that
/// a program that does not read slows the other one down.
///
/// 上一段没有写完时，同一方向不再读新的，这样不收数据的程序会让对方慢下来。
pub struct Pump {
    local: Framed<TcpStream, BytesCodec>,
    /// Since when bytes are being written to the local program.
    to_local: Option<Instant>,
    /// Since when bytes are being written to the tunnel.
    to_tunnel: Option<Instant>,
    /// And they are the program's, not a sign of life.
    from_program: bool,
    limits: Option<Limits>,
    /// The local program sends nothing more. What came for it before is still written.
    local_end: Option<Error>,
    down_first: bool,
    /// The other end says when it ends properly (`Stream::queue_end`).
    says_end: bool,
    /// How our signs of life look.
    sign: Sign,
    /// The local program ended the tunnel.
    by_local: bool,
    /// The local program or service reset its connection. Only noted if the other end can be told.
    local_broke: bool,
    /// The tunnel has ended, by either side, and nothing is known to be missing. As long as this is
    /// not set, dropping the pump resets the program's connection.
    ///
    /// If the other end [says](Self::says_end) when it ends properly, nothing else counts as that.
    /// Otherwise, with one up to b82, known: a frame that broke off, an end that came without the peer
    /// closing properly (KCP), a reset (TCP), or no end at all, as when the peer falls silent or the
    /// session is closed here. A reset may throw away what was under way, and nothing tells whether it
    /// did. Not known, and passed on as a normal end, as ever: a TCP connection that the system of the
    /// peer closed between two frames, or a relay did while the program here was not sending.
    ///
    /// 隧道已由某一方结束，而且没有发现少了内容。没有设置它时，丢弃本对象会重置程序的连接。
    ///
    /// 对方会说明正常结束时，只认这个说明。否则（b82 及以前），能发现的：一帧只到了一半；对方没有正常关闭
    /// （KCP）；被重置（TCP）；根本没有结束标志，例如对方没了动静，或会话在本机被关闭。重置可能丢掉还在路上的
    /// 内容，而且看不出有没有丢。发现不了、仍旧当作正常结束的：对方的系统恰好在两帧之间关闭了 TCP 连接，或者
    /// 本地程序没在发送时，中继在两帧之间关闭了连接。
    whole: bool,
    /// Nothing is between the two ends that could turn a reset into a proper close.
    direct: bool,
    /// Something of the program's could not be sent through the tunnel.
    unsent: bool,
    /// And that was because the peer reset it. Linux tells of a reset only once: what is read after a
    /// write has heard of it looks like a proper close.
    ///
    /// 而且原因是对方重置了连接。Linux 只报告一次重置：写入先得知之后，再读到的看上去就像正常关闭。
    was_reset: bool,
    /// The same for the local connection.
    local_reset: bool,
}

/// `BrokenPipe` is none: the other side had closed properly, or how it ended is yet to be read.
///
/// `BrokenPipe` 不算：对方此前已正常关闭，或者结束的方式还没读到。
fn is_reset(e: &std::io::Error) -> bool {
    // The second is what Windows reports as 10053.
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}

impl Drop for Pump {
    fn drop(&mut self) {
        if !self.whole {
            // Closing resets, see `resets_when_closed`.
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            keep_until_taken(self.local.get_ref());
        } else {
            self.local.get_ref().set_linger(None).ok();
        }
    }
}

/// From now on the program's connection is reset however it is closed, also by the system when this
/// process ends.
///
/// 从现在起，程序的连接无论怎样关闭都是重置，包括本进程结束时由系统关闭。
pub fn resets_when_closed(local: &Framed<TcpStream, BytesCodec>) {
    if let Err(e) = local.get_ref().set_linger(Some(Duration::ZERO)) {
        log::debug!("tunnel: linger not set: {e}");
    }
}

/// `Hash.qrd_caps`: this device says when a tunnel ends properly.
pub const CAP_TUNNEL_END: u32 = 1 << 1;

/// What is left to do when a tunnel has ended, so that the side that did not end it gets the last part.
///
/// 隧道结束后，为了让没有先结束的那一侧收到最后一部分，还要做什么。
pub enum LastPart {
    /// The other end of the tunnel closes when this one does. If that knows the end of a tunnel
    /// (`Stream::queue_end`), it gets the rest and takes this for a break.
    Close,
    /// It has been told of the end, and closes then.
    Wait,
    /// The local program has not ended its side yet.
    Local(Pump),
}

/// Whether the other end of `stream` still takes the last part, as [`LastPart::finish`] sees it.
fn takes_the_rest(stream: &Stream) -> impl Fn() -> bool + Send + Sync {
    kcp_stream::still_takes(stream, TAKES)
}

/// How long the other end may stand still, and how long it may have had everything.
/// 对方最多可以停住多久，以及收齐之后再等多久。
const TAKES: (Duration, Duration) = (kcp_stream::STILL_TAKES, kcp_stream::HAS_ALL);

impl LastPart {
    /// Only so many wait at a time, see `qrd_kept`. Over KCP, `KcpStream::finish` must follow.
    ///
    /// 收尾并结束本侧隧道，把已写出的最后一部分交给对方；并发等待数受 `qrd_kept` 限制，同时等待过多时最久
    /// 没有进展的那一条会被提前放弃（只写一行 info 日志，本函数仍正常返回 `()`，调用者拿不到“未完成”的返回码）。
    /// 在 KCP 上结束后调用者还必须接着调用 `KcpStream::finish`，把 FIN 真正交给对端。
    pub async fn finish(self, stream: Stream) {
        let busy = takes_the_rest(&stream);
        self.finish_while(stream, busy).await
    }

    /// `busy`: whether the other end still takes the last part, see [`Stream::wait_until_closed`].
    async fn finish_while(self, stream: Stream, busy: impl Fn() -> bool + Send + Sync) {
        let kcp = kcp_stream::progress(&stream);
        let over_kcp = kcp.is_some();
        let progress = kcp.unwrap_or_default();
        let done = async {
            let moved = || progress.moved();
            match self {
                // KCP delivers what was written in any case. Up to b82 the other end does not close
                // while its program goes on sending, and this one waited for more than a minute.
                // KCP 自己会送达已写出的内容。b82 及以前的对方，在它的程序继续发送时不会关闭，这里会白等一分多钟。
                Self::Close if over_kcp => stream.write_out(LAST_PART, &moved).await,
                Self::Close => stream.close_and_wait(LAST_PART, &moved).await,
                Self::Wait => stream.wait_until_closed(LAST_PART, &moved, &busy).await,
                Self::Local(pump) => {
                    // The other end waits for this.
                    drop(stream);
                    pump.let_go(&moved).await;
                }
            }
        };
        if !qrd_kept::STREAMS.keep(&progress, done).await {
            log::info!(
                "too many tunnels wait for their last part, one that stands still is given up"
            );
        }
    }
}

/// Keeps a socket that is about to be reset open until the program has taken what was written, for
/// [`taken::MAX`] at most: a reset throws away what is under way. On a Mac the kernel may also ignore a
/// reset that comes meanwhile: a program that read slowly then saw no end at all, and waited for good. A
/// process that is killed cannot do this: a program that is slow at that moment still waits.
///
/// 即将重置的套接字先保留，直到程序收完已写出的内容，最多 [`taken::MAX`]：重置会丢掉还在路上的内容。在 macOS
/// 上，内核还可能忽略这时到达的重置：读得慢的程序看不到任何结束，会一直等下去。进程被强行结束时来不及这样做，那一刻读得慢的
/// 程序仍会一直等。
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn keep_until_taken(socket: &TcpStream) {
    use std::os::fd::AsFd;
    if let Ok(socket) = socket.as_fd().try_clone_to_owned() {
        taken::KEPT.keep(socket);
    }
}

/// A thread of its own: closing a session also ends its runtime, and every task with it.
///
/// 用单独的线程：关闭会话时，它的运行时和其中的所有任务会一起结束。
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod taken {
    use hbb_common::libc;
    use std::{
        collections::VecDeque,
        os::fd::{AsRawFd, OwnedFd},
        sync::{Mutex, MutexGuard, PoisonError},
        time::{Duration, Instant},
    };

    pub const MAX: Duration = Duration::from_secs(30);
    pub static KEPT: Kept = Kept(Mutex::new(VecDeque::new()));

    /// Oldest first, `qrd_kept::HARD_MAX` at most. The thread runs as long as there are any.
    pub struct Kept(Mutex<VecDeque<(OwnedFd, Instant)>>);

    impl Kept {
        fn list(&self) -> MutexGuard<'_, VecDeque<(OwnedFd, Instant)>> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub fn keep(&'static self, socket: OwnedFd) {
            if !is_left(&socket) {
                return;
            }
            let mut list = self.list();
            list.push_back((socket, Instant::now()));
            if list.len() > crate::qrd_kept::HARD_MAX {
                list.pop_front();
            } else if list.len() == 1 {
                let thread = std::thread::Builder::new().name("qrd-taken".to_owned());
                if thread.spawn(|| self.watch()).is_err() {
                    list.clear();
                }
            }
        }

        fn watch(&self) {
            loop {
                std::thread::sleep(Duration::from_millis(10));
                let mut list = self.list();
                list.retain(|(s, since)| since.elapsed() < MAX && is_left(s));
                if list.is_empty() {
                    return;
                }
            }
        }
    }

    /// Whether the program has not taken everything yet.
    #[cfg(target_os = "linux")]
    fn is_left(socket: &OwnedFd) -> bool {
        let fd = socket.as_raw_fd();
        let mut n: libc::c_int = 0;
        let mut p = libc::pollfd {
            fd,
            events: 0,
            revents: 0,
        };
        // SAFETY: the descriptor is ours and open; each call writes only the one value it is given.
        unsafe {
            // Not when the program is gone: nothing gets through then.
            libc::poll(&mut p, 1, 0) == 0 && libc::ioctl(fd, libc::TIOCOUTQ, &mut n) == 0 && n > 0
        }
    }

    /// Whether the program has not taken everything yet.
    #[cfg(target_os = "macos")]
    fn is_left(socket: &OwnedFd) -> bool {
        let mut n: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&n) as libc::socklen_t;
        // SAFETY: the descriptor is ours and open, and `n` and `size` are valid for the call, which
        // writes at most `size` bytes.
        let res = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NWRITE,
                &mut n as *mut _ as *mut libc::c_void,
                &mut size,
            )
        };
        res == 0 && n > 0
    }
}

/// How long the last part may take: for a local program that has ended its side, where writes have
/// no limit otherwise, and for the other end of the tunnel, together with the word that it ended or
/// broke off. That end may only get it once its program reads again.
///
/// 最后一部分最多可以用多久：本地程序已结束自己这一侧、而写入没有其他时限时；以及送给隧道另一端时，连同“已正常
/// 结束”或“已中断”的说明。另一端的程序恢复读取之后才可能收到。
const LAST_PART: Duration = Duration::from_secs(120);

/// How long a local program may go on sending after its tunnel has ended. Nobody reads that any more, so
/// not longer than it takes to read the last part, which this computer has already.
///
/// 隧道结束后，本地程序最多还能继续发送多久。这些内容已经没有人读，所以只留够读完最后一部分的时间；那部分已经
/// 在本机。
const LET_GO: Duration = Duration::from_secs(30);

/// How long one write may take.
#[derive(Clone, Copy)]
pub struct Limits {
    pub local: Duration,
    pub tunnel: Duration,
}

/// What [`Pump::step`] reports. After `End` the pump must not be used any more; after `WriteFailed`
/// it may be, for what the other side still sends.
///
/// [`Pump::step`] 报告的事件。`End` 之后不能再用；`WriteFailed` 之后还可以继续读另一方发来的内容。
#[derive(Debug)]
pub enum Step {
    /// The local program sent something, and it is on its way.
    FromLocal,
    /// The tunnel brought something for the local program.
    FromTunnel,
    /// The tunnel brought a sign of life, see `qrd_tunnel_beats`.
    Beat,
    /// The local program has taken what came before; the tunnel is read again.
    LocalWritten,
    /// Nothing could be written. What the other side has sent can still be read.
    WriteFailed(Error),
    End(Error),
}

impl Pump {
    /// `limits`: `None` lets a slow program or line take as long as it needs, see `LAST_PART`.
    /// `says_end`: the other end knows `Stream::queue_end`, so it uses it, and gets it from here.
    pub fn new(
        local: Framed<TcpStream, BytesCodec>,
        limits: Option<Limits>,
        says_end: bool,
    ) -> Self {
        resets_when_closed(&local);
        Self {
            local,
            to_local: None,
            to_tunnel: None,
            from_program: false,
            limits,
            local_end: None,
            down_first: false,
            says_end,
            sign: Sign::Empty,
            by_local: false,
            local_broke: false,
            whole: false,
            direct: false,
            unsent: false,
            was_reset: false,
            local_reset: false,
        }
    }

    /// `direct`: no relay and no proxy. How a peer up to b82 closes then tells whether all has come.
    ///
    /// `direct`：不经中继，也不经代理。这时从 b82 及以前的对方怎样关闭，就能看出内容是否到齐。
    pub fn set_direct(&mut self, direct: bool) {
        self.direct = direct;
    }

    /// After `End`: whether nothing is known to be missing.
    pub fn is_whole(&self) -> bool {
        self.whole
    }

    /// After `End`: what is still to do. None: nothing, and `stream` may be dropped.
    pub fn close(mut self, stream: &mut Stream) -> Option<LastPart> {
        if !self.whole {
            // The other end gets what came before, and the program there an error as this one had.
            // 对方仍收到之前的内容，那边的程序则和本地一样看到出错。
            return self.local_broke.then_some(LastPart::Close);
        }
        if !self.by_local {
            // One up to b82 does not say whether that was all. If it closes with our program's data
            // unread, TCP resets the connection, and the last part may be lost: not whole. A proper
            // close comes after everything, but a relay up to b82 makes one of a reset, too. That
            // only happens while the program is sending, and then its connection is reset.
            //
            // b82 及以前的对方不会说明是否传完。它关闭时如果还有本地程序的数据没读，TCP 会重置连接，最后一部分
            // 可能丢失，不算完整。正常关闭总在全部内容之后才到；但 b82 及以前的中继会把重置也变成正常关闭。这只
            // 发生在程序还在发送的时候，这时就重置程序的连接。
            if self.says_end || self.direct {
                return Some(LastPart::Local(self));
            }
            self.whole = !self.is_sending();
            return None;
        }
        if self.says_end && stream.queue_end() {
            return Some(LastPart::Wait);
        }
        // The broker has the connection, and ends it by itself.
        (!matches!(stream, Stream::Local(..))).then_some(LastPart::Close)
    }

    fn not_sent(&mut self, e: &Error) {
        self.unsent |= self.from_program;
        self.was_reset |= e.downcast_ref().is_some_and(is_reset);
    }

    /// After `End`: whether something that the program has sent did not get through.
    fn is_sending(&mut self) -> bool {
        self.unsent
            || (self.to_tunnel.is_some() && self.from_program)
            || matches!(self.local.next().now_or_never(), Some(Some(Ok(_))))
    }

    /// Ends the connection of the local program, which may still be sending: a socket closed before it has
    /// been read empty resets the connection, and that throws away what the program has not read yet. So
    /// this side ends first, and what still comes is dropped until the program closes too.
    ///
    /// 结束本地程序的连接。程序可能还在发送：套接字里还有没读的内容就关闭，会重置连接，程序还没读到的内容也随之
    /// 丢失。所以先结束本端的发送，再丢弃继续到来的内容，直到程序也关闭。
    async fn let_go(mut self, moved: &(dyn Fn() + Sync)) {
        self.local.get_ref().set_linger(None).ok();
        let end = async {
            if SinkExt::<Bytes>::close(&mut self.local).await.is_ok() {
                while let Some(Ok(_)) = self.local.next().await {
                    moved();
                }
            }
        };
        timeout_at(Instant::now() + LET_GO, end).await.ok();
    }

    /// The last chance before the tunnel is given up for its silence: what the system has received by
    /// now is read first. None: nothing.
    ///
    /// 因为隧道没有动静而放弃之前的最后一次机会：先读系统到此刻为止已收到的内容。返回 None：没有。
    pub async fn last_look(&mut self, stream: &mut Stream) -> Option<Step> {
        // Only then does the runtime know what has come; time alone may have passed so far.
        tokio::task::yield_now().await;
        // `poll` turns it round.
        self.down_first = false;
        match self.step(stream).now_or_never() {
            Some(s @ (Step::Beat | Step::FromTunnel | Step::End(_))) => Some(s),
            _ => None,
        }
    }

    /// Whether the tunnel is being read. Not while the local program is slow, and then its silence
    /// means nothing.
    pub fn reads_tunnel(&self) -> bool {
        self.to_local.is_none()
    }

    /// Sends with the next steps what the program had sent before there was a tunnel. The answers
    /// are read meanwhile: they may be more than the line holds, and the device reads no further
    /// until it has written them.
    ///
    /// 随后面的步骤发出程序在隧道建立之前发来的内容，同时读取回应：回应可能多到线路放不下，而设备写完它们
    /// 之前不会再读。
    pub fn send_first(&mut self, stream: &mut Stream, sent: Bytes) -> ResultType<()> {
        if !sent.is_empty() {
            stream.queue_tunnel(sent)?;
            self.to_tunnel = Some(Instant::now());
            self.from_program = true;
        }
        Ok(())
    }

    /// Sends a sign of life with the next steps. A full line needs none.
    ///
    /// 随后面的步骤发出存活信号；线路占满时不需要。
    pub fn beat(&mut self, stream: &mut Stream) -> ResultType<()> {
        if self.to_tunnel.is_none() {
            stream.queue_sign(self.sign)?;
            self.to_tunnel = Some(Instant::now());
            self.from_program = false;
        }
        Ok(())
    }

    /// The next thing that happens. May be dropped at any time; nothing is lost.
    ///
    /// 等下一件事。随时可以取消，不会丢数据。
    pub async fn step(&mut self, stream: &mut Stream) -> Step {
        loop {
            // Only what is still being written has a limit, so this is worked out anew whenever
            // that changes. An idle tunnel has none.
            // 只有还没写完的内容才有时限，所以每次有变化都重新计算；空闲的隧道没有时限。
            let ends = self.write_ends();
            let step = poll_fn(|cx| self.poll(stream, cx));
            let step = match ends {
                Some(t) => timeout_at(t, step)
                    .await
                    .unwrap_or_else(|_| Some(Step::End(anyhow!("Timeout while sending")))),
                None => step.await,
            };
            if let Some(step) = step {
                return step;
            }
        }
    }

    /// When the writes under way must be done.
    fn write_ends(&self) -> Option<Instant> {
        let last = self.local_end.as_ref().map(|_| LAST_PART);
        let local = self.limits.map(|l| l.local).or(last);
        let tunnel = self.limits.map(|l| l.tunnel);
        let local = self.to_local.zip(local).map(|(t, l)| t + l);
        let tunnel = self.to_tunnel.zip(tunnel).map(|(t, l)| t + l);
        local.into_iter().chain(tunnel).min()
    }

    /// `None`: nothing to tell, but what is being written has changed.
    fn poll(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<Option<Step>> {
        if self.to_local.is_none() {
            if let Some(e) = self.local_end.take() {
                self.whole = !self.local_broke;
                self.by_local = true;
                return Poll::Ready(Some(Step::End(e)));
            }
        }
        // In turns, so that a busy direction leaves room for the other.
        self.down_first = !self.down_first;
        if self.down_first {
            if let Poll::Ready(s) = self.poll_down(stream, cx) {
                return Poll::Ready(Some(s));
            }
            self.poll_up(stream, cx)
        } else {
            if let Poll::Ready(s) = self.poll_up(stream, cx) {
                return Poll::Ready(s);
            }
            self.poll_down(stream, cx).map(Some)
        }
    }

    /// From the local program to the tunnel.
    fn poll_up(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<Option<Step>> {
        if self.to_tunnel.is_some() {
            let Poll::Ready(res) = stream.poll_flush(cx) else {
                return Poll::Pending;
            };
            self.to_tunnel = None;
            if let Err(e) = &res {
                self.not_sent(e);
            }
            return Poll::Ready(res.err().map(Step::WriteFailed));
        }
        if self.local_end.is_some() {
            return Poll::Pending;
        }
        let Poll::Ready(got) = self.local.poll_next_unpin(cx) else {
            return Poll::Pending;
        };
        let end = match got {
            Some(Ok(bytes)) => {
                self.from_program = true;
                return Poll::Ready(Some(match stream.queue_tunnel(bytes.into()) {
                    Ok(()) => {
                        self.to_tunnel = Some(Instant::now());
                        Step::FromLocal
                    }
                    Err(e) => {
                        self.not_sent(&e);
                        Step::WriteFailed(e)
                    }
                }));
            }
            Some(Err(e)) => {
                self.local_broke = self.says_end;
                e.into()
            }
            None => {
                self.local_broke = self.says_end && self.local_reset;
                anyhow!("Forward reset by the peer")
            }
        };
        self.local_end = Some(end);
        Poll::Ready(None)
    }

    /// From the tunnel to the local program.
    fn poll_down(&mut self, stream: &mut Stream, cx: &mut Context<'_>) -> Poll<Step> {
        if self.to_local.is_some() {
            let Poll::Ready(res) = SinkExt::<Bytes>::poll_flush_unpin(&mut self.local, cx) else {
                return Poll::Pending;
            };
            self.to_local = None;
            return Poll::Ready(match res {
                Ok(()) => Step::LocalWritten,
                Err(e) => {
                    self.local_reset |= is_reset(&e);
                    Step::WriteFailed(Error::from(e))
                }
            });
        }
        let Poll::Ready(got) = stream.poll_next(cx) else {
            return Poll::Pending;
        };
        if !matches!(got, Some(Ok(_))) {
            let bad = |e: &std::io::Error| {
                matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::InvalidData
                        | ErrorKind::TimedOut
                        | ErrorKind::BrokenPipe
                ) || is_reset(e)
            };
            let broken = matches!(&got, Some(Err(e)) if bad(e));
            self.whole = !self.says_end && !broken && !self.was_reset && !stream.is_mid_frame();
        }
        Poll::Ready(match got {
            Some(Ok(bytes)) if bytes.is_empty() => {
                if self.says_end && stream.is_end() {
                    self.whole = true;
                    return Poll::Ready(Step::End(anyhow!("Ended by the peer")));
                }
                Step::Beat
            }
            Some(Ok(bytes)) => match self.local.start_send_unpin(bytes) {
                Ok(()) => {
                    self.to_local = Some(Instant::now());
                    Step::FromTunnel
                }
                Err(e) => Step::WriteFailed(e.into()),
            },
            Some(Err(e)) => Step::End(e.into()),
            None => Step::End(anyhow!("Stream reset by the peer")),
        })
    }
}

/// The device's end: a [`Pump`] that answers the controller's signs of life.
pub struct DeviceEnd {
    pump: Pump,
    beats: Beats,
}

impl DeviceEnd {
    /// `says_end`: see [`Pump::new`].
    pub fn new(local: Framed<TcpStream, BytesCodec>, limits: Limits, says_end: bool) -> Self {
        Self {
            pump: Pump::new(local, Some(limits), says_end),
            beats: Beats::new(),
        }
    }

    /// How the signs of life look, see `qrd_tunnel_beats::sign_for`. Any but the empty one is sent
    /// without being asked: where it is needed, the question does not get through.
    ///
    /// 存活信号的样子，见 `qrd_tunnel_beats::sign_for`。除空帧外都不等询问就发：需要用到它们的地方，询问传不过来。
    pub fn set_sign(&mut self, sign: Sign) {
        self.pump.sign = sign;
        if sign != Sign::Empty {
            self.beats.unasked();
        }
    }

    /// Carries on until the tunnel is used or ends. Signs of life are no use of it: an idle one
    /// still ends after an hour. May be dropped at any time, as [`Pump::step`].
    ///
    /// 一直传送，直到隧道有数据经过或结束。存活信号不算使用隧道：空闲一小时后仍会结束。随时可以取消。
    pub async fn used(&mut self, stream: &mut Stream) -> ResultType<()> {
        loop {
            tokio::select! {
                step = self.pump.step(stream) => match step {
                    Step::FromLocal | Step::FromTunnel => return Ok(()),
                    Step::Beat => self.beats.asked(),
                    Step::LocalWritten => {}
                    // What the other side has sent before still counts.
                    Step::WriteFailed(e) => log::debug!("tunnel: {e}"),
                    Step::End(e) => return Err(e),
                },
                _ = self.beats.due() => self.pump.beat(stream)?,
            }
        }
    }

    /// Ends the tunnel, for whatever reason. Unless one of the two sides has ended it, the
    /// controller must not take that for the end of the data, see [`Pump::whole`]. If anything is
    /// returned, `stream` still has to deliver the last part and how it ended: [`LastPart::finish`]
    /// must follow.
    ///
    /// 结束隧道，无论什么原因。不是由某一方正常结束的，不能让控制端当成数据的结尾，见 [`Pump::whole`]。有返回值
    /// 时，`stream` 还要把最后一部分和结束的方式送给对方：随后必须调用 [`LastPart::finish`]。
    #[must_use]
    pub fn close(self, stream: &mut Stream) -> Option<LastPart> {
        if self.pump.is_whole() {
            return self.pump.close(stream);
        }
        // Up to b82 the controller has no other way to know.
        stream.break_off().then_some(LastPart::Close)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kcp_stream::KcpStream;
    use hbb_common::{
        sodiumoxide::crypto::secretbox,
        tcp::Encrypt,
        timeout,
        tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, TcpSocket},
        },
    };
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    async fn sockets() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    async fn streams(v2: bool) -> (Stream, Stream) {
        let key = secretbox::gen_key();
        let (a, b) = sockets().await;
        let mut ends = [(a, true), (b, false)].map(|(s, controller)| {
            let addr = s.local_addr().unwrap();
            let mut s = Stream::from(s, addr);
            s.set_encrypt(match v2 {
                true => Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap(),
                false => Encrypt::new(key.clone()),
            });
            assert_eq!(s.start_tunnel(), v2);
            Some(s)
        });
        (ends[0].take().unwrap(), ends[1].take().unwrap())
    }

    /// One end of a tunnel; ends with the reason.
    fn end(mut stream: Stream, limits: Option<Limits>) -> (TcpStreamSoon, Running) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let run = tokio::spawn(async move {
            let (program, local) = sockets().await;
            tx.send(program).ok();
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), limits, false);
            loop {
                if let Step::End(e) = pump.step(&mut stream).await {
                    return e.to_string();
                }
            }
        });
        (rx, run)
    }
    type TcpStreamSoon = tokio::sync::oneshot::Receiver<TcpStream>;
    type Running = tokio::task::JoinHandle<String>;

    /// The ends of a tunnel whose other end is there: the program's and the service's sockets.
    async fn tunnel(kcp: bool) -> (TcpStream, TcpStream) {
        let (kc, ks, mut near, far) = ends(kcp).await;
        let (program, near_local) = sockets().await;
        let (service, far_local) = sockets().await;
        tokio::spawn(async move {
            let mut pump = Pump::new(Framed::new(near_local, BytesCodec::new()), None, true);
            while !matches!(pump.step(&mut near).await, Step::End(_)) {}
            if let Some(last) = pump.close(&mut near) {
                last.finish(near).await;
            }
            if let Some(kc) = kc {
                kc.finish().await;
            }
        });
        tokio::spawn(async move {
            let mut far = far;
            let limits = Limits {
                local: LAST_PART,
                tunnel: LAST_PART,
            };
            let mut end = DeviceEnd::new(Framed::new(far_local, BytesCodec::new()), limits, true);
            while end.used(&mut far).await.is_ok() {}
            if let Some(last) = end.close(&mut far) {
                last.finish(far).await;
            }
            if let Some(ks) = ks {
                ks.finish().await;
            }
        });
        (program, service)
    }

    /// The two ends of an encrypted stream, over KCP with what keeps that up.
    async fn ends(kcp: bool) -> (Option<KcpStream>, Option<KcpStream>, Stream, Stream) {
        if !kcp {
            let (a, b) = streams(true).await;
            return (None, None, a, b);
        }
        let (kc, ks, mut a, mut b) = kcp_stream::probe_tests::pair(0.0, 4).await;
        let key = secretbox::gen_key();
        for (s, controller) in [(&mut a, true), (&mut b, false)] {
            s.set_encrypt(Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap());
            assert!(s.start_tunnel());
        }
        (Some(kc), Some(ks), a, b)
    }

    async fn read_all(from: &mut (impl AsyncReadExt + Unpin)) -> (Vec<u8>, bool) {
        let mut got = Vec::new();
        let end = timeout(60_000, from.read_to_end(&mut got)).await;
        (got, end.expect("no end").is_ok())
    }

    /// The other end is one up to b82, at either side, and closes while much still comes from here:
    /// over TCP that loses the last part. The program gets everything, or an error at one of its two
    /// halves: Linux tells of a reset only once, here mostly the one that writes.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_an_old_end_that_closes_leaves_no_false_end() {
        const FRAME: usize = 16332 / 4 - 2 - 16;
        const SIZE: usize = 170 * FRAME;
        /// What the program got, whether it saw a proper end, and whether it was let go of as after one.
        async fn one(kcp: bool) -> (usize, bool, bool) {
            let (near_kcp, far_kcp, mut near, mut far) = ends(kcp).await;
            tokio::spawn(async move {
                // Four of them fill a segment of the loopback device on a Mac: what is lost then often
                // begins between two frames, where nothing shows it.
                for _ in 0..SIZE / FRAME {
                    far.queue_tunnel(vec![5; FRAME].into()).unwrap();
                }
                poll_fn(|cx| {
                    let _ = far.poll_next(cx);
                    far.poll_flush(cx)
                })
                .await
                .ok();
                drop(far);
                if let Some(kcp) = far_kcp {
                    kcp.finish().await;
                }
            });
            let (program, local) = sockets().await;
            let (tx, let_go) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
                pump.set_direct(true);
                while !matches!(pump.step(&mut near).await, Step::End(_)) {}
                let last = pump.close(&mut near);
                tx.send(last.is_some()).ok();
                match last {
                    Some(last) => last.finish(near).await,
                    None => drop(near),
                }
                if let Some(kcp) = near_kcp {
                    kcp.finish().await;
                }
            });
            let (mut r, mut w) = program.into_split();
            let sends = tokio::spawn(async move {
                let block = vec![7; 100_000];
                while w.write_all(&block).await.is_ok() {}
            });
            let (got, proper) = read_all(&mut r).await;
            // Let go of properly, it can go on sending for a while.
            let refused = timeout(2_000, sends).await.is_ok();
            (got.len(), proper && !refused, let_go.await.unwrap())
        }
        for (kcp, rounds) in [(false, 12), (true, 2)] {
            let mut wrong = Vec::new();
            for _ in 0..rounds {
                let all = hbb_common::futures::future::join_all((0..10).map(|_| one(kcp))).await;
                wrong.extend(all.into_iter().filter(|(n, proper, let_go)| {
                    let all = *n == SIZE && *proper;
                    all != *let_go || (*proper && *n < SIZE) || (kcp && !all)
                }));
            }
            assert!(wrong.is_empty(), "kcp {kcp}: {wrong:?}");
        }
    }

    /// The peer, up to b82, resets the connection while the program is sending. On Linux the write hears
    /// of it, and what is read then looks like a proper close.
    #[tokio::test]
    async fn qrd_tunnel_a_reset_that_a_write_heard_of_is_no_proper_end() {
        use hbb_common::tokio::io::AsyncWrite;
        use std::pin::Pin;
        struct Gone(ErrorKind);
        impl AsyncWrite for Gone {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Ready(Err(self.0.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        for (kind, whole) in [
            (ErrorKind::ConnectionReset, false),
            (ErrorKind::ConnectionAborted, false),
            // The peer had closed properly before.
            (ErrorKind::BrokenPipe, true),
        ] {
            let (reads, end) = tokio::io::duplex(64);
            let mut near = stream_of(tokio::io::join(reads, Gone(kind)));
            let (mut program, local) = sockets().await;
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
            pump.set_direct(true);
            program.write_all(b"more").await.unwrap();
            loop {
                match timeout(5_000, pump.step(&mut near)).await.unwrap() {
                    Step::WriteFailed(_) => break,
                    Step::FromLocal => {}
                    s => panic!("{s:?}"),
                }
            }
            drop(end);
            while !matches!(pump.step(&mut near).await, Step::End(_)) {}
            assert_eq!(pump.is_whole(), whole, "{kind:?}");
            assert_eq!(pump.close(&mut near).is_some(), whole, "{kind:?}");
        }
    }

    /// One up to b82 closes properly. That may be a relay's doing, and then it says nothing if something
    /// of the program's was still to go. A sign of life of ours does not count.
    #[tokio::test]
    async fn qrd_tunnel_a_relay_that_closes_while_the_program_sends_is_no_proper_end() {
        for (direct, sends, whole) in [
            (true, true, true),
            (true, false, true),
            (false, true, false),
            (false, false, true),
        ] {
            let (mut near, far) = streams(true).await;
            let (mut program, local) = sockets().await;
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
            pump.set_direct(direct);
            drop(far);
            let end = async { while !matches!(pump.step(&mut near).await, Step::End(_)) {} };
            timeout(5_000, end).await.unwrap();
            pump.beat(&mut near).unwrap();
            if sends {
                program.write_all(b"more").await.unwrap();
                pump.local.get_ref().readable().await.unwrap();
            }
            let last = pump.close(&mut near);
            assert_eq!(last.is_some(), direct, "{direct} {sends}");
            if let Some(last) = last {
                tokio::spawn(last.finish(near));
            }
            let (_, proper) = read_all(&mut program).await;
            assert_eq!(proper, whole, "{direct} {sends}");
        }
    }

    /// The program has sent something that a device up to b82 does not read, and only reads from then
    /// on: if anything is missing, it is the read that says so, on Linux too.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_a_program_that_only_reads_sees_the_error() {
        const SIZE: usize = 8_000_000;
        let one = |direct: bool| async move {
            let (mut near, mut far) = streams(true).await;
            let (mut program, local) = sockets().await;
            program.write_all(&[7; 100_000]).await.unwrap();
            let run = tokio::spawn(async move {
                let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
                pump.set_direct(direct);
                // With signs of life, as in a session: a Mac short of network memory may lose the
                // only reset there is.
                loop {
                    tokio::select! {
                        step = pump.step(&mut near) => if matches!(step, Step::End(_)) {
                            break;
                        },
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {
                            pump.beat(&mut near).ok();
                        }
                    }
                }
                assert!(pump.close(&mut near).is_none());
            });
            tokio::time::sleep(Duration::from_millis(300)).await;
            for _ in 0..SIZE / 1_000 {
                far.queue_tunnel(vec![5; 1_000].into()).unwrap();
            }
            // Only what the system takes at once; the rest is lost.
            poll_fn(|cx| {
                let _ = far.poll_flush(cx);
                Poll::Ready(())
            })
            .await;
            drop(far);
            let (got, proper) = read_all(&mut program).await;
            run.await.unwrap();
            (got.len(), proper)
        };
        for direct in [true, false] {
            let all = hbb_common::futures::future::join_all((0..20).map(|_| one(direct))).await;
            assert!(
                all.iter().all(|(n, proper)| *n < SIZE && !proper),
                "{direct}: {all:?}"
            );
        }
    }

    /// A tunnel that breaks off: the program gets all that has come, however slowly it reads, and then
    /// the error.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn qrd_tunnel_what_has_come_is_handed_over_before_the_error() {
        const SIZE: usize = 300_000;
        for says_end in [true, false] {
            let (mut near, mut far) = streams(true).await;
            let (mut program, local) = sockets().await;
            let run = tokio::spawn(async move {
                let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, says_end);
                while !matches!(pump.step(&mut near).await, Step::End(_)) {}
                assert!(!pump.is_whole());
            });
            far.send_tunnel(vec![5; SIZE].into()).await.unwrap();
            assert!(far.break_off());
            tokio::spawn(async move { far.close_and_wait(LAST_PART, &|| ()).await });
            let (mut got, mut part) = (0, vec![0; 10_000]);
            let proper = loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                match timeout(10_000, program.read(&mut part)).await.unwrap() {
                    Ok(0) => break true,
                    Ok(n) => got += n,
                    Err(_) => break false,
                }
            };
            assert_eq!((got, proper), (SIZE, false), "{says_end}");
            run.await.unwrap();
        }
    }

    /// Up to b82: passes on until one side closes, and then closes both.
    async fn old_relay(mut a: TcpStream, mut b: TcpStream) {
        let (mut from_a, mut from_b) = (vec![0; 65_536], vec![0; 65_536]);
        loop {
            let sent = tokio::select! {
                n = a.read(&mut from_a) => match n {
                    Ok(n @ 1..) => b.write_all(&from_a[..n]).await,
                    _ => return,
                },
                n = b.read(&mut from_b) => match n {
                    Ok(n @ 1..) => a.write_all(&from_b[..n]).await,
                    _ => return,
                },
            };
            if sent.is_err() {
                return;
            }
        }
    }

    /// A tunnel to a device up to b82: the program's and the service's sockets.
    async fn old_tunnel(relayed: bool) -> (TcpStream, TcpStream) {
        let (near, mut far) = sockets().await;
        if relayed {
            let (a, b) = sockets().await;
            tokio::spawn(old_relay(far, a));
            far = b;
        }
        let key = secretbox::gen_key();
        let [mut near, mut far] = [(near, true), (far, false)].map(|(s, controller)| {
            let addr = s.local_addr().unwrap();
            let mut s = Stream::from(s, addr);
            s.set_encrypt(Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap());
            assert!(s.start_tunnel());
            s
        });
        let (program, near_local) = sockets().await;
        let (service, far_local) = sockets().await;
        tokio::spawn(async move {
            let mut pump = Pump::new(Framed::new(near_local, BytesCodec::new()), None, false);
            pump.set_direct(!relayed);
            while !matches!(pump.step(&mut near).await, Step::End(_)) {}
            if let Some(last) = pump.close(&mut near) {
                last.finish(near).await;
            }
        });
        tokio::spawn(async move {
            let mut pump = Pump::new(Framed::new(far_local, BytesCodec::new()), None, false);
            while !matches!(pump.step(&mut far).await, Step::End(_)) {}
            // As up to b82: nothing is waited for.
            poll_fn(|cx| far.poll_flush(cx)).await.ok();
        });
        (program, service)
    }

    async fn takes(from: &mut TcpStream, n: usize) {
        let mut got = vec![0; n];
        let read = timeout(60_000, from.read_exact(&mut got)).await;
        read.expect("stuck").unwrap();
    }

    /// What programs usually do never becomes an error with a device up to b82, directly or over a
    /// relay: the service ends, and nothing of the program's is under way.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_usual_programs_see_no_error_with_an_old_device() {
        const ANSWER: usize = 300_000;
        async fn one(relayed: bool, how: &str) -> Result<(), String> {
            let (mut program, mut service) = old_tunnel(relayed).await;
            let (requests, body) = match how {
                "a request" => (1, 300),
                "many requests" => (5, 300),
                "a body" => (1, 1_000_000),
                // As typing in a terminal.
                "small talk" => (100, 20),
                _ => unreachable!(),
            };
            let answer = if how == "small talk" { 30 } else { ANSWER };
            tokio::spawn(async move {
                for _ in 0..requests {
                    takes(&mut service, body).await;
                    service.write_all(&vec![5; answer]).await.unwrap();
                }
                if requests > 1 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                // Closes without a word, or with the last one.
                service.write_all(b"bye").await.unwrap();
            });
            for i in 0..requests {
                program.write_all(&vec![7; body]).await.unwrap();
                if i + 1 < requests {
                    takes(&mut program, answer).await;
                }
            }
            let (got, proper) = read_all(&mut program).await;
            if got.len() == answer + 3 && proper {
                return Ok(());
            }
            Err(format!("{how}, relayed {relayed}: {} {proper}", got.len()))
        }
        let mut wrong = Vec::new();
        for relayed in [false, true] {
            for how in ["a request", "many requests", "a body", "small talk"] {
                let all = (0..20).map(|_| one(relayed, how));
                let all = hbb_common::futures::future::join_all(all).await;
                wrong.extend(all.into_iter().filter_map(|r| r.err()));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// A program that sends a sign of life of its own all the time, as for a database: everything that
    /// the service said arrives, and the end is proper unless one was on its way then, as without a
    /// tunnel.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_a_program_with_a_heartbeat_sees_a_proper_end() {
        const BEATS: usize = 10;
        async fn one(relayed: bool) -> (usize, bool, usize) {
            let (program, mut service) = old_tunnel(relayed).await;
            tokio::spawn(async move {
                for _ in 0..BEATS {
                    takes(&mut service, 8).await;
                    service.write_all(&[5; 100]).await.unwrap();
                }
            });
            let (mut r, mut w) = program.into_split();
            let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let n = sent.clone();
            let beats = tokio::spawn(async move {
                loop {
                    n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if w.write_all(&[7; 8]).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
            let (got, proper) = read_all(&mut r).await;
            let sent = sent.load(std::sync::atomic::Ordering::SeqCst);
            beats.abort();
            (got.len(), proper, sent)
        }
        for relayed in [false, true] {
            let all = hbb_common::futures::future::join_all((0..20).map(|_| one(relayed))).await;
            let ok = |(n, proper, sent): &(usize, bool, usize)| {
                (*n == BEATS * 100 && *proper) || *sent > BEATS
            };
            assert!(all.iter().all(ok), "{relayed}: {all:?}");
        }
    }

    /// The service resets its connection, or the program does: the other one gets what came before,
    /// and then an error too, as if there were no tunnel. Up to b82 it was a proper end.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_a_reset_is_passed_on() {
        // The other one goes on sending: what comes from there is what hears of the reset first.
        for kcp in [false, true] {
            for by_program in [false, true].repeat(5) {
                let (program, service) = tunnel(kcp).await;
                let (mut from, to) = match by_program {
                    true => (program, service),
                    false => (service, program),
                };
                let (mut r, mut w) = to.into_split();
                let sends =
                    tokio::spawn(async move { while w.write_all(&[7; 100_000]).await.is_ok() {} });
                let reader = tokio::spawn(async move { read_all(&mut r).await });
                from.write_all(&[9; 300_000]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                from.set_linger(Some(Duration::ZERO)).unwrap();
                drop(from);
                let (_, proper) = reader.await.unwrap();
                let refused = timeout(2_000, sends).await.is_ok();
                assert!(!proper || refused, "{kcp} {by_program}");
            }
        }
        for kcp in [false, true] {
            for by_program in [false, true] {
                let (program, service) = tunnel(kcp).await;
                let (mut from, mut to) = match by_program {
                    true => (program, service),
                    false => (service, program),
                };
                let reader = tokio::spawn(async move { read_all(&mut to).await });
                from.write_all(&[9; 300_000]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1_500)).await;
                from.set_linger(Some(Duration::ZERO)).unwrap();
                drop(from);
                let (got, proper) = reader.await.unwrap();
                assert_eq!((got.len(), proper), (300_000, false), "{kcp} {by_program}");
            }
        }
    }

    /// Both ends say at the same moment that they end: neither waits for the other to close.
    #[tokio::test]
    async fn qrd_tunnel_both_ends_may_end_at_once() {
        let (mut a, mut b) = streams(true).await;
        for s in [&mut a, &mut b] {
            s.queue_tunnel(vec![1; 200_000].into()).unwrap();
            assert!(s.queue_end());
        }
        let both = async { tokio::join!(LastPart::Wait.finish(a), LastPart::Wait.finish(b)) };
        timeout(10_000, both)
            .await
            .expect("they wait for each other");
    }

    /// Both programs send much at once, and both read meanwhile.
    #[tokio::test]
    async fn qrd_tunnel_full_both_ways_goes_on() {
        for (v2, len) in [(false, 40_000_000), (true, 6_000_000)] {
            let (near, far) = streams(v2).await;
            let ((a, a_run), (b, b_run)) = (end(near, None), end(far, None));
            let sent: Vec<u8> = (0..len).map(|i: u32| (i % 251) as u8).collect();
            let mut programs = vec![];
            for p in [a, b] {
                let (mut r, mut w) = p.await.unwrap().into_split();
                let (data, want) = (sent.clone(), sent.clone());
                let writer = tokio::spawn(async move {
                    w.write_all(&data).await.unwrap();
                    w
                });
                programs.push(tokio::spawn(async move {
                    let mut got = vec![0; want.len()];
                    r.read_exact(&mut got).await.unwrap();
                    assert!(got == want, "the same bytes");
                    (r, writer.await.unwrap())
                }));
            }
            let mut open = vec![];
            for (i, p) in programs.into_iter().enumerate() {
                let p = timeout(60_000, p).await;
                open.push(p.unwrap_or_else(|_| panic!("v2 {v2}: program {i} still waits")));
            }
            // One program closes: both ends finish.
            let last = open.pop();
            drop(open);
            for (name, run) in [("near", a_run), ("far", b_run)] {
                let run = timeout(5_000, run).await;
                run.unwrap_or_else(|_| panic!("v2 {v2}: {name} does not end"))
                    .unwrap();
            }
            drop(last);
        }
    }

    /// The program at one end reads nothing. What it sends still arrives.
    #[tokio::test]
    async fn qrd_tunnel_one_way_stuck_leaves_the_other() {
        let (near, far) = streams(false).await;
        let ((a, _a), (b, b_run)) = (end(near, None), end(far, None));
        let (mut a, mut b) = (a.await.unwrap(), b.await.unwrap());
        let block = vec![1u8; 1 << 20];
        while timeout(300, b.write_all(&block)).await.is_ok() {}
        for _ in 0..20 {
            timeout(5_000, a.write_all(b"abc"))
                .await
                .expect("taken")
                .unwrap();
            let mut got = [0; 3];
            timeout(5_000, b.read_exact(&mut got))
                .await
                .expect("arrived")
                .unwrap();
            assert_eq!(&got, b"abc");
        }
        assert!(!b_run.is_finished());
    }

    /// The device gives up a write that takes too long.
    #[tokio::test]
    async fn qrd_tunnel_a_write_has_a_limit() {
        let ms = Duration::from_millis;
        for local_is_stuck in [true, false] {
            let (mut near, far) = streams(true).await;
            let (local, tunnel) = match local_is_stuck {
                true => (ms(300), ms(60_000)),
                false => (ms(60_000), ms(300)),
            };
            let (program, run) = end(far, Some(Limits { local, tunnel }));
            let mut program = program.await.unwrap();
            let fill = async {
                let block = vec![1u8; 1 << 20];
                if local_is_stuck {
                    while near.send_tunnel(block.clone().into()).await.is_ok() {}
                } else {
                    while program.write_all(&block).await.is_ok() {}
                }
            };
            let ended = async {
                tokio::select! {
                    r = run => r.unwrap(),
                    _ = async { fill.await; std::future::pending::<()>().await } => unreachable!(),
                }
            };
            let why = timeout(10_000, ended).await.expect("it ends");
            assert_eq!(why, "Timeout while sending");
        }
    }

    /// The device's end as `Connection` uses it, idle for many times the limit of a write: after it
    /// sent something, after a sign of life, and after the local program took something.
    #[tokio::test]
    async fn qrd_tunnel_idle_at_the_device_goes_on() {
        let ms = Duration::from_millis;
        let mut runs = vec![];
        for (v2, what) in [
            (true, "data"),
            (false, "data"),
            (true, "beat"),
            (true, "taken"),
        ] {
            let run = tokio::spawn(async move {
                let (mut near, mut far) = streams(v2).await;
                let (mut program, local) = sockets().await;
                let run = tokio::spawn(async move {
                    let limits = Limits {
                        local: ms(300),
                        tunnel: ms(300),
                    };
                    let mut end =
                        DeviceEnd::new(Framed::new(local, BytesCodec::new()), limits, false);
                    loop {
                        if let Err(e) = end.used(&mut far).await {
                            return e.to_string();
                        }
                    }
                });
                // The second round shows that it still works both ways.
                for first in [true, false] {
                    if what == "beat" && first {
                        near.queue_bytes(Default::default()).unwrap();
                        poll_fn(|cx| near.poll_flush(cx)).await.unwrap();
                        let b = timeout(5_000, near.next()).await.expect("an answer");
                        assert!(b.unwrap().unwrap().is_empty());
                    }
                    if what == "data" || !first {
                        program.write_all(b"abc").await.unwrap();
                        let b = timeout(5_000, near.next()).await.expect("arrived");
                        assert_eq!(&b.unwrap().unwrap()[..], b"abc");
                    }
                    if what == "taken" || !first {
                        near.send_tunnel(b"xyz"[..].into()).await.unwrap();
                        let mut got = [0; 3];
                        let r = timeout(5_000, program.read_exact(&mut got)).await;
                        r.expect("arrived").unwrap();
                        assert_eq!(&got, b"xyz");
                    }
                    tokio::time::sleep(ms(1_500)).await;
                    assert!(!run.is_finished(), "v2 {v2}, {what}, first {first}: ended");
                }
                drop(program);
                let why = timeout(5_000, run).await.expect("it ends").unwrap();
                assert_eq!(why, "Forward reset by the peer");
            });
            runs.push((v2, what, run));
        }
        let mut failed = vec![];
        for (v2, what, run) in runs {
            if run.await.is_err() {
                failed.push((v2, what));
            }
        }
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// The local program has sent all it wants to, and is slow to read.
    #[tokio::test]
    async fn qrd_tunnel_writes_the_last_part_before_it_ends() {
        const PART: usize = 60_000;
        let (mut near, mut far) = streams(true).await;
        // Little room, so that much of a part is left.
        let l = TcpSocket::new_v4().unwrap();
        l.set_send_buffer_size(8_192).unwrap();
        l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let l = l.listen(1).unwrap();
        let program = TcpSocket::new_v4().unwrap();
        program.set_recv_buffer_size(8_192).unwrap();
        let program = program.connect(l.local_addr().unwrap()).await.unwrap();
        let (local, _) = l.accept().await.unwrap();
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
        let sender =
            tokio::spawn(
                async move { while near.send_tunnel(vec![7; PART].into()).await.is_ok() {} },
            );
        let mut parts = 0;
        while let Ok(step) = timeout(500, pump.step(&mut far)).await {
            parts += matches!(step, Step::FromTunnel) as usize;
        }
        assert!(!pump.reads_tunnel(), "the program's side is full");
        assert!(pump.local.write_buffer().len() > PART / 4);
        let (mut r, w) = program.into_split();
        drop(w);
        let reader = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut n = 0;
            let mut buf = vec![0; 1 << 16];
            while let Ok(got @ 1..) = r.read(&mut buf).await {
                n += got;
            }
            n
        });
        let ended = async {
            loop {
                match pump.step(&mut far).await {
                    Step::End(e) => return e.to_string(),
                    Step::FromTunnel => parts += 1,
                    _ => {}
                }
            }
        };
        let why = timeout(10_000, ended).await.expect("it ends");
        assert_eq!(why, "Forward reset by the peer");
        drop(pump);
        let n = timeout(10_000, reader).await.expect("read").unwrap();
        assert_eq!(n, parts * PART);
        sender.abort();
    }

    fn stream_of(wire: impl hbb_common::tcp::TcpStreamTrait + Send + Sync + 'static) -> Stream {
        use hbb_common::{bytes_codec, tcp};
        Stream::Tcp(tcp::FramedStream(
            Framed::new(
                tcp::DynTcpStream(Box::new(wire)),
                bytes_codec::BytesCodec::new(),
            ),
            "127.0.0.1:1".parse().unwrap(),
            None,
            0,
        ))
    }

    /// What the program reads through a tunnel that ends with what `wire` brings.
    async fn read_through(wire: Stream) -> (Vec<u8>, std::io::Result<usize>) {
        let (rx, run) = end(wire, None);
        let mut program = rx.await.unwrap();
        timeout(10_000, run).await.expect("it ends").unwrap();
        let mut got = Vec::new();
        let last = timeout(10_000, program.read_to_end(&mut got)).await;
        (got, last.expect("the program is told"))
    }

    /// The program sees the end of the data only if none is known to be missing.
    #[tokio::test]
    async fn qrd_tunnel_a_cut_off_end_is_no_end_of_data() {
        use hbb_common::tokio::io::{AsyncRead, ReadBuf};
        use std::pin::Pin;
        // A frame of 5 bytes, whole or not.
        let whole = [5 << 2, b'h', b'e', b'l', b'l', b'o'];
        for (extra, broken) in [
            (&[][..], false),
            (&[5 << 2][..], true),
            (&[5 << 2, b'x', b'y'][..], true),
            // The first half of a header.
            (&[1][..], true),
        ] {
            let (mut a, b) = sockets().await;
            a.write_all(&[&whole[..], extra].concat()).await.unwrap();
            drop(a);
            let addr = b.local_addr().unwrap();
            let (got, last) = read_through(Stream::from(b, addr)).await;
            assert_eq!(last.is_err(), broken, "{extra:?}: {got:?} {last:?}");
            if !broken {
                assert_eq!(got, b"hello");
            }
        }

        /// As a KCP session ends, see `kcp_stream`.
        struct Ends(Option<std::io::ErrorKind>);
        impl AsyncRead for Ends {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(self.0.map_or(Ok(()), |k| Err(k.into())))
            }
        }
        for (kind, broken) in [
            (None, false),
            // Something may have been lost.
            (Some(ErrorKind::ConnectionReset), true),
            (Some(ErrorKind::UnexpectedEof), true),
        ] {
            let wire = tokio::io::join(Ends(kind), tokio::io::sink());
            let (_, last) = read_through(stream_of(wire)).await;
            assert_eq!(last.is_err(), broken, "{kind:?}: {last:?}");
        }
    }

    /// How `pump` at one end takes what the other end did to its stream, and what the program saw.
    async fn seen(
        says_end: bool,
        far_end: impl FnOnce(Stream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) -> (usize, bool) {
        let (mut near, mut far) = streams(true).await;
        let (mut program, local) = sockets().await;
        let run = tokio::spawn(async move {
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, says_end);
            while !matches!(pump.step(&mut near).await, Step::End(_)) {}
        });
        for _ in 0..3 {
            far.send_tunnel(b"hello"[..].into()).await.unwrap();
        }
        far_end(far).await;
        let mut got = Vec::new();
        let last = timeout(10_000, program.read_to_end(&mut got)).await;
        timeout(10_000, run).await.expect("it ends").unwrap();
        (got.len(), last.expect("the program is told").is_ok())
    }

    /// A peer that says when it ends has broken off if it does not, however its connection closed: the
    /// system closes that of a killed program as if it had ended.
    #[tokio::test]
    async fn qrd_tunnel_only_a_word_is_a_proper_end() {
        let gone =
            |far: Stream| -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
                Box::pin(async move { drop(far) })
            };
        assert!(!seen(true, gone).await.1, "killed");
        assert_eq!(
            seen(false, gone).await,
            (15, true),
            "up to b82 nobody knows"
        );
        // With the word it is one, also if the connection is not even closed.
        let (tx, open) = tokio::sync::oneshot::channel();
        let ended =
            |mut far: Stream| -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
                Box::pin(async move {
                    assert!(far.queue_end());
                    poll_fn(|cx| far.poll_flush(cx)).await.unwrap();
                    tx.send(far).ok();
                })
            };
        assert_eq!(seen(true, ended).await, (15, true));
        drop(open);
        // An older version takes it for a sign of life.
        let (mut near, mut far) = streams(true).await;
        assert!(near.queue_end());
        poll_fn(|cx| near.poll_flush(cx)).await.unwrap();
        let (_program, local) = sockets().await;
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
        let step = timeout(5_000, pump.step(&mut far)).await.unwrap();
        assert!(matches!(step, Step::Beat), "{step:?}");
        // And a sign of life is no end.
        far.queue_bytes(Default::default()).unwrap();
        poll_fn(|cx| far.poll_flush(cx)).await.unwrap();
        let (_program, local) = sockets().await;
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, true);
        let step = timeout(5_000, pump.step(&mut near)).await.unwrap();
        assert!(matches!(step, Step::Beat), "{step:?}");
        // Nobody can say it where it could be forged.
        assert!(!streams(false).await.0.queue_end());
    }

    /// Both ends of this version, over a line that brings a reset instead of a proper close: only what
    /// was said counts.
    #[tokio::test]
    async fn qrd_tunnel_a_reset_after_the_word_is_a_proper_end() {
        use hbb_common::tokio::io::{AsyncRead, ReadBuf};
        use std::{io::Cursor, pin::Pin};
        struct Resets(Cursor<Vec<u8>>, ErrorKind);
        impl AsyncRead for Resets {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.0.position() == self.0.get_ref().len() as u64 {
                    return Poll::Ready(Err(self.1.into()));
                }
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        // The second is what Windows reports as 10053.
        for kind in [ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted] {
            for said in [true, false] {
                let key = secretbox::gen_key();
                let seal = |c| Encrypt::new_v2(key.clone(), &[b"t"], c).unwrap();
                let mut device = seal(false);
                let mut wire = Vec::new();
                for part in [&b"hello"[..], b""].into_iter().take(1 + said as usize) {
                    let sealed = device.enc(part);
                    wire.push((sealed.len() << 2) as u8);
                    wire.extend(sealed);
                }
                let wire = Resets(Cursor::new(wire), kind);
                let mut near = stream_of(tokio::io::join(wire, tokio::io::sink()));
                near.set_encrypt(seal(true));
                let (mut program, local) = sockets().await;
                let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, true);
                while !matches!(pump.step(&mut near).await, Step::End(_)) {}
                assert_eq!(pump.is_whole(), said, "{kind:?}");
                drop(pump);
                let mut got = Vec::new();
                let last = timeout(10_000, program.read_to_end(&mut got)).await;
                assert_eq!(last.unwrap().is_ok(), said, "{kind:?}");
            }
        }
    }

    /// The process is killed: no code of it runs any more, the system closes its sockets.
    #[cfg(unix)]
    #[tokio::test]
    async fn qrd_tunnel_of_a_killed_process_resets_the_program() {
        use hbb_common::libc;
        use std::os::fd::AsRawFd;
        let (_near, mut far) = streams(true).await;
        let (mut program, local) = sockets().await;
        let fd = local.as_raw_fd();
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
        assert!(timeout(100, pump.step(&mut far)).await.is_err());
        std::mem::forget(pump);
        // SAFETY: the owner of the descriptor was forgotten just now, so nobody uses or closes it again.
        unsafe { libc::close(fd) };
        let last = timeout(10_000, program.read(&mut [0; 1])).await.unwrap();
        assert!(last.is_err(), "{last:?}");
    }

    /// Doc 89a T8, the same with a real process, on Windows too: this program starts itself again, the copy
    /// opens a connection as a tunnel does, and is ended by force.
    ///
    /// 文档 89a T8：用真的进程再验证一次，Windows 上也跑。测试程序再启动自己，子进程像隧道那样连上，然后被强行结束。
    #[tokio::test]
    async fn qrd_tunnel_of_a_process_ended_by_force_resets_the_program() {
        const PORT: &str = "QRD_TEST_TUNNEL_CHILD_PORT";
        const LONG: Duration = Duration::from_secs(60);
        if let Ok(port) = std::env::var(PORT) {
            let port: u16 = port.parse().unwrap();
            let local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let (_near, mut far) = streams(true).await;
            let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
            pump.local.get_mut().write_all(b"ready").await.unwrap();
            // Not for good, should nobody end it.
            tokio::time::timeout(LONG, pump.step(&mut far)).await.ok();
            return;
        }

        /// Also if the test fails.
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                self.0.kill().ok();
                self.0.wait().ok();
            }
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = module_path!().split_once("::").unwrap().1;
        let this = format!("{this}::qrd_tunnel_of_a_process_ended_by_force_resets_the_program");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &this])
            .env(PORT, l.local_addr().unwrap().port().to_string())
            .stdout(std::process::Stdio::null())
            .spawn();
        let child = Child(child.unwrap());
        let taken = tokio::time::timeout(LONG, l.accept()).await;
        let mut program = taken.expect("the copy does not connect").unwrap().0;
        let mut ready = [0; 5];
        program.read_exact(&mut ready).await.unwrap();
        drop(child);
        let last = timeout(10_000, program.read(&mut [0; 1])).await.unwrap();
        assert!(last.is_err(), "{last:?}");
    }

    /// The runtime ends with the session, while the programs are busy with what came. On macOS some of
    /// them saw no end at all.
    #[test]
    fn qrd_tunnel_resets_a_slow_program_when_its_runtime_ends() {
        for ms in [5, 15, 25, 35] {
            let kinds = when_the_runtime_ends(Duration::from_millis(ms));
            let resets = [ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted];
            let all = kinds.iter().all(|k| k.is_some_and(|k| resets.contains(&k)));
            assert!(all, "{ms} ms: {kinds:?}");
        }
    }

    /// Programs start to read big pieces, and `after` that the runtime ends. How each one ended.
    fn when_the_runtime_ends(after: Duration) -> Vec<Option<ErrorKind>> {
        use std::io::Read;
        const FULL: Duration = Duration::from_millis(700);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let programs: Vec<_> = rt.block_on(async {
            let mut programs = Vec::new();
            for _ in 0..20 {
                let (near, mut far) = streams(false).await;
                let (program, _run) = end(near, None);
                let program = program.await.unwrap().into_std().unwrap();
                tokio::spawn(async move {
                    let block = Bytes::from(vec![1; 1 << 20]);
                    while far.send_tunnel(block.clone()).await.is_ok() {}
                });
                programs.push(program);
            }
            // All that fits in is under way.
            tokio::time::sleep(FULL).await;
            let programs = programs.into_iter().map(|mut program| {
                std::thread::spawn(move || {
                    let limit = Some(Duration::from_secs(5));
                    program.set_nonblocking(false).unwrap();
                    program.set_read_timeout(limit).unwrap();
                    let mut buf = vec![0; 300_000];
                    loop {
                        match program.read(&mut buf) {
                            Ok(0) => return None,
                            Ok(_) => std::thread::sleep(Duration::from_millis(10)),
                            Err(e) => return Some(e.kind()),
                        }
                    }
                })
            });
            let programs = programs.collect();
            tokio::time::sleep(after).await;
            programs
        });
        drop(rt);
        programs.into_iter().map(|p| p.join().unwrap()).collect()
    }

    /// A session closed in the middle of it is no end of the data either.
    #[tokio::test]
    async fn qrd_tunnel_dropped_midway_resets_the_program() {
        let (_near, far) = streams(true).await;
        let (rx, run) = end(far, None);
        let mut program = rx.await.unwrap();
        run.abort();
        let last = timeout(10_000, program.read(&mut [0; 1])).await.unwrap();
        assert!(last.is_err(), "{last:?}");
    }

    /// A device that ends a tunnel by itself, idle or stuck in a write: the program at the controller
    /// is told that something may be missing. Not if the device's program has closed.
    #[tokio::test]
    async fn qrd_tunnel_that_the_device_breaks_off_is_no_end_of_data() {
        for (what, broken) in [("closed", false), ("idle", true), ("stuck", true)] {
            let (near, mut far) = streams(true).await;
            let (rx, run) = end(near, None);
            let mut program = rx.await.unwrap();
            let (mut service, local) = sockets().await;
            let limit = Duration::from_millis(500);
            let limits = Limits {
                local: limit,
                tunnel: limit,
            };
            let (tx, gave_up) = tokio::sync::oneshot::channel();
            let device = tokio::spawn(async move {
                let mut device =
                    DeviceEnd::new(Framed::new(local, BytesCodec::new()), limits, false);
                let used = async {
                    loop {
                        if let Err(e) = device.used(&mut far).await {
                            return e.to_string();
                        }
                    }
                };
                // As when sharing is stopped.
                let why = timeout(2_000, used).await;
                let tell = device.close(&mut far);
                tx.send(format!("{why:?}, tell {}", tell.is_some())).ok();
                if let Some(last) = tell {
                    last.finish(far).await;
                }
            });
            service.write_all(b"hello").await.unwrap();
            let mut got = vec![0; 5];
            program.read_exact(&mut got).await.unwrap();
            let service = match what {
                "closed" => {
                    drop(service);
                    None
                }
                "stuck" => {
                    let block = vec![1u8; 1 << 20];
                    while service.write_all(&block).await.is_ok() {}
                    Some(service)
                }
                _ => Some(service),
            };
            // The program reads nothing until then.
            let device_end = timeout(20_000, gave_up).await.expect(what).unwrap();
            let last = timeout(20_000, program.read_to_end(&mut got)).await;
            let near_end = timeout(20_000, run).await;
            let all = format!(
                "{what}: device: {device_end}; controller: {near_end:?}; program: {} bytes, {last:?}",
                got.len()
            );
            assert!(last.is_ok_and(|r| r.is_err() == broken), "{all}");
            if what == "stuck" {
                assert!(device_end.contains("Timeout while sending"), "{all}");
            }
            timeout(10_000, device).await.expect(&all).unwrap();
            drop(service);
        }
    }

    /// Windows takes a write as a whole or not at all, so what was sent before a tunnel broke off ends
    /// between two frames. The other end must be told even so.
    #[tokio::test]
    async fn qrd_tunnel_that_breaks_off_between_two_frames_is_no_end_of_data() {
        use hbb_common::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use std::{
            io,
            pin::Pin,
            sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            },
        };
        /// Takes as many writes as there is room for.
        struct Whole(TcpStream, Arc<AtomicUsize>);
        impl AsyncRead for Whole {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for Whole {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.1.load(Ordering::SeqCst) == 0 {
                    let waker = cx.waker().clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        waker.wake();
                    });
                    return Poll::Pending;
                }
                let res = Pin::new(&mut self.0).poll_write(cx, buf);
                if let Poll::Ready(Ok(n)) = res {
                    assert_eq!(n, buf.len(), "not taken as a whole");
                    self.1.fetch_sub(1, Ordering::SeqCst);
                }
                res
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }
        let key = secretbox::gen_key();
        let (a, b) = sockets().await;
        let room = Arc::new(AtomicUsize::new(3));
        let addr = b.local_addr().unwrap();
        let (mut near, mut far) = (Stream::from(b, addr), stream_of(Whole(a, room.clone())));
        near.set_encrypt(Encrypt::new_v2(key.clone(), &[b"t"], true).unwrap());
        far.set_encrypt(Encrypt::new_v2(key, &[b"t"], false).unwrap());
        assert!(near.start_tunnel() && far.start_tunnel());
        let (rx, run) = end(near, None);
        let mut program = rx.await.unwrap();
        let sent = async { while far.send_tunnel(vec![7; 1_000].into()).await.is_ok() {} };
        assert!(timeout(300, sent).await.is_err(), "never full");
        assert!(far.break_off());
        let telling = tokio::spawn(async move { far.close_and_wait(LAST_PART, &|| {}).await });
        let mut got = vec![0; 3_000];
        program.read_exact(&mut got).await.unwrap();
        // The controller's program reads again, after a while.
        tokio::time::sleep(Duration::from_secs(1)).await;
        room.store(10, Ordering::SeqCst);
        let last = timeout(10_000, program.read_to_end(&mut got)).await;
        assert!(last.expect("no end").is_err(), "{} bytes", got.len());
        timeout(10_000, run).await.unwrap().unwrap();
        timeout(10_000, telling).await.unwrap().unwrap();
    }

    /// Nothing can be written into the tunnel any more, but what came before still counts.
    #[tokio::test]
    async fn qrd_tunnel_the_device_reads_on_when_it_cannot_write() {
        use hbb_common::tokio::io::AsyncWrite;
        use std::{io, pin::Pin};
        struct Shut;
        impl AsyncWrite for Shut {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        const FRAMES: usize = 1_000;
        let frames = [5 << 2, b'h', b'e', b'l', b'l', b'o'].repeat(FRAMES);
        let mut far = stream_of(tokio::io::join(io::Cursor::new(frames), Shut));
        let (mut program, local) = sockets().await;
        program.write_all(b"more").await.unwrap();
        local.readable().await.unwrap();
        let limit = Duration::from_secs(30);
        let limits = Limits {
            local: limit,
            tunnel: limit,
        };
        let mut device = DeviceEnd::new(Framed::new(local, BytesCodec::new()), limits, false);
        let run = tokio::spawn(async move { while device.used(&mut far).await.is_ok() {} });
        let mut got = Vec::new();
        let read = timeout(10_000, program.read_to_end(&mut got)).await;
        read.expect("stuck").unwrap();
        assert_eq!(got.len(), FRAMES * 5);
        run.await.unwrap();
    }

    #[tokio::test]
    async fn qrd_tunnel_a_sign_of_life_is_no_data() {
        let (mut near, mut far) = streams(true).await;
        let (_program, local) = sockets().await;
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, false);
        for sign in [Sign::Empty, Sign::Sealed, Sign::Byte] {
            near.queue_sign(sign).unwrap();
            poll_fn(|cx| near.poll_flush(cx)).await.unwrap();
            let step = timeout(5_000, pump.step(&mut far)).await.unwrap();
            assert!(matches!(step, Step::Beat), "{sign:?}: {step:?}");
        }
        // Twice in a row is one: the first has not left yet.
        pump.beat(&mut far).unwrap();
        pump.beat(&mut far).unwrap();
        assert!(timeout(100, pump.step(&mut far)).await.is_err());
        let got = timeout(5_000, near.next()).await.unwrap().unwrap().unwrap();
        assert!(got.is_empty());
        assert!(timeout(100, near.next()).await.is_err());
        // It is no end to one that knows how a tunnel ends, and what follows still arrives.
        let (_program, local) = sockets().await;
        let mut pump = Pump::new(Framed::new(local, BytesCodec::new()), None, true);
        near.queue_sign(Sign::Byte).unwrap();
        near.queue_tunnel(b"abc"[..].into()).unwrap();
        poll_fn(|cx| near.poll_flush(cx)).await.unwrap();
        for beat in [true, false] {
            let step = timeout(5_000, pump.step(&mut far)).await.unwrap();
            assert_eq!(matches!(step, Step::Beat), beat, "{step:?}");
            assert!(beat || matches!(step, Step::FromTunnel), "{step:?}");
        }
    }

    /// An older relay keeps the controller's question to itself. A sign that such a relay would pass
    /// on comes all the same; the empty one, which would not help, only when asked for.
    ///
    /// 旧中继会吞掉控制端的询问。能通过这种中继的信号照样会发；空帧帮不上忙，只在询问后才发。
    #[tokio::test]
    async fn qrd_tunnel_a_sign_of_life_comes_unasked() {
        for (sign, comes) in [
            (Sign::Byte, true),
            (Sign::Sealed, true),
            (Sign::Empty, false),
        ] {
            let (mut near, mut far) = streams(true).await;
            let (_service, local) = sockets().await;
            let limits = Limits {
                local: Duration::from_secs(5),
                tunnel: Duration::from_secs(5),
            };
            let mut device = DeviceEnd::new(Framed::new(local, BytesCodec::new()), limits, true);
            device.beats = Beats::every(Duration::from_millis(100));
            device.set_sign(sign);
            let run = tokio::spawn(async move { device.used(&mut far).await });
            for _ in 0..2 {
                match timeout(1_000, near.next()).await {
                    Ok(got) => assert!(comes && got.unwrap().unwrap().is_empty(), "{sign:?}"),
                    Err(_) => assert!(!comes, "{sign:?}"),
                }
            }
            run.abort();
        }
    }

    /// The controller takes the last part, `frames` of 15000 bytes and the end, and sends whatever goes
    /// out meanwhile; how much that was.
    async fn takes_the_last_part(near: &mut Stream, frames: usize) -> Sent {
        let (mut got, mut sent, mut idle) = (0, 0, true);
        let (mut at_third, mut at_half) = (0, 0);
        loop {
            // Whatever goes out in the time it takes to read one frame.
            let until = Instant::now() + Duration::from_millis(5);
            tokio::time::timeout_at(until, async {
                loop {
                    if idle {
                        near.queue_tunnel(vec![2; 15_000].into()).unwrap();
                        idle = false;
                    }
                    poll_fn(|cx| near.poll_flush(cx)).await.unwrap();
                    (sent, idle) = (sent + 15_000, true);
                    tokio::task::yield_now().await;
                }
            })
            .await
            .ok();
            let b = timeout(10_000, near.next()).await.expect("stuck");
            if near.is_end() {
                break;
            }
            got += b.unwrap().unwrap().len();
            if got <= frames * 15_000 / 3 {
                at_third = sent;
            }
            if got <= frames * 15_000 / 2 {
                at_half = sent;
            }
        }
        assert_eq!(got, frames * 15_000);
        println!(
            "sent meanwhile: {at_third} in the first third, {at_half} in the first half, {sent}"
        );
        Sent {
            all: sent,
            at_third,
            at_half,
        }
    }

    /// How many bytes the controller got rid of while it took the last part.
    struct Sent {
        all: usize,
        /// When it had a third of it, and half of it.
        at_third: usize,
        at_half: usize,
    }

    /// The service is done, and the controller goes on sending while it takes the last part: that must
    /// not take the line from it.
    ///
    /// The device reads again when the controller stands still for a second, or has had everything for
    /// 200 ms. A busy computer brings that about by itself, so here it lasts until the test says that
    /// the controller has left. That is only seen by reading.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_the_last_part_goes_first() {
        const FRAMES: usize = 600;
        const LONG: Duration = Duration::from_secs(600);
        let (_near_kcp, _far_kcp, mut near, mut far) = ends(true).await;
        for _ in 0..FRAMES {
            far.queue_tunnel(vec![1; 15_000].into()).unwrap();
        }
        assert!(far.queue_end());
        let left = Arc::new(AtomicBool::new(false));
        let still = kcp_stream::still_takes(&far, (LONG, LONG));
        let busy = {
            let left = left.clone();
            move || still() && !left.load(Ordering::SeqCst)
        };
        let done = tokio::spawn(LastPart::Wait.finish_while(far, busy));
        let sent = takes_the_last_part(&mut near, FRAMES).await.all;
        // The windows and buffers on the way hold 6 MB; read all the time, it was 30 MB and more.
        assert!(sent < 10_000_000, "{sent}");
        drop(near);
        left.store(true, Ordering::SeqCst);
        timeout(10_000, done).await.expect("no end").unwrap();
    }

    /// What `finish` goes by. How much gets through meanwhile does not tell on a slow line, so the
    /// answer and the limits are looked at themselves.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_the_last_part_is_known_to_be_on_its_way() {
        assert_eq!(TAKES, (Duration::from_secs(1), Duration::from_millis(200)));
        let mut answers = vec![];
        // This computer may stand still for the 200 ms between two lines, but not every time.
        for _ in 0..5 {
            let (_near_kcp, _far_kcp, near, mut far) = ends(true).await;
            far.queue_tunnel(vec![1; 15_000].into()).unwrap();
            assert!(far.queue_end());
            let busy = takes_the_rest(&far);
            answers.push(busy());
            // Nothing has been handed over, and nobody goes on for ever.
            let over = async {
                while busy() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            timeout(20_000, over).await.expect("still on its way");
            drop(near);
            if answers.contains(&true) {
                return;
            }
        }
        panic!("the controller is not said to take the last part: {answers:?}");
    }

    /// That `finish` goes by it. The controller can fill what is on the way, 6 MB, and then nothing
    /// more gets through, however slow or fast the line is; if the device reads, it goes on to the
    /// end. Only looked at up to the half: when the last part is all in the windows of the controller,
    /// the device reads again, although the test has not taken it yet.
    ///
    /// A busy computer holds the controller up for longer than the limit, and then the device does read;
    /// so one good attempt is enough. And when the controller has left, it is over soon.
    #[tokio::test(flavor = "multi_thread")]
    async fn qrd_tunnel_the_last_part_goes_first_as_it_is_used() {
        const FRAMES: usize = 1200;
        let mut all = vec![];
        for _ in 0..3 {
            let (_near_kcp, _far_kcp, mut near, mut far) = ends(true).await;
            for _ in 0..FRAMES {
                far.queue_tunnel(vec![1; 15_000].into()).unwrap();
            }
            assert!(far.queue_end());
            let done = tokio::spawn(LastPart::Wait.finish(far));
            let sent = takes_the_last_part(&mut near, FRAMES).await;
            drop(near);
            timeout(10_000, done).await.expect("no end").unwrap();
            all.push((sent.at_third, sent.at_half));
            if sent.at_third == sent.at_half {
                return;
            }
        }
        panic!("sent in the first third and in the first half: {all:?}");
    }
}
