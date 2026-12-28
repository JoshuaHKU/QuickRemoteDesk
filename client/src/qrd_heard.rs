//! Whether the other end of a session has fallen silent.
//!
//! A session's loop does one thing at a time. While it is stuck in sending, to a controller that takes no
//! more for a while, say, it reads nothing, and what has come waits in the system. Up to b82 that time
//! counted as the other end's silence: once the send went through after more than 30 seconds, the loop
//! ended the session as often as not, before it had read what was there. Here only the time counts
//! in which this end listened, and what is there already is read before the session is given up.
//!
//! 判断会话的另一端是否已没有动静。
//!
//! 会话的循环一次只做一件事。发送卡住时（例如控制端暂时不再接收）它什么都不读，已到达的内容留在系统里。b82 及
//! 以前把这段时间也算成对方没有动静：卡住超过 30 秒后恢复时，循环有一半机会还没读到已有的内容就结束了会话。
//! 这里只计算本端确实在听的时间，并且在放弃会话之前先读已经到达的内容。

use hbb_common::{
    bytes::BytesMut,
    futures::FutureExt,
    tokio::{self, time::Instant},
    Stream,
};
use std::time::Duration;

type Next = Option<Result<BytesMut, std::io::Error>>;

#[derive(Default)]
pub struct Heard {
    /// How long this end has listened since something last came.
    listened: Duration,
    /// Read by [`Self::is_silent`], for the next [`Self::next`].
    found: Option<Next>,
}

impl Heard {
    /// `Stream::next`, for `select!`. May be dropped at any time.
    pub async fn next(&mut self, stream: &mut Stream) -> Next {
        /// Counts the time until it is dropped.
        struct Listening<'a>(&'a mut Duration, Instant);
        impl Drop for Listening<'_> {
            fn drop(&mut self) {
                *self.0 += self.1.elapsed();
            }
        }
        if let Some(found) = self.found.take() {
            self.listened = Duration::ZERO;
            return found;
        }
        let listening = Listening(&mut self.listened, Instant::now());
        let next = stream.next().await;
        drop(listening);
        self.listened = Duration::ZERO;
        next
    }

    /// Whether nothing has come while this end listened for `limit`, and nothing is there now.
    ///
    /// 本端听了 `limit` 这么久，是否什么都没有收到，现在也没有。
    pub async fn is_silent(&mut self, limit: Duration, stream: &mut Stream) -> bool {
        if self.listened < limit || self.found.is_some() {
            return false;
        }
        // Only then does the runtime know what has come; this computer may have been asleep.
        tokio::task::yield_now().await;
        self.found = stream.next().now_or_never();
        self.found.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        time::{sleep, timeout},
    };

    const LIMIT: Duration = Duration::from_millis(300);

    #[tokio::test]
    async fn qrd_heard_only_listening_counts() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut far = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (near, addr) = l.accept().await.unwrap();
        let mut stream = Stream::from(near, addr);
        let mut heard = Heard::default();
        // Busy elsewhere, whether or not anything has come.
        for came in [false, true] {
            if came {
                far.write_all(&[1 << 2, 7]).await.unwrap();
            }
            sleep(LIMIT * 2).await;
            assert!(!heard.is_silent(LIMIT, &mut stream).await);
        }
        let next = timeout(LIMIT, heard.next(&mut stream)).await.unwrap();
        assert_eq!(&next.unwrap().unwrap()[..], [7]);
        // In pieces, as other things happen in between.
        for _ in 0..4 {
            timeout(LIMIT / 3, heard.next(&mut stream))
                .await
                .unwrap_err();
        }
        // Something is there after all: it is read first, and not lost.
        far.write_all(&[1 << 2, 8]).await.unwrap();
        sleep(LIMIT).await;
        assert!(!heard.is_silent(LIMIT, &mut stream).await);
        assert!(!heard.is_silent(LIMIT, &mut stream).await);
        let next = timeout(LIMIT, heard.next(&mut stream)).await.unwrap();
        assert_eq!(&next.unwrap().unwrap()[..], [8]);
        // Truly silent.
        timeout(LIMIT * 2, heard.next(&mut stream))
            .await
            .unwrap_err();
        assert!(heard.is_silent(LIMIT, &mut stream).await);
        // Gone: the session's loop finds that out by reading.
        drop(far);
        sleep(LIMIT).await;
        assert!(!heard.is_silent(LIMIT, &mut stream).await);
        assert!(!matches!(heard.next(&mut stream).await, Some(Ok(_))));
    }
}
