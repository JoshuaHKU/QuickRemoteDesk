//! Ends a send that is stuck once its session is to end.
//!
//! A session's loop sends in many places, and does nothing else meanwhile: when the other end takes
//! nothing any more, it notices only after the send timeout, up to two minutes, that somebody has
//! ended the session. So whoever does that also calls [`Hurry::now`], and from then on every send of
//! that session's task gets only [`LEFT`].
//!
//! 会话要结束时，让卡住的发送也结束。
//!
//! 会话的循环在许多地方发送，期间不做别的事：对方不再接收时，要等发送超时（最长两分钟）才发现会话已被要求结束。
//! 所以要求结束的一方同时调用 [`Hurry::now`]，此后该会话任务里的每次发送只再等 [`LEFT`]。

use crate::tokio::{
    self,
    sync::watch,
    time::{sleep, sleep_until, Duration, Instant},
};
use std::{future::Future, sync::Arc};

/// For what is on its way when the session is to end.
pub const LEFT: Duration = Duration::from_secs(3);

/// Shared by a session and those who may end it.
#[derive(Clone)]
pub struct Hurry(Arc<watch::Sender<Option<Instant>>>);

impl Default for Hurry {
    fn default() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }
}

tokio::task_local! {
    static HURRY: Hurry;
}

impl Hurry {
    pub fn now(&self) {
        self.0.send_if_modified(|until| {
            let first = until.is_none();
            until.get_or_insert_with(|| Instant::now() + LEFT);
            first
        });
    }

    /// Whether somebody has ended the session. Stays true.
    pub fn is_now(&self) -> bool {
        self.0.borrow().is_some()
    }

    /// The one of the session that this task runs.
    pub fn current() -> Option<Self> {
        HURRY.try_with(Self::clone).ok()
    }

    /// Runs a session. Only sends in the same task are covered.
    pub async fn scope<T>(self, session: impl Future<Output = T>) -> T {
        HURRY.scope(self, session).await
    }
}

/// Does `send`, for `ms` at most (0: no limit), and not much longer once the session is to end.
pub(crate) async fn limited<T>(ms: u64, send: impl Future<Output = T>) -> std::io::Result<T> {
    let timeout = async {
        if ms == 0 {
            std::future::pending::<()>().await;
        }
        sleep(Duration::from_millis(ms)).await;
    };
    let hurried = async {
        if let Ok(mut until) = HURRY.try_with(|h| h.0.subscribe()) {
            let until = until.wait_for(|t| t.is_some()).await.map_or(None, |t| *t);
            if let Some(until) = until {
                return sleep_until(until).await;
            }
        }
        std::future::pending().await
    };
    tokio::select! {
        biased;
        res = send => Ok(res),
        _ = timeout => Err(late("deadline has elapsed")),
        _ = hurried => Err(late("the session is to end")),
    }
}

fn late(why: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn qrd_hurry_ends_a_send_that_is_stuck() {
        /// For how long, in tenths of a second.
        async fn stuck(ms: u64) -> u128 {
            let start = Instant::now();
            let res = limited(ms, std::future::pending::<()>()).await;
            assert!(res.is_err());
            start.elapsed().as_millis() / 100
        }
        // Nothing but the limit counts without a session, or before it is to end.
        assert!((3..20).contains(&stuck(300).await));
        let hurry = Hurry::default();
        let h = hurry.clone();
        let session = async {
            assert!((3..20).contains(&stuck(300).await));
            assert!(!Hurry::current().unwrap().is_now());
            tokio::spawn(async move {
                sleep(Duration::from_millis(500)).await;
                h.now();
                sleep(Duration::from_secs(1)).await;
                // Again: no more time.
                h.now();
            });
            assert!((35..44).contains(&stuck(0).await));
            assert!(stuck(120_000).await < 10);
            assert!(Hurry::current().unwrap().is_now());
            // What goes through at once still does.
            assert_eq!(limited(0, async { 7 }).await.unwrap(), 7);
        };
        hurry.scope(session).await;
    }
}
