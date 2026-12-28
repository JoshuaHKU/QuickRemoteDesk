//! Console writes run to their end, whoever hangs up.
//!
//! The server drops the work of a request when its connection goes. A write cut off after its
//! change but before its record would leave a change nobody can see. So every console request that
//! may write (anything but `GET` and `HEAD`) goes through [`to_the_end`]: once its body has
//! arrived it runs in a task of its own, which the connection only waits for.
//!
//! * At most [`AT_ONCE`] run at a time, sign-ins and setup pages counted apart from the rest, so
//!   that nobody without a session keeps the admins from writing. A request waits its turn on its
//!   connection: one that hangs up before that has done nothing and leaves nothing behind.
//! * A browser sends a request again by itself when the connection ended without an answer, and
//!   the page never hears of it. So the page numbers what it sends ([`ONCE`]); a number seen before
//!   is not carried out again, and the page learns that an answer was lost.
//! * When the server stops, [`Writes::finish`] lets those under way end, with the notices they
//!   sent off ([`Writes::later`]), and turns new ones away.
//!
//! 管理台的写操作一旦开始就做完，不管对方是否断线。
//!
//! 连接断开时，服务器会丢弃该请求正在做的事。若断在“已修改”与“已记录”之间，就会留下一次没人看得到的修
//! 改。所以管理台所有可能写入的请求（`GET`、`HEAD` 以外的）都经过 [`to_the_end`]：正文收齐后在单独的任
//! 务里执行，连接只是等它的结果。
//!
//! * 同时最多执行 [`AT_ONCE`] 个，登录和绑定页另外计数，没有会话的人占不满管理员的名额。排队是在连接上
//!   等：轮到之前断开的请求什么都没做，也不留下任何东西。
//! * 连接没有应答就断开时，浏览器会自己把请求再发一次，网页并不知道。所以网页给每次提交编号
//!   （[`ONCE`]）：见过的编号不再执行，网页也由此知道有一次应答丢了。
//! * 服务停止时，[`Writes::finish`] 等正在进行的写操作及其发出的通知（[`Writes::later`]）结束，并拒绝新的。

use super::*;
use hbb_common::log;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;
use tokio::sync::{Notify, Semaphore};

/// Writes that run at a time, of each of the two kinds.
const AT_ONCE: usize = 64;
/// How long a request waits for its turn.
const TURN_WAIT: Duration = Duration::from_secs(10);
/// The request header with the random number of a submission.
const ONCE: &str = "x-qrd-once";
/// How long, and how many of them, are remembered. In memory: they are for the retry that follows
/// at once.
const ONCE_KEPT: Duration = Duration::from_secs(300);
const ONCE_MAX: usize = 4096;

/// The console writes under way.
pub(crate) struct Writes {
    /// Sign-ins and setup pages, which anybody on the allow list can send.
    open: Arc<Semaphore>,
    signed: Arc<Semaphore>,
    turn_wait: Duration,
    running: Mutex<Running>,
    ended: Notify,
    /// The numbers seen, the oldest first.
    seen: Mutex<VecDeque<(Instant, String)>>,
}

#[derive(Default)]
struct Running {
    n: usize,
    stopping: bool,
}

/// One under way, until dropped.
struct Under(Arc<Writes>);

impl Drop for Under {
    fn drop(&mut self) {
        self.0.running().n -= 1;
        self.0.ended.notify_waiters();
    }
}

lazy_static::lazy_static! {
    static ref WRITES: Arc<Writes> = Writes::new(AT_ONCE, TURN_WAIT);
}

/// Those of this process.
pub(super) fn shared() -> Arc<Writes> {
    WRITES.clone()
}

/// Lets the console writes of this process end, for at most `within`, and admits no more. For the
/// end of the process.
///
/// 等本进程正在进行的管理台写操作结束，最多等 `within`，并不再接受新的。供进程退出前调用。
pub async fn finish_writes(within: Duration) {
    if !WRITES.finish(within).await {
        log::warn!("admin console: stopping with writes still under way");
    }
}

impl Writes {
    fn new(at_once: usize, turn_wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            open: Arc::new(Semaphore::new(at_once)),
            signed: Arc::new(Semaphore::new(at_once)),
            turn_wait,
            running: Default::default(),
            ended: Notify::new(),
            seen: Default::default(),
        })
    }

    fn running(&self) -> MutexGuard<'_, Running> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the submission `id` came before; it is remembered.
    fn repeated(&self, id: &str, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        while seen.front().is_some_and(|(at, _)| {
            seen.len() >= ONCE_MAX || now.saturating_duration_since(*at) > ONCE_KEPT
        }) {
            seen.pop_front();
        }
        if seen.iter().any(|(_, s)| s == id) {
            return true;
        }
        seen.push_back((now, id.to_owned()));
        false
    }

    fn enter(self: &Arc<Self>, late: bool) -> Option<Under> {
        let mut r = self.running();
        if r.stopping && !late {
            return None;
        }
        r.n += 1;
        Some(Under(self.clone()))
    }

    /// Runs `work` in a task of its own and waits for it. `None` when it did not get its turn, or
    /// the server is stopping; then nothing of it was run. A panic goes on here, as it would
    /// without the task: the connection ends without an answer.
    ///
    /// 在单独的任务里执行 `work` 并等它的结果。没轮到或服务正在停止时返回 `None`，`work` 完全没有执行。
    /// 若它 panic，则在这里继续抛出，与不用单独任务时一样：连接没有应答就结束。
    async fn run<T, F>(self: &Arc<Self>, open: bool, work: F) -> Option<T>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let turns = if open { &self.open } else { &self.signed };
        let turn = tokio::time::timeout(self.turn_wait, turns.clone().acquire_owned());
        let turn = turn.await.ok()?.ok()?;
        let under = self.enter(false)?;
        // From here on nothing is awaited before the task has everything.
        // 从这里到交给任务之前，没有任何等待点。
        let task = tokio::spawn(async move {
            let _held = (turn, under);
            work.await
        });
        match task.await {
            Ok(r) => Some(r),
            Err(e) => match e.try_into_panic() {
                Ok(p) => std::panic::resume_unwind(p),
                Err(_) => None,
            },
        }
    }

    /// Something a write leaves to the background, a notice for one: the answer does not wait for
    /// it, the end of the server does.
    ///
    /// 写操作交给后台做的事，例如发通知：应答不等它，服务停止时会等。
    pub(super) fn later<F>(self: &Arc<Self>, work: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let under = self.enter(true);
        tokio::spawn(async move {
            let _held = under;
            work.await
        });
    }

    /// See [`finish_writes`]. True when nothing was left.
    async fn finish(&self, within: Duration) -> bool {
        self.running().stopping = true;
        let none_left = async {
            loop {
                let ended = self.ended.notified();
                if self.running().n == 0 {
                    return;
                }
                ended.await;
            }
        };
        tokio::time::timeout(within, none_left).await.is_ok()
    }
}

/// The body of a request, of at most `most` bytes. Nobody has signed in yet when it is read, and
/// it is held in memory: one announced longer is refused before any of it is read, and the length
/// is counted while it is read, whatever was announced. Without a `Content-Length` there is no
/// body in HTTP/1.1 (one in chunks does not get past `listener::BodyGuard`), so that is an empty
/// one here, not a mistake.
///
/// 请求的正文，最多 `most` 字节。读正文时还没有验证任何身份，内容又放在内存里，所以声明超长的一个字节都不
/// 读就拒绝；读的过程中不管声明了多少，都再按实际长度计数。HTTP/1.1 里没有 `Content-Length` 就是没有正文
/// （分块传输的已被 `listener::BodyGuard` 挡下），这里当作空正文，不算错误。
async fn whole_body(
    headers: &HeaderMap,
    mut body: axum::body::Body,
    most: u64,
) -> Result<Vec<u8>, Response> {
    use axum::http::header::CONTENT_LENGTH;
    use hyper::body::HttpBody;
    let too_large = || json_err(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    let bad = || json_err(StatusCode::BAD_REQUEST, "bad_body");
    if headers.contains_key(CONTENT_LENGTH) {
        let long: u64 = header_str(headers, CONTENT_LENGTH.as_str())
            .trim()
            .parse()
            .map_err(|_| bad())?;
        if long > most {
            return Err(too_large());
        }
    }
    let mut whole = Vec::new();
    while let Some(part) = body.data().await {
        let part = part.map_err(|_| bad())?;
        if (whole.len() + part.len()) as u64 > most {
            return Err(too_large());
        }
        whole.extend_from_slice(&part);
    }
    Ok(whole)
}

/// In front of every console route, inside the limits on the body (see the module text).
///
/// 在管理台所有路由之前、正文限制之内执行（见模块说明）。
pub(super) async fn to_the_end(
    req: Request<axum::body::Body>,
    next: Next<axum::body::Body>,
) -> Response {
    use axum::http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return next.run(req).await;
    }
    let Some(st) = req.extensions().get::<AdminState>().cloned() else {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "state");
    };
    let path = req.uri().path();
    let open = path == "/admin/api/login"
        || path.starts_with("/admin/api/totp/")
        || path.starts_with("/account/");
    // The one large body goes to a file as it comes; cut off, it is no upload.
    // 唯一的大正文边收边写文件；中途断开就不算上传。
    let req = match body_limit(path) {
        None => req,
        Some(most) => {
            let (parts, body) = req.into_parts();
            match whole_body(&parts.headers, body, most).await {
                Ok(b) => Request::from_parts(parts, b.into()),
                Err(r) => return r,
            }
        }
    };
    let once = header_str(req.headers(), ONCE);
    if (16..=64).contains(&once.len()) && st.writes.repeated(once, Instant::now()) {
        return json_err(StatusCode::CONFLICT, "repeated");
    }
    match st.writes.run(open, next.run(req)).await {
        Some(r) => r,
        None => json_err(StatusCode::SERVICE_UNAVAILABLE, "server_busy"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    /// Work that waits for `go` and is then counted in the number.
    fn work(go: &Arc<Semaphore>, n: &Arc<AtomicUsize>) -> impl Future<Output = ()> {
        let (go, n) = (go.clone(), n.clone());
        async move {
            let _ = go.acquire().await;
            n.fetch_add(1, SeqCst);
        }
    }

    const SOON: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn dropped_requests_do_not_pile_up() {
        let w = Writes::new(2, LONG);
        let (go, n) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        // Each hangs up after a moment. The first two had begun, the others were waiting.
        for _ in 0..10 {
            let r = tokio::time::timeout(SOON, w.run(false, work(&go, &n))).await;
            assert!(r.is_err());
        }
        assert_eq!(w.running().n, 2);
        // Sign-ins have turns of their own.
        assert_eq!(w.run(true, async { 7 }).await, Some(7));
        go.add_permits(2);
        assert!(w.finish(LONG).await);
        assert_eq!(
            n.load(SeqCst),
            2,
            "what had begun was ended, nothing else begun"
        );
    }

    #[tokio::test]
    async fn a_request_that_gets_no_turn_is_told() {
        let w = Writes::new(1, SOON);
        let (go, n) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let r = tokio::time::timeout(SOON, w.run(false, work(&go, &n))).await;
        assert!(r.is_err());
        assert_eq!(w.run(false, async { 7 }).await, None);
    }

    #[tokio::test]
    async fn stopping_waits_for_what_is_under_way() {
        let w = Writes::new(4, LONG);
        let (go, n) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let (w2, both) = (w.clone(), (work(&go, &n), work(&go, &n)));
        let r = tokio::time::timeout(SOON, async {
            let w3 = w2.clone();
            w2.run(false, async move {
                both.0.await;
                // The notice of a write that ends while the server stops.
                w3.later(both.1);
            })
            .await
        });
        assert!(r.await.is_err());
        assert!(!w.finish(SOON).await, "still under way");
        assert_eq!(w.run(false, async { 7 }).await, None, "no new ones");
        let ended = tokio::spawn({
            let w = w.clone();
            async move { w.finish(LONG).await }
        });
        go.add_permits(2);
        assert!(ended.await.unwrap());
        assert_eq!(n.load(SeqCst), 2);
        // Nothing under way: at once.
        assert!(w.finish(Duration::ZERO).await);
    }

    #[test]
    fn submissions_are_remembered_for_a_while() {
        let (w, t) = (Writes::new(1, SOON), Instant::now());
        assert!(!w.repeated("a", t));
        assert!(w.repeated("a", t) && !w.repeated("b", t));
        assert!(!w.repeated("a", t + ONCE_KEPT * 2));
        for i in 0..ONCE_MAX * 2 {
            assert!(!w.repeated(&i.to_string(), t + ONCE_KEPT * 2));
        }
        assert_eq!(w.seen.lock().unwrap().len(), ONCE_MAX);
    }

    #[tokio::test]
    async fn a_write_that_panics_gives_its_turn_back() {
        let w = Writes::new(1, LONG);
        let w2 = w.clone();
        let bad = tokio::spawn(async move { w2.run(false, async { panic!("on purpose") }).await });
        let bad: Result<Option<()>, _> = bad.await;
        assert!(bad.unwrap_err().is_panic());
        assert_eq!(w.run(false, async { 7 }).await, Some(7));
    }
}
