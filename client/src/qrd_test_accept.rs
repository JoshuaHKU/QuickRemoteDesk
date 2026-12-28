//! For tests: takes connections from a listener. `while let Ok(..) = l.accept().await` ends, and closes the
//! listener, with the first error; every connection after that is refused. On Windows one that is gone
//! before it was taken is such an error (10054).
//!
//! 测试用：从监听接受连接。`while let Ok(..) = l.accept().await` 出一次错就结束并关闭监听，之后的连接全部被
//! 拒绝。Windows 上，对方在被接受之前断开就是这样的错误（10054）。

use hbb_common::tokio::{
    net::{TcpListener, TcpStream},
    time::{sleep, Duration},
};
use std::{future::Future, io, net::SocketAddr, sync::Mutex, time::Instant};

/// So many errors in a row, and it gives up.
const TRIES: usize = 20;
const PAUSE: Duration = Duration::from_millis(50);

/// What a listener has been through.
#[derive(Debug)]
pub struct Seen {
    start: Instant,
    /// The ports the connections came from, and when.
    pub taken: Vec<(u16, Duration)>,
    pub errors: usize,
    pub last_error: Option<String>,
    /// It has given up.
    pub over: bool,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            start: Instant::now(),
            taken: Vec::new(),
            errors: 0,
            last_error: None,
            over: false,
        }
    }
}

impl Seen {
    /// The ports that were used more than once, with every time.
    pub fn used_again(&self) -> Vec<(u16, Vec<Duration>)> {
        let mut all: Vec<(u16, Vec<Duration>)> = Vec::new();
        for (port, at) in &self.taken {
            match all.iter_mut().find(|a| a.0 == *port) {
                Some(a) => a.1.push(*at),
                None => all.push((*port, vec![*at])),
            }
        }
        all.retain(|a| a.1.len() > 1);
        all
    }
}

/// The next connection; None once `accept` does nothing but fail.
pub async fn next<T, F>(
    mut accept: impl FnMut() -> F,
    seen: &Mutex<Seen>,
) -> Option<(T, SocketAddr)>
where
    F: Future<Output = io::Result<(T, SocketAddr)>>,
{
    for _ in 0..TRIES {
        match accept().await {
            Ok((s, from)) => {
                let mut seen = seen.lock().unwrap();
                let at = seen.start.elapsed();
                seen.taken.push((from.port(), at));
                return Some((s, from));
            }
            Err(e) => {
                let mut seen = seen.lock().unwrap();
                seen.errors += 1;
                seen.last_error = Some(e.to_string());
            }
        }
        sleep(PAUSE).await;
    }
    let mut seen = seen.lock().unwrap();
    seen.over = true;
    eprintln!("the listener of a test gives up: {seen:?}");
    None
}

/// The same for a listener nobody asks about.
pub async fn accepted(l: &TcpListener) -> Option<(TcpStream, SocketAddr)> {
    next(|| l.accept(), &Default::default()).await
}

#[tokio::test(start_paused = true)]
async fn qrd_test_listener_outlives_an_error() {
    let from: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    let seen = Mutex::new(Seen::default());
    let mut n = 0;
    let mut accept = || {
        n += 1;
        let fails = n == 2;
        async move {
            match fails {
                true => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                false => Ok(((), from)),
            }
        }
    };
    for _ in 0..3 {
        assert!(next(&mut accept, &seen).await.is_some());
    }
    let s = seen.into_inner().unwrap();
    assert_eq!((s.taken.len(), s.errors, s.over), (3, 1, false));
    assert_eq!(s.used_again().len(), 1);

    let seen = Mutex::new(Seen::default());
    let mut asked = 0;
    let broken = || {
        asked += 1;
        async { io::Result::<((), SocketAddr)>::Err(io::Error::from(io::ErrorKind::Other)) }
    };
    assert!(next(broken, &seen).await.is_none());
    let s = seen.into_inner().unwrap();
    assert_eq!((asked, s.errors, s.over), (TRIES, TRIES, true));
    assert!(s.last_error.is_some());
}
