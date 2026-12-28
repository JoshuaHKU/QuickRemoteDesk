//! Watches the clipboard of an X11 server (doc 89e, section 3.4 D). Linux only.
//!
//! The library that did this before kept one connection for the life of the process, also when it
//! had failed, and signed on again after every change, which lost the changes in between. Here
//! every start has a connection of its own and signs on once: a change that comes while an
//! earlier one is being handled is reported afterwards, and a broken connection ends the watch
//! instead of being tried again and again.
//!
//! 监视 X11 的剪贴板（文档 89e 第 3.4 节 D），只用于 Linux。
//!
//! 以前用的库在整个进程里只有一条连接，失败了也一直留着；而且每次变化之后都要重新登记，其间的变化就丢了。
//! 这里每次启动都新建自己的连接，只登记一次：处理前一次变化时又来的变化，随后还会报告；连接断开就结束监视，
//! 不反复重试。

use arboard::qrd_connect::{self, X11Connection, CONNECT_LIMIT};
use hbb_common::{anyhow::anyhow, ResultType};
use nix::{
    errno::Errno,
    poll::{poll, PollFd, PollFlags, PollTimeout},
};
use std::{
    io,
    os::{fd::AsFd, unix::net::UnixStream},
    time::Instant,
};
use x11rb::{
    connection::Connection,
    protocol::{
        xfixes::{ConnectionExt as _, SelectionEventMask},
        xproto::ConnectionExt as _,
        Event,
    },
};

/// Signed on to the changes of CLIPBOARD.
///
/// 已登记接收 CLIPBOARD 变化的监视，有自己独占的连接。
pub struct Watch {
    conn: X11Connection,
    stopped: UnixStream,
}

/// Ends [`Watch::run`] when dropped.
///
/// 释放时结束 [`Watch::run`]。
pub struct Stopper {
    _other_end: UnixStream,
}

impl Watch {
    /// Connects to the server of `DISPLAY` and signs on. After `Ok` no change is missed. A server
    /// that does not answer is an error after `CONNECT_LIMIT`.
    ///
    /// 连接 `DISPLAY` 的服务器并登记。返回 `Ok` 之后不会漏掉任何变化。服务器不应答时，
    /// `CONNECT_LIMIT` 之后报错。登记完成后连接改为不限时：监视本来就要一直等。
    pub fn open() -> ResultType<(Self, Stopper)> {
        let (conn, screen) = qrd_connect::connect(Instant::now() + CONNECT_LIMIT)?;
        let root = conn
            .setup()
            .roots
            .get(screen)
            .ok_or_else(|| anyhow!("no such screen: {screen}"))?
            .root;
        let clipboard = conn.intern_atom(false, b"CLIPBOARD")?.reply()?.atom;
        // The server refuses the extension's requests to a client that has not asked for it.
        conn.xfixes_query_version(5, 0)?.reply()?;
        conn.xfixes_select_selection_input(
            root,
            clipboard,
            SelectionEventMask::SET_SELECTION_OWNER
                | SelectionEventMask::SELECTION_WINDOW_DESTROY
                | SelectionEventMask::SELECTION_CLIENT_CLOSE,
        )?
        .check()?;
        conn.stream().without_limit();
        let (stopped, other_end) = UnixStream::pair()?;
        let stopper = Stopper {
            _other_end: other_end,
        };
        Ok((Self { conn, stopped }, stopper))
    }

    /// Calls `on_change` once for all changes that have arrived, until it is stopped (`Ok`) or the
    /// connection breaks (`Err`).
    ///
    /// 对已到达的所有变化合并调用一次 `on_change`，直到被停止（`Ok`）或连接断开（`Err`）。
    /// 连接断了就结束，不在坏连接上重试；由调用方重新 `open`。
    pub fn run(self, mut on_change: impl FnMut()) -> io::Result<()> {
        loop {
            // Until there is none: what the connection has read already does not wake `wait`.
            // 一直取到没有为止：连接已经读进来的事件不会唤醒 `wait`。
            let mut changed = false;
            while let Some(event) = self.conn.poll_for_event().map_err(io::Error::other)? {
                changed |= matches!(event, Event::XfixesSelectionNotify(_));
            }
            if changed {
                on_change();
            }
            if self.wait()? {
                return Ok(());
            }
        }
    }

    /// Waits for the server or the stopper; true: stopped.
    ///
    /// 等服务器或停止信号；返回真表示已被停止。
    fn wait(&self) -> io::Result<bool> {
        let mut fds = [
            PollFd::new(self.conn.stream().as_fd(), PollFlags::POLLIN),
            PollFd::new(self.stopped.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(fds[1].any().unwrap_or(false))
    }
}

/// With an X server of their own (Xvfb), and xclip as the other program. `DISPLAY` belongs to
/// the whole process and arboard keeps its connection in it, so each test runs in a process of
/// its own.
#[cfg(test)]
pub(crate) mod qrd_tests {
    use super::*;
    use crate::clipboard::{clipboard_listener, ClipboardContext, ClipboardSide};
    use arboard::ClipboardData;
    use clipboard_master::CallbackResult;
    use hbb_common::{
        log,
        message_proto::{Clipboard, ClipboardFormat},
    };
    use std::{
        io::{BufRead, BufReader, Read, Write},
        process::{Child, Command, Stdio},
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc::{channel, Receiver, RecvTimeoutError},
            Arc,
        },
        time::{Duration, Instant},
    };
    use x11rb::rust_connection::RustConnection;

    /// Only so that a failure ends.
    pub(crate) const LIMIT: Duration = Duration::from_secs(10);
    const IN_CHILD: &str = "QRD_TEST_X11_CHILD";

    /// So that a failure shows what happened.
    struct ToStderr;

    impl log::Log for ToStderr {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, record: &log::Record) {
            eprintln!("{:?} {}", std::time::SystemTime::now(), record.args());
        }
        fn flush(&self) {}
    }

    /// Runs `body` in a new process of this test program, with no display to begin with.
    pub(crate) fn alone(test: &str, body: impl FnOnce()) {
        if std::env::var_os(IN_CHILD).is_some() {
            log::set_logger(&ToStderr).unwrap();
            log::set_max_level(log::LevelFilter::Info);
            return body();
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .args(["--nocapture", "--test-threads=1"])
            .env(IN_CHILD, "1")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{text}");
        assert!(text.contains("1 passed"), "did not run: {text}");
    }

    /// The library refuses more than 59535, as a port is counted from the number, and process
    /// numbers go far beyond. Xvfb itself takes the lowest that is free.
    const NUMBERS: std::ops::Range<u32> = 1_000..50_000;

    /// The first that is free, from a place that depends on the process.
    fn free_number(process: u32, mut is_free: impl FnMut(u32) -> bool) -> u32 {
        let start = process % NUMBERS.len() as u32;
        let mut numbers = NUMBERS.cycle().skip(start as usize).take(NUMBERS.len());
        numbers
            .find(|n| is_free(*n))
            .expect("no display number is free")
    }

    /// A display number for this process alone, also while no server has it.
    fn own_number() -> String {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixListener},
        };
        // Held until the process ends, whichever way: other processes see it at once, and no file
        // is left.
        static OWN: std::sync::OnceLock<(u32, UnixListener)> = std::sync::OnceLock::new();
        let (number, _) = OWN.get_or_init(|| {
            let mut claim = None;
            let number = free_number(std::process::id(), |n| {
                let files = [format!("/tmp/.X11-unix/X{n}"), format!("/tmp/.X{n}-lock")];
                if files.iter().any(|f| std::fs::symlink_metadata(f).is_ok()) {
                    return false;
                }
                let name = format!("qrd-test-display-{n}");
                let name = SocketAddr::from_abstract_name(name).unwrap();
                claim = UnixListener::bind_addr(&name).ok();
                claim.is_some()
            });
            (number, claim.unwrap())
        });
        number.to_string()
    }

    /// In a container that has compiled everything the process numbers are above 59535.
    #[test]
    fn qrd_display_number_of_a_high_process_number() {
        for process in [1, 48_999, 49_000, 58_536, 100_000, 4_194_304, u32::MAX] {
            let number = free_number(process, |_| true);
            assert!(NUMBERS.contains(&number), "{number} for {process}");
            let next = free_number(process, |n| n != number);
            assert!(NUMBERS.contains(&next) && next != number, "{next}");
        }
        // What the library thinks of the highest. No server has it, most likely.
        let highest = free_number(NUMBERS.len() as u32 - 1, |_| true);
        assert_eq!(highest, NUMBERS.end - 1);
        let res = RustConnection::connect(Some(&format!(":{highest}")));
        let refused = matches!(
            res,
            Err(x11rb::errors::ConnectError::DisplayParsingError(_))
        );
        assert!(!refused, "{highest}");
    }

    pub(crate) struct XServer {
        process: Child,
    }

    impl XServer {
        /// Returns when it takes connections. A later one takes the place of this one.
        pub(crate) fn start() -> Self {
            let mut process = Command::new("Xvfb")
                .arg(format!(":{}", own_number()))
                .args(["-displayfd", "1", "-nolisten", "tcp", "-noreset"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("Xvfb is missing: rebuild the image from release/linux/Dockerfile");
            let mut line = String::new();
            BufReader::new(process.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line.trim(), own_number(), "Xvfb did not start");
            use_own_display();
            Self { process }
        }

        /// Ends it as a server that is shut down does, and waits for that.
        pub(crate) fn stop(&mut self) {
            // SAFETY: our own child, which has not been waited for.
            unsafe { hbb_common::libc::kill(self.process.id() as _, hbb_common::libc::SIGTERM) };
            self.process.wait().unwrap();
        }
    }

    pub(crate) fn use_own_display() {
        std::env::set_var("DISPLAY", format!(":{}", own_number()));
    }

    /// From now on this process finds no server, but `copy_elsewhere` does.
    pub(crate) fn hide_display() {
        std::env::set_var("DISPLAY", format!(":{}", 100_000 + std::process::id()));
    }

    /// Where a server of our own takes the connections of this process.
    pub(crate) fn own_display() -> std::os::unix::net::UnixListener {
        let dir = std::path::Path::new("/tmp/.X11-unix");
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(format!("X{}", own_number()));
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        use_own_display();
        listener
    }

    /// The times of the serving thread, short, so that a test need not wait half a minute. For
    /// the whole process, before the first clipboard.
    ///
    /// 把服务线程的各个时间调短，测试就不用等半分钟。对整个进程有效，要在第一个剪贴板之前调用。
    pub(crate) fn short_times() {
        qrd_connect::set_serve_times_for_tests(qrd_connect::ServeTimes {
            step: Duration::from_millis(300),
            probe: Duration::from_millis(200),
            handle: Duration::from_millis(500),
            give_up: Duration::from_millis(1_500),
        });
    }

    /// Takes connections and never says a word, as a server that hangs.
    pub(crate) fn silent_server() {
        let listener = own_display();
        std::thread::spawn(move || {
            let mut connections = vec![];
            for connection in listener.incoming() {
                connections.push(connection.unwrap());
            }
        });
    }

    /// A server that hangs after the handshake: it answers `InternAtom` — so that a clipboard can
    /// be made — and nothing else. No event ever comes, and no other question is answered, as a
    /// server that has the connection but does not answer. What it returns counts the
    /// connections that were made. `selection_clear`: one `SelectionClear` for CLIPBOARD is sent
    /// right after the handshake, as when another program has taken the clipboard.
    ///
    /// 握手之后挂死的服务器：只回答 `InternAtom`——好让剪贴板建得起来——其余一概不答。它从不发事件，
    /// 也再不回答任何请求，就像拿着连接却不应答的服务器。返回值统计已建立的连接数。
    /// `selection_clear`：握手后立刻发一条 CLIPBOARD 的 `SelectionClear`，如同别的程序抢走了剪贴板。
    pub(crate) fn hung_server(selection_clear: bool) -> Arc<AtomicUsize> {
        let listener = own_display();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                let Ok(mut stream) = connection else { continue };
                count.fetch_add(1, Ordering::SeqCst);
                // Every connection at once: the next one is taken while this one stays open.
                std::thread::spawn(move || hung_connection(&mut stream, selection_clear));
            }
        });
        connections
    }

    /// Answers the handshake of a client. False: it is gone.
    pub(crate) fn accept_client(stream: &mut UnixStream) -> bool {
        // The request that opens every connection: twelve bytes of a header, then the two
        // strings, each padded to a multiple of four. It says "least significant byte first",
        // as this program does on every machine it runs on.
        let mut head = [0u8; 12];
        if stream.read_exact(&mut head).is_err() || head[0] != b'l' {
            return false;
        }
        let string = |at: usize| u16::from_ne_bytes([head[at], head[at + 1]]) as usize;
        let mut rest = vec![0u8; (string(6) + 3) / 4 * 4 + (string(8) + 3) / 4 * 4];
        if stream.read_exact(&mut rest).is_err() {
            return false;
        }
        // The answer: one screen of one depth with no visuals, one format, no vendor. Eight
        // bytes of a header — the length at bytes 6-7 says how much follows — and 88 more.
        let mut reply = Vec::with_capacity(96);
        reply.extend_from_slice(&[1, 0, 11, 0, 0, 0, 22, 0]);
        reply.extend_from_slice(&0u32.to_ne_bytes()); // release number
        reply.extend_from_slice(&0x00c0_0000u32.to_ne_bytes()); // first resource id
        reply.extend_from_slice(&0x001f_ffffu32.to_ne_bytes()); // resource id mask
        reply.extend_from_slice(&0u32.to_ne_bytes()); // motion buffer size
        reply.extend_from_slice(&0u16.to_ne_bytes()); // the vendor is empty
        reply.extend_from_slice(&16384u16.to_ne_bytes()); // longest request
        reply.extend_from_slice(&[1, 1]); // one screen, one format
        reply.extend_from_slice(&[0, 0, 32, 32, 8, 255]); // byte orders, scanline unit and pad, keycodes
        reply.extend_from_slice(&[0; 4]); // unused
        reply.extend_from_slice(&[24, 32, 32, 0, 0, 0, 0, 0]); // the format: depth 24, 32 bits
        reply.extend_from_slice(&0x41u32.to_ne_bytes()); // the root window
        reply.extend_from_slice(&0x20u32.to_ne_bytes()); // its colormap
        reply.extend_from_slice(&u32::MAX.to_ne_bytes()); // the white pixel
        reply.extend_from_slice(&0u32.to_ne_bytes()); // the black pixel
        reply.extend_from_slice(&0u32.to_ne_bytes()); // current input masks
        reply.extend_from_slice(&800u16.to_ne_bytes()); // width in pixels
        reply.extend_from_slice(&600u16.to_ne_bytes()); // height in pixels
        reply.extend_from_slice(&300u16.to_ne_bytes()); // width in millimeters
        reply.extend_from_slice(&200u16.to_ne_bytes()); // height in millimeters
        reply.extend_from_slice(&1u16.to_ne_bytes()); // as few colormaps as possible
        reply.extend_from_slice(&1u16.to_ne_bytes());
        reply.extend_from_slice(&0x21u32.to_ne_bytes()); // the root visual
        reply.extend_from_slice(&[0, 0, 24, 1]); // no backing stores, no save unders, depth 24
        reply.extend_from_slice(&[24, 0, 0, 0, 0, 0, 0, 0]); // the depth: no visuals
        assert_eq!(reply.len(), 96);
        stream.write_all(&reply).is_ok()
    }

    /// One client of the server that hangs: the handshake is answered, then nothing.
    fn hung_connection(stream: &mut UnixStream, selection_clear: bool) {
        if !accept_client(stream) {
            return;
        }
        if selection_clear {
            // A SelectionClear for CLIPBOARD, which is the first atom that was asked for.
            // As when another program has taken the clipboard; the serving thread then asks the
            // server — which answers nothing — whether we own it again.
            let mut event = [0u8; 32];
            event[0] = 29;
            event[12..16].copy_from_slice(&0x1001u32.to_ne_bytes());
            if stream.write_all(&event).is_err() {
                return;
            }
        }
        // What a server does with requests: it counts them, answers InternAtom, and nothing
        // else. The count is the number of the request, which its answer has to carry.
        let (mut seq, mut atoms) = (0u16, 0u32);
        loop {
            let mut head = [0u8; 4];
            if stream.read_exact(&mut head).is_err() {
                return;
            }
            let words = u16::from_ne_bytes([head[2], head[3]]).max(1) as usize;
            let mut rest = vec![0u8; words * 4 - 4];
            if words > 1 && stream.read_exact(&mut rest).is_err() {
                return;
            }
            seq = seq.wrapping_add(1);
            if head[0] == 16 {
                // InternAtom: 32 bytes, the atom where the client looks for it.
                atoms += 1;
                let mut answer = [0u8; 32];
                answer[0] = 1;
                answer[2..4].copy_from_slice(&seq.to_ne_bytes());
                answer[8..12].copy_from_slice(&(0x1000 + atoms).to_ne_bytes());
                if stream.write_all(&answer).is_err() {
                    return;
                }
            }
        }
    }

    impl Drop for XServer {
        fn drop(&mut self) {
            self.process.kill().ok();
            self.process.wait().ok();
        }
    }

    /// Another program copies `text`. When this returns the server knows.
    ///
    /// 让另一个程序复制 `text`。本函数返回时服务端已能感知。
    pub(crate) fn copy_elsewhere(text: &str) {
        let mut xclip = Command::new("xclip")
            .args(["-selection", "clipboard", "-in"])
            .args(["-display", &format!(":{}", own_number())])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("xclip is missing: rebuild the image from release/linux/Dockerfile");
        let mut stdin = xclip.stdin.take().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        drop(stdin);
        assert!(xclip.wait().unwrap().success());
        until("the copy", || paste_elsewhere() == text);
    }

    /// What another program gets.
    fn paste_elsewhere() -> String {
        let out = Command::new("xclip")
            .args(["-selection", "clipboard", "-out"])
            .args(["-display", &format!(":{}", own_number())])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    pub(crate) fn until(what: &str, mut is_done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !is_done() {
            assert!(start.elapsed() < LIMIT, "waited in vain for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn subscribe() -> hbb_common::ResultType<Receiver<CallbackResult>> {
        let (tx, rx) = channel();
        clipboard_listener::subscribe("test".to_owned(), move |r| drop(tx.send(r)))?;
        Ok(rx)
    }

    fn read(ctx: &mut ClipboardContext) -> hbb_common::ResultType<String> {
        let (data, failed) = ctx.get(ClipboardSide::Host, false, Instant::now() + LIMIT)?;
        if let Some(why) = failed {
            hbb_common::bail!(why);
        }
        Ok(data
            .into_iter()
            .find_map(|d| match d {
                ClipboardData::Text(text) => Some(text),
                _ => None,
            })
            .unwrap_or_default())
    }

    /// Reads after each notice until it finds `text`, as the clipboard service does.
    fn notices_until(rx: &Receiver<CallbackResult>, ctx: &mut ClipboardContext, text: &str) {
        loop {
            match rx.recv_timeout(LIMIT) {
                Ok(CallbackResult::Next) if read(ctx).unwrap() == text => return,
                Ok(CallbackResult::Next) => {}
                Ok(CallbackResult::Stop) => panic!("stopped"),
                Ok(CallbackResult::StopWithError(e)) => panic!("stopped: {e}"),
                Err(e) => panic!("no notice of {text:?}: {e}"),
            }
        }
    }

    /// As the clipboard of a peer is written.
    pub(crate) fn write_here(text: &str) {
        let clip = Clipboard {
            format: ClipboardFormat::Text.into(),
            content: text.as_bytes().to_vec().into(),
            ..Default::default()
        };
        let before = crate::clipboard::WRITE_GATE.newest();
        crate::clipboard::update_clipboard(vec![clip], ClipboardSide::Host);
        let gate = &crate::clipboard::WRITE_GATE;
        assert!(gate.wait_written(before + 1, Instant::now() + LIMIT));
    }

    /// The window that owns the clipboard: with arboard, that of the shared connection.
    fn owner() -> u32 {
        let (conn, _) = RustConnection::connect(None).unwrap();
        let clipboard = conn.intern_atom(false, b"CLIPBOARD").unwrap();
        let clipboard = clipboard.reply().unwrap().atom;
        let owner = conn.get_selection_owner(clipboard).unwrap();
        owner.reply().unwrap().owner
    }

    fn wait_for_error(rx: &Receiver<CallbackResult>) {
        loop {
            match rx.recv_timeout(LIMIT) {
                Ok(CallbackResult::StopWithError(_)) => return,
                Ok(CallbackResult::Next) => {}
                Ok(CallbackResult::Stop) => panic!("stopped without an error"),
                Err(e) => panic!("not told that the connection broke: {e}"),
            }
        }
    }

    /// T40: the second copy comes while the first is still being handled.
    #[test]
    fn qrd_copy_during_a_notice_is_reported() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_copy_during_a_notice_is_reported",
            || {
                let _x = XServer::start();
                let (tx, notices) = channel();
                let (gate, at_gate) = channel::<()>();
                let (watch, stopper) = Watch::open().unwrap();
                let thread = std::thread::spawn(move || {
                    watch.run(|| {
                        tx.send(()).unwrap();
                        at_gate.recv().ok();
                    })
                });
                let mut ctx = ClipboardContext::new().unwrap();
                copy_elsewhere("first");
                notices.recv_timeout(LIMIT).unwrap();
                assert_eq!(read(&mut ctx).unwrap(), "first");
                copy_elsewhere("second");
                gate.send(()).unwrap();
                notices.recv_timeout(LIMIT).expect("the second is lost");
                assert_eq!(read(&mut ctx).unwrap(), "second");
                drop(gate);
                drop(stopper);
                thread.join().unwrap().unwrap();
            },
        );
    }

    /// T41: the X server ends and another one comes, with the same number.
    #[test]
    fn qrd_new_x_server_can_be_read_and_written() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_new_x_server_can_be_read_and_written",
            || {
                let mut x = XServer::start();
                let rx = subscribe().unwrap();
                // Three that keep the old connection: with the thread gone, as many as arboard
                // takes for "nobody else has it".
                let mut old: Vec<_> = (0..3).map(|_| ClipboardContext::new().unwrap()).collect();
                copy_elsewhere("old");
                notices_until(&rx, &mut old[0], "old");

                x.stop();
                wait_for_error(&rx);
                // As long as its thread runs, the old one is handed out.
                until("the end of arboard's thread", || {
                    ClipboardContext::new().is_err()
                });
                let _x = XServer::start();
                let rx = subscribe().unwrap();
                let mut new = ClipboardContext::new().unwrap();
                copy_elsewhere("new");
                notices_until(&rx, &mut new, "new");

                // It stays the shared one while the old ones go.
                let write = |ctx: &mut ClipboardContext, text: &str| {
                    ctx.qrd_test_write(text).unwrap();
                    owner()
                };
                let window = write(&mut new, "from the new one");
                assert_ne!(window, 0);
                while let Some(ctx) = old.pop() {
                    drop(ctx);
                    assert_eq!(owner(), window);
                    let mut another = ClipboardContext::new().unwrap();
                    let left = old.len();
                    assert_eq!(write(&mut another, "x"), window, "{left} old ones left");
                }
                write_here("written here");
                assert_eq!(paste_elsewhere(), "written here");
                assert_eq!(owner(), window);
            },
        );
    }

    /// T41, the context that all writes share: it was made with the old server.
    #[test]
    fn qrd_shared_context_is_renewed() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_shared_context_is_renewed",
            || {
                let mut x = XServer::start();
                write_here("old");
                assert_eq!(paste_elsewhere(), "old");
                x.stop();
                let _x = XServer::start();
                // The old connection may not be known to be broken yet; the next write finds out.
                until("a write", || {
                    write_here("new");
                    paste_elsewhere() == "new"
                });
            },
        );
    }

    /// T42: no X server when it is first wanted.
    #[test]
    fn qrd_listener_without_x_server_does_not_claim_to_run() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_listener_without_x_server_does_not_claim_to_run",
            || {
                use_own_display();
                assert!(subscribe().is_err());
                let _x = XServer::start();
                let rx = subscribe().unwrap();
                let mut ctx = ClipboardContext::new().unwrap();
                copy_elsewhere("later");
                notices_until(&rx, &mut ctx, "later");
            },
        );
    }

    /// T43: told once that the connection broke, and the thread is gone.
    #[test]
    fn qrd_broken_connection_is_told_once() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_broken_connection_is_told_once",
            || {
                let mut x = XServer::start();
                let rx = subscribe().unwrap();
                x.stop();
                wait_for_error(&rx);
                // The sender is dropped with the last word: nothing can come any more.
                assert!(matches!(
                    rx.recv_timeout(LIMIT),
                    Err(RecvTimeoutError::Disconnected)
                ));
                until("the end of the thread", || {
                    let listener = clipboard_listener::CLIPBOARD_LISTENER.lock().unwrap();
                    listener.qrd_thread_finished()
                });
            },
        );
    }

    /// How the program answers that a test makes the owner of the clipboard.
    #[derive(Clone, Copy)]
    pub(crate) enum Answers {
        /// In pieces, with this pause before each.
        Pieces(Duration),
        /// At once, with HTML that nobody can read.
        BadHtml,
        /// Not at all, but at once after this time.
        Late(Duration),
        /// Not at all.
        Never,
    }

    /// Another program copies `text` as UTF8_STRING, and answers as told. For the life of the
    /// process. It takes the clipboard `times` times, and
    /// answers after that: the first read lasts until then.
    pub(crate) fn own_elsewhere(times: usize, text: &'static str, answers: Answers) {
        use x11rb::{
            protocol::xproto::{
                AtomEnum, ChangeWindowAttributesAux, CreateWindowAux, EventMask, PropMode,
                Property, SelectionNotifyEvent, WindowClass, SELECTION_NOTIFY_EVENT,
            },
            wrapper::ConnectionExt as _,
        };
        let (conn, _) = RustConnection::connect(None).unwrap();
        let atom = |name: &str| {
            let cookie = conn.intern_atom(false, name.as_bytes()).unwrap();
            cookie.reply().unwrap().atom
        };
        let (clipboard, targets) = (atom("CLIPBOARD"), atom("TARGETS"));
        let (utf8, incr) = (atom("UTF8_STRING"), atom("INCR"));
        let html = atom("text/html");
        let window = conn.generate_id().unwrap();
        let root = conn.setup().roots[0].root;
        let class = WindowClass::INPUT_OUTPUT;
        conn.create_window(
            0,
            window,
            root,
            0,
            0,
            1,
            1,
            0,
            class,
            0,
            &CreateWindowAux::new(),
        )
        .unwrap();
        for _ in 0..times {
            conn.set_selection_owner(window, clipboard, 0u32).unwrap();
            conn.sync().unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::spawn(move || {
            let taken = Instant::now();
            let mut pieces = Vec::new().into_iter();
            while let Ok(event) = conn.wait_for_event() {
                let answers = match answers {
                    Answers::Late(until) if taken.elapsed() < until => Answers::Never,
                    Answers::Late(_) => Answers::Pieces(Duration::ZERO),
                    answers => answers,
                };
                let has_html = matches!(answers, Answers::BadHtml);
                let answers = match answers {
                    Answers::BadHtml => Answers::Pieces(Duration::ZERO),
                    answers => answers,
                };
                match (event, answers) {
                    (Event::SelectionRequest(r), Answers::Pieces(_)) => {
                        let mut property = r.property;
                        if r.target == targets {
                            let has = [targets, utf8, html];
                            let has = if has_html { &has[..] } else { &has[..2] };
                            conn.change_property32(
                                PropMode::REPLACE,
                                r.requestor,
                                property,
                                AtomEnum::ATOM,
                                has,
                            )
                            .unwrap();
                        } else if r.target == html && has_html {
                            let mode = PropMode::REPLACE;
                            conn.change_property8(mode, r.requestor, property, html, b"<b>\xff")
                                .unwrap();
                        } else if r.target == utf8 {
                            pieces = text.as_bytes().chunks(4).collect::<Vec<_>>().into_iter();
                            let events = ChangeWindowAttributesAux::new()
                                .event_mask(EventMask::PROPERTY_CHANGE);
                            conn.change_window_attributes(r.requestor, &events).unwrap();
                            let size = [text.len() as u32];
                            conn.change_property32(
                                PropMode::REPLACE,
                                r.requestor,
                                property,
                                incr,
                                &size,
                            )
                            .unwrap();
                        } else {
                            property = 0;
                        }
                        let notify = SelectionNotifyEvent {
                            response_type: SELECTION_NOTIFY_EVENT,
                            sequence: 0,
                            time: r.time,
                            requestor: r.requestor,
                            selection: r.selection,
                            target: r.target,
                            property,
                        };
                        conn.send_event(false, r.requestor, EventMask::NO_EVENT, notify)
                            .unwrap();
                    }
                    (Event::PropertyNotify(e), Answers::Pieces(pause))
                        if e.state == Property::DELETE =>
                    {
                        std::thread::sleep(pause);
                        // An empty one is the end.
                        let piece = pieces.next().unwrap_or_default();
                        let mode = PropMode::REPLACE;
                        conn.change_property8(mode, e.window, e.atom, utf8, piece)
                            .unwrap();
                    }
                    _ => {}
                }
                conn.flush().unwrap();
            }
        });
    }

    /// Review N3: asking again does not make it any better, and the text would have to wait.
    #[test]
    fn qrd_a_format_that_cannot_be_read_is_left_out() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_a_format_that_cannot_be_read_is_left_out",
            || {
                let _x = XServer::start();
                let mut ctx = ClipboardContext::new().unwrap();
                own_elsewhere(1, "text", Answers::BadHtml);
                let until = Instant::now() + LIMIT;
                let (data, failed) = ctx.get(ClipboardSide::Host, false, until).unwrap();
                assert_eq!(failed, None, "it would be read again");
                assert!(matches!(&data[..], [ClipboardData::Text(t)] if t == "text"));
            },
        );
    }

    /// The words "failed to convert" are also there when the connection is broken.
    #[test]
    fn qrd_a_broken_connection_is_no_unreadable_format() {
        let error = |description: &str| arboard::Error::Unknown {
            description: description.to_owned(),
        };
        for e in [
            error("failed to convert selection, Broken pipe (os error 32)"),
            error("failed to convert atom name to utf8, invalid utf-8 sequence"),
            error("failed to sync conn, Broken pipe (os error 32)"),
            arboard::Error::ClipboardOccupied,
        ] {
            assert!(!arboard::qrd_is_unreadable(&e), "{e:?} is not tried again");
        }
        for e in [
            error("failed to convert from utf8, invalid utf-8 sequence"),
            error("failed to convert file urls to utf-8, invalid utf-8 sequence"),
            error("failed to decode path, invalid utf-8 sequence"),
            arboard::Error::ConversionFailure,
        ] {
            assert!(arboard::qrd_is_unreadable(&e), "{e:?} is tried again");
        }
    }

    /// Review M1: a busy program takes its time between the pieces.
    #[test]
    fn qrd_text_in_slow_pieces_is_read() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_text_in_slow_pieces_is_read",
            || {
                let _x = XServer::start();
                let text = "one two three four five six seven";
                own_elsewhere(1, text, Answers::Pieces(Duration::from_millis(50)));
                let mut ctx = ClipboardContext::new().unwrap();
                assert_eq!(read(&mut ctx).unwrap(), text);
            },
        );
    }

    /// Review M1: "no answer" is an error, comes soon, and holds up nobody who writes.
    #[test]
    fn qrd_silent_program_is_an_error_and_blocks_no_write() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_silent_program_is_an_error_and_blocks_no_write",
            || {
                let _x = XServer::start();
                own_elsewhere(1, "", Answers::Never);
                let reader = std::thread::spawn(|| {
                    let start = Instant::now();
                    let mut ctx = ClipboardContext::new().unwrap();
                    (read(&mut ctx).map_err(|e| e.to_string()), start.elapsed())
                });
                std::thread::sleep(Duration::from_millis(500));
                let start = Instant::now();
                write_here("from the peer");
                let written = start.elapsed();
                let (read, took) = reader.join().unwrap();
                assert!(written < Duration::from_secs(2), "writing took {written:?}");
                assert!(took < Duration::from_secs(8), "reading took {took:?}");
                let error = read.expect_err("no answer was taken for an empty clipboard");
                assert!(error.contains("does not answer"), "{error}");
            },
        );
    }

    /// Review M3: nobody waits for a server that does not answer, but who asked for it.
    #[test]
    fn qrd_silent_server_is_an_error_and_holds_no_lock() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_silent_server_is_an_error_and_holds_no_lock",
            || {
                silent_server();
                let (tx, done) = channel();
                std::thread::spawn(move || tx.send(subscribe().map(|_| ())));
                std::thread::sleep(Duration::from_millis(500));
                let (tx, unsubscribed) = channel();
                std::thread::spawn(move || {
                    clipboard_listener::unsubscribe("somebody else");
                    tx.send(()).unwrap();
                });
                unsubscribed
                    .recv_timeout(Duration::from_secs(1))
                    .expect("another subscriber waits for the lock");
                let res = done.recv_timeout(LIMIT).expect("subscribing never ends");
                let error = res.unwrap_err().to_string();
                assert!(error.contains("does not answer"), "{error}");
            },
        );
    }

    /// Review S5: whoever is told of a write reads that one, and none before it.
    #[test]
    fn qrd_told_of_a_write_reads_that_write() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_told_of_a_write_reads_that_write",
            || {
                const WRITES: usize = 3_000;
                let _x = XServer::start();
                let mut ctx = ClipboardContext::new().unwrap();
                let (ready, is_ready) = channel();
                let reader = std::thread::spawn(move || {
                    let (conn, _) = RustConnection::connect(None).unwrap();
                    let atom = |name: &[u8]| {
                        let cookie = conn.intern_atom(false, name).unwrap();
                        cookie.reply().unwrap().atom
                    };
                    let (clipboard, utf8) = (atom(b"CLIPBOARD"), atom(b"UTF8_STRING"));
                    let root = conn.setup().roots[0].root;
                    let window = conn.generate_id().unwrap();
                    let class = x11rb::protocol::xproto::WindowClass::INPUT_OUTPUT;
                    let aux = Default::default();
                    conn.create_window(0, window, root, 0, 0, 1, 1, 0, class, 0, &aux)
                        .unwrap();
                    conn.xfixes_query_version(5, 0).unwrap().reply().unwrap();
                    let mask = SelectionEventMask::SET_SELECTION_OWNER;
                    conn.xfixes_select_selection_input(root, clipboard, mask)
                        .unwrap()
                        .check()
                        .unwrap();
                    ready.send(()).unwrap();
                    // How many writes the server has told of when each question was asked.
                    let (mut told, mut asked, mut old) = (0, 0, 0);
                    while told < WRITES {
                        match conn.wait_for_event().unwrap() {
                            Event::XfixesSelectionNotify(_) => {
                                told += 1;
                                if asked == 0 {
                                    asked = told;
                                    conn.convert_selection(window, clipboard, utf8, utf8, 0u32)
                                        .unwrap();
                                    conn.flush().unwrap();
                                }
                            }
                            Event::SelectionNotify(_) => {
                                let value = conn
                                    .get_property(true, window, utf8, utf8, 0, 100)
                                    .unwrap()
                                    .reply()
                                    .unwrap()
                                    .value;
                                let n = String::from_utf8(value).unwrap().parse::<usize>();
                                old += usize::from(n.unwrap_or(0) < asked);
                                asked = 0;
                            }
                            _ => {}
                        }
                    }
                    old
                });
                is_ready.recv_timeout(LIMIT).unwrap();
                for n in 1..=WRITES {
                    ctx.qrd_test_write(&n.to_string()).unwrap();
                }
                assert_eq!(reader.join().unwrap(), 0, "read an earlier write");
            },
        );
    }

    /// A3: dropping the clipboard of a server that hangs does not wait for it. The one context
    /// is as many as arboard takes for "nobody else has it": the global, the serving thread, and
    /// it — so this drop does the handover, the window, and the join.
    ///
    /// A3：挂死服务器上的剪贴板，销毁它不用等服务器。单个 context 正是 arboard 认定"没有别人在用"
    /// 的数目：全局项、服务线程、它本身——所以这次销毁要走交接、销毁窗口、join 的完整流程。
    #[test]
    fn qrd_hung_clipboard_is_dropped_in_a_limited_time() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_hung_clipboard_is_dropped_in_a_limited_time",
            || {
                hung_server(false);
                let held = ClipboardContext::new().unwrap();
                let (done, is_done) = channel::<()>();
                std::thread::spawn(move || {
                    drop(held);
                    done.send(()).unwrap();
                });
                let Ok(()) = is_done.recv_timeout(Duration::from_secs(8)) else {
                    panic!("the drop waits for the server that hangs");
                };
            },
        );
    }

    /// A3: what a first write does while no server answers — building a context, which waits for
    /// the server — holds no lock that another write needs.
    ///
    /// A3：没有服务器应答时的第一次写入——要新建 context、要等服务器——不得占住其他写入需要的锁。
    #[test]
    fn qrd_first_write_without_a_server_holds_no_lock() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_first_write_without_a_server_holds_no_lock",
            || {
                let written = with_the_lock_watched(|| {
                    crate::clipboard::set_text_clipboard_with_owner_sync(
                        "first",
                        ClipboardSide::Host,
                    )
                });
                assert!(
                    written.is_err(),
                    "a server that answers nothing was written to"
                );
            },
        );
    }

    /// The same for the first time that copied files are taken out of the clipboard.
    ///
    /// 第一次把复制的文件从剪贴板里清掉时，也是如此。
    #[cfg(feature = "unix-file-copy-paste")]
    #[test]
    fn qrd_emptying_files_without_a_server_holds_no_lock() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_emptying_files_without_a_server_holds_no_lock",
            || {
                let emptied = with_the_lock_watched(|| {
                    crate::clipboard::try_empty_clipboard_files_sync(ClipboardSide::Host, 0)
                });
                assert!(emptied.is_err(), "there was no server");
            },
        );
    }

    /// Runs `first`, which has to build the shared context, with a server that answers nothing.
    /// That takes a while, and the lock of the context may not be held through it.
    ///
    /// 在服务器什么都不答时运行 `first`，它得新建共用的 context。那要等一阵子，而这期间不得一直占着
    /// context 的锁。
    fn with_the_lock_watched<T>(first: impl FnOnce() -> T) -> T {
        silent_server();
        // How long the lock was held at most.
        let (tx, longest) = channel();
        std::thread::spawn(move || {
            let mut longest = Duration::ZERO;
            let end = Instant::now() + Duration::from_secs(7);
            while Instant::now() < end {
                let began = Instant::now();
                drop(crate::clipboard::CLIPBOARD_CTX.lock().unwrap());
                longest = longest.max(began.elapsed());
                std::thread::sleep(Duration::from_millis(2));
            }
            tx.send(longest).unwrap();
        });
        std::thread::sleep(Duration::from_millis(200));
        let began = Instant::now();
        let res = first();
        let took = began.elapsed();
        assert!(
            took > Duration::from_secs(1),
            "nobody waited for the server: {took:?}"
        );
        let longest = longest.recv_timeout(LIMIT).unwrap();
        assert!(
            longest < Duration::from_secs(1),
            "the lock was held for {longest:?}"
        );
        res
    }

    /// A3: a server that hangs after the handshake is left, and the next clipboard is a new
    /// connection to it.
    ///
    /// A3：握手后挂死的服务器会被离开，下一个剪贴板是对它的新连接。
    #[test]
    fn qrd_hung_server_is_left_for_a_new_connection() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_hung_server_is_left_for_a_new_connection",
            || {
                short_times();
                let connections = hung_server(false);
                let held = ClipboardContext::new().unwrap();
                assert_eq!(connections.load(Ordering::SeqCst), 1);
                // Longer than a server that says nothing is waited for: serving has ended by itself, and the next context needs its own connection.
                std::thread::sleep(Duration::from_millis(3_500));
                let next = match ClipboardContext::new() {
                    Ok(next) => next,
                    Err(e) => panic!("no new clipboard: {e}"),
                };
                // Both stay, on purpose: dropping them would ask the hung server — the very
                // question that serving is no longer there to wait for — and hold up the end of
                // this process. It ends right after the assert anyway.
                //
                // 有意两个都不销毁：销毁要问挂死的服务器——服务线程已不再替它等——会拖住本进程收尾。
                // 反正断言一过进程就结束。
                std::mem::forget((held, next));
                assert_eq!(
                    connections.load(Ordering::SeqCst),
                    2,
                    "the hung connection was handed out again"
                );
            },
        );
    }

    /// A3: a write goes through while the serving thread asks the hung server who owns the
    /// clipboard — the `SelectionClear` handler may hold no lock over that question. Without
    /// this, the write waits for the answer for good: the deadlock of review N1.
    ///
    /// A3：服务线程问挂死的服务器"谁拥有剪贴板"时，本地写入照样完成——`SelectionClear`
    /// 的处理不能带着锁去问。否则这次写入要永远等那个回答：即评审 N1 的死锁。
    #[test]
    fn qrd_write_while_the_owner_is_asked_about_is_not_held_up() {
        alone(
            "qrd_x11_clipboard::qrd_tests::qrd_write_while_the_owner_is_asked_about_is_not_held_up",
            || {
                hung_server(true);
                let mut ctx = ClipboardContext::new().unwrap();
                // The serving thread has the SelectionClear by now and is asking its question,
                // which the server — hanging — never answers.
                std::thread::sleep(Duration::from_millis(500));
                let (done, is_done) = channel::<()>();
                std::thread::spawn(move || {
                    ctx.qrd_test_write("during the question").unwrap();
                    done.send(()).unwrap();
                });
                let Ok(()) = is_done.recv_timeout(Duration::from_secs(5)) else {
                    panic!("the write waits for the server that hangs");
                };
            },
        );
    }
}
