//! The clipboard on an X server that is slow, stops for a while, or stops for good. The server
//! is one of our own that says what it is told to: Xvfb cannot be made to stop in the middle of
//! a request. As in `qrd_x11_clipboard`, each test runs in a process of its own.
//!
//! X 服务器很慢、停一会儿、或者从此不动时的剪贴板。服务器是自己写的，要它怎样就怎样：没法让 Xvfb
//! 停在一个请求的中间。与 `qrd_x11_clipboard` 一样，每个测试在自己的进程里运行。

use crate::{
    clipboard::ClipboardContext,
    qrd_x11_clipboard::qrd_tests::{accept_client, alone, own_display, short_times, until},
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const REQUESTOR: u32 = 0x77;
const PROPERTY: u32 = 0x78;
/// A window of another program.
const SOMEBODY_ELSE: u32 = 0x79;

/// More than the socket takes at once, so that writing it depends on how fast it is read.
fn large_text() -> String {
    "0123456789abcdef".repeat(3 << 16)
}

/// One client: what is written to it, and the number of its last request.
struct Client {
    stream: UnixStream,
    seq: u16,
}

impl Client {
    /// An event or an answer carries the number of the last request.
    fn send(&mut self, mut packet: [u8; 32]) {
        packet[2..4].copy_from_slice(&self.seq.to_ne_bytes());
        self.stream.write_all(&packet).ok();
    }
}

#[derive(Default)]
struct FakeServer {
    /// Neither reads nor answers. Events can still be sent.
    is_frozen: AtomicBool,
    /// The pause after each 64 KB, in milliseconds.
    pause: AtomicUsize,
    clients: Mutex<Vec<Arc<Mutex<Client>>>>,
    /// How many clients have closed their connection.
    closed: AtomicUsize,
    atoms: Mutex<HashMap<Vec<u8>, u32>>,
    /// Client and window that own CLIPBOARD.
    owner: Mutex<Option<(usize, u32)>>,
    /// The content of the property that the clipboard is asked to fill.
    property: Mutex<Vec<u8>>,
    /// For each answer of the clipboard whether it gave the content.
    answers: Mutex<Vec<bool>>,
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn packet(kind: u8, words: &[(usize, u32)]) -> [u8; 32] {
    let mut packet = [0; 32];
    packet[0] = kind;
    for (at, value) in words {
        packet[*at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }
    packet
}

impl FakeServer {
    /// Runs until the process ends.
    fn start() -> Arc<Self> {
        let listener = own_display();
        let server = Arc::new(Self::default());
        let this = server.clone();
        std::thread::spawn(move || {
            for (number, stream) in listener.incoming().enumerate() {
                let (this, stream) = (this.clone(), stream.unwrap());
                std::thread::spawn(move || this.serve(number, stream));
            }
        });
        server
    }

    fn freeze(&self) {
        self.is_frozen.store(true, Ordering::SeqCst);
    }

    fn thaw(&self) {
        self.is_frozen.store(false, Ordering::SeqCst);
    }

    fn wait_thawed(&self) {
        while self.is_frozen.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn atom(&self, name: &[u8]) -> u32 {
        let mut atoms = self.atoms.lock().unwrap();
        let next = 0x1000 + atoms.len() as u32;
        *atoms.entry(name.to_vec()).or_insert(next)
    }

    fn connections(&self) -> usize {
        self.clients.lock().unwrap().len()
    }

    fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }

    /// None: the client is gone.
    fn read(&self, stream: &mut UnixStream, len: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0; len];
        for piece in bytes.chunks_mut(1 << 16) {
            self.wait_thawed();
            stream.read_exact(piece).ok()?;
            if len > 1 << 16 {
                let pause = self.pause.load(Ordering::SeqCst) as u64;
                std::thread::sleep(Duration::from_millis(pause));
            }
        }
        Some(bytes)
    }

    fn serve(&self, number: usize, mut stream: UnixStream) {
        self.wait_thawed();
        if !accept_client(&mut stream) {
            return;
        }
        let client = Client {
            stream: stream.try_clone().unwrap(),
            seq: 0,
        };
        let client = Arc::new(Mutex::new(client));
        self.clients.lock().unwrap().push(client.clone());
        while self.serve_request(number, &mut stream, &client).is_some() {}
        // As a server does: what belongs to a client goes with it.
        let mut owner = self.owner.lock().unwrap();
        if owner.is_some_and(|(of, _)| of == number) {
            *owner = None;
        }
        self.closed.fetch_add(1, Ordering::SeqCst);
    }

    fn serve_request(
        &self,
        number: usize,
        stream: &mut UnixStream,
        client: &Mutex<Client>,
    ) -> Option<()> {
        let head = self.read(stream, 4)?;
        let len = match u16::from_ne_bytes([head[2], head[3]]) {
            // A large one has its length in the next word.
            0 => word(&self.read(stream, 4)?, 0) as usize * 4 - 8,
            words => words as usize * 4 - 4,
        };
        let body = self.read(stream, len)?;
        self.wait_thawed();
        let mut client = client.lock().unwrap();
        client.seq = client.seq.wrapping_add(1);
        match head[0] {
            // InternAtom
            16 => {
                let len = u16::from_ne_bytes([body[0], body[1]]) as usize;
                let atom = self.atom(&body[4..4 + len]);
                client.send(packet(1, &[(8, atom)]));
            }
            // ChangeProperty
            18 => {
                let len = word(&body, 16) as usize * (body[12] / 8) as usize;
                *self.property.lock().unwrap() = body[20..20 + len].to_vec();
            }
            // SetSelectionOwner
            22 => *self.owner.lock().unwrap() = Some((number, word(&body, 0))),
            // GetSelectionOwner
            23 => {
                let owner = self.owner.lock().unwrap().map_or(0, |(_, window)| window);
                client.send(packet(1, &[(8, owner)]));
            }
            // SendEvent: the clipboard has answered
            25 => {
                let answers = &mut self.answers.lock().unwrap();
                answers.push(word(&body, 8 + 20) == PROPERTY);
            }
            // GetInputFocus
            43 => client.send(packet(1, &[])),
            // QueryExtension: only the one for large requests, which is number 133
            98 => {
                let is_known = body[4..].starts_with(b"BIG-REQUESTS");
                let answer = if is_known { [1, 133, 0, 0] } else { [0; 4] };
                client.send(packet(1, &[(8, u32::from_ne_bytes(answer))]));
            }
            133 => client.send(packet(1, &[(8, 4 << 20)])),
            _ => {}
        }
        Some(())
    }

    /// Sends an event to the client that `number` is.
    fn send(&self, number: usize, event: [u8; 32]) {
        let client = self.clients.lock().unwrap()[number].clone();
        client.lock().unwrap().send(event);
    }

    /// Another program pastes from client `number`. Its answer comes in `answers`.
    fn request(&self, number: usize) {
        let words = [
            (12, REQUESTOR),
            (16, self.atom(b"CLIPBOARD")),
            (20, self.atom(b"UTF8_STRING")),
            (24, PROPERTY),
        ];
        self.send(number, packet(30, &words));
    }

    /// None: it was refused.
    fn paste(&self, number: usize) -> Option<String> {
        let before = self.answers.lock().unwrap().len();
        self.request(number);
        let mut answer = None;
        until("the answer to a paste", || {
            answer = self.answers.lock().unwrap().get(before).copied();
            answer.is_some()
        });
        let text = self.property.lock().unwrap().clone();
        answer.unwrap().then(|| String::from_utf8(text).unwrap())
    }

    /// Copies `text` here, and waits until the server knows. Returns the number of the client.
    fn copy(&self, ctx: &mut ClipboardContext, text: &str) -> usize {
        ctx.qrd_test_write(text).unwrap();
        let number = self.connections() - 1;
        until("the copy", || {
            self.owner
                .lock()
                .unwrap()
                .is_some_and(|(of, _)| of == number)
        });
        number
    }
}

fn sleep_until(at: Instant) {
    std::thread::sleep(at.saturating_duration_since(Instant::now()));
}

/// Review of b86, 1: with the times of the real program, a paste comes just before the end of a
/// quiet wait of ten seconds, and the server takes about a second to read the content.
///
/// b86 审查第 1 条：用正式程序的时间。安静等待的十秒快到头时来了一次粘贴，而服务器读完内容约需一秒。
#[test]
fn qrd_large_paste_after_a_long_quiet_arrives() {
    alone(
        "qrd_x11_stall_tests::qrd_large_paste_after_a_long_quiet_arrives",
        || {
            let server = FakeServer::start();
            server.pause.store(20, Ordering::SeqCst);
            let mut ctx = ClipboardContext::new().unwrap();
            let start = Instant::now();
            let text = large_text();
            server.copy(&mut ctx, &text);
            sleep_until(start + Duration::from_millis(9_850));
            assert!(server.paste(0) == Some(text), "not the content");
            assert_eq!((server.connections(), server.closed()), (1, 0));
        },
    );
}

/// The whole of it takes several times as long as the server may take nothing.
///
/// 全部收完的时间，是“服务器什么都不收”所容许时间的好几倍。
#[test]
fn qrd_slow_paste_goes_on_as_long_as_it_moves() {
    alone(
        "qrd_x11_stall_tests::qrd_slow_paste_goes_on_as_long_as_it_moves",
        || {
            short_times();
            let server = FakeServer::start();
            server.pause.store(60, Ordering::SeqCst);
            let mut ctx = ClipboardContext::new().unwrap();
            let text = large_text();
            server.copy(&mut ctx, &text);
            let start = Instant::now();
            assert!(server.paste(0) == Some(text), "not the content");
            let took = start.elapsed();
            assert!(took > Duration::from_millis(1_500), "only {took:?}");
            assert_eq!((server.connections(), server.closed()), (1, 0));
        },
    );
}

/// Review of b86, 2: with the times of the real program, the server stops for three seconds just
/// when it is asked whether it is still there.
///
/// b86 审查第 2 条：用正式程序的时间。恰好在问服务器还在不在的时候，它停了三秒。
#[test]
fn qrd_server_that_stops_for_three_seconds_is_kept() {
    alone(
        "qrd_x11_stall_tests::qrd_server_that_stops_for_three_seconds_is_kept",
        || {
            let server = FakeServer::start();
            let mut ctx = ClipboardContext::new().unwrap();
            let start = Instant::now();
            server.copy(&mut ctx, "kept");
            sleep_until(start + Duration::from_millis(9_500));
            server.freeze();
            sleep_until(start + Duration::from_millis(12_500));
            server.thaw();
            assert_eq!(server.paste(0).as_deref(), Some("kept"));
            server.copy(&mut ctx, "and it goes on");
            assert_eq!(server.paste(0).as_deref(), Some("and it goes on"));
            let _another = ClipboardContext::new().unwrap();
            assert_eq!((server.connections(), server.closed()), (1, 0));
        },
    );
}

/// Review of b86, 2: a server that says nothing for long is left, and the connection is closed
/// although clipboards still hold it. Once it runs again it no longer takes us for the owner, and
/// a new clipboard works. Nothing that still writes to the old connection ends the program.
///
/// b86 审查第 2 条：服务器长时间不说话，就离开它；即使还有剪贴板对象持有那条连接，也把它关掉。服务器恢复后
/// 不再认为剪贴板归我们，新的剪贴板能用。之后再往旧连接上写，也不会让程序结束。
#[test]
fn qrd_server_that_stops_for_good_loses_the_connection() {
    alone(
        "qrd_x11_stall_tests::qrd_server_that_stops_for_good_loses_the_connection",
        || {
            // As in the installed program, whose `main` is not Rust's.
            // SAFETY: nothing else in this process has anything to do with signals.
            unsafe {
                use hbb_common::libc::{signal, SIGPIPE, SIG_DFL};
                signal(SIGPIPE, SIG_DFL);
            }
            short_times();
            let server = FakeServer::start();
            let mut old = ClipboardContext::new().unwrap();
            let another_old = ClipboardContext::new().unwrap();
            server.copy(&mut old, "old");
            server.freeze();
            std::thread::sleep(Duration::from_secs(4));
            server.thaw();
            until("the end of the connection", || server.closed() == 1);
            assert_eq!(*server.owner.lock().unwrap(), None, "still the owner");
            assert!(old.qrd_test_write("nobody would get it").is_err());
            // This one takes the old clipboard down, over the connection that is closed.
            drop(another_old);

            let mut new = ClipboardContext::new().unwrap();
            let number = server.copy(&mut new, "new");
            assert_eq!(number, 1);
            assert_eq!(server.paste(number).as_deref(), Some("new"));
        },
    );
}

/// After half a request nothing else may be written: the connection is over.
///
/// 请求只写出一半之后，不能再写别的：这条连接到此为止。
#[test]
fn qrd_paste_that_stops_halfway_ends_the_connection() {
    alone(
        "qrd_x11_stall_tests::qrd_paste_that_stops_halfway_ends_the_connection",
        || {
            short_times();
            let server = FakeServer::start();
            let mut old = ClipboardContext::new().unwrap();
            server.copy(&mut old, &large_text());
            server.freeze();
            server.request(0);
            // Longer than the server may take nothing.
            std::thread::sleep(Duration::from_millis(1_200));
            assert!(old.qrd_test_write("another").is_err(), "still serving");
            server.thaw();
            until("the end of the connection", || server.closed() == 1);
            assert!(server.answers.lock().unwrap().is_empty());
            let mut new = ClipboardContext::new().unwrap();
            let number = server.copy(&mut new, "new");
            assert_eq!(server.paste(number).as_deref(), Some("new"));
        },
    );
}

/// Another program took the clipboard, and the server does not say in time who owns it now. The
/// content stays until it does.
///
/// 别的程序拿走过剪贴板，而服务器没有及时说现在归谁。在它说清以前，内容一直留着。
#[test]
fn qrd_content_stays_while_the_owner_is_not_known() {
    alone(
        "qrd_x11_stall_tests::qrd_content_stays_while_the_owner_is_not_known",
        || {
            short_times();
            let server = FakeServer::start();
            let mut ctx = ClipboardContext::new().unwrap();
            server.copy(&mut ctx, "ours");
            let clear_while_frozen = || {
                server.freeze();
                let clear = packet(29, &[(12, server.atom(b"CLIPBOARD"))]);
                server.send(0, clear);
                // Longer than the answer may take, shorter than until the server is given up.
                std::thread::sleep(Duration::from_millis(900));
            };
            // It is ours again by now.
            clear_while_frozen();
            server.thaw();
            assert_eq!(server.paste(0).as_deref(), Some("ours"));
            // It is not: once the server says so, the content goes.
            clear_while_frozen();
            *server.owner.lock().unwrap() = Some((usize::MAX, SOMEBODY_ELSE));
            server.thaw();
            until("the end of the content", || server.paste(0).is_none());
            assert_eq!((server.connections(), server.closed()), (1, 0));
        },
    );
}
