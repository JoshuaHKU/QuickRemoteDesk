// QRDESK: not in upstream arboard. See QRDESK.md.
//! Connections to an X11 server that end when a time limit is over. A server may accept a
//! connection and never answer: Xwayland that hangs, or the display of an SSH connection that is
//! gone. x11rb waits for its answer for ever.
//!
//! 到 X11 服务器的连接，时限一到就结束等待。服务器可能接受连接却永不回答：卡住的 Xwayland，
//! 或者 SSH 连接已断的显示。x11rb 会永远等它的回答。

use parking_lot::Mutex;
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
	io,
	net::{TcpStream, ToSocketAddrs},
	os::fd::{AsFd, AsRawFd, BorrowedFd},
	sync::OnceLock,
	time::{Duration, Instant},
};
use x11rb::{
	errors::{ConnectError, DisplayParsingError},
	reexports::x11rb_protocol::{
		parse_display::{parse_display, ConnectAddress},
		xauth::{get_auth, Family},
	},
	rust_connection::{DefaultStream, PollMode, RustConnection, Stream},
	utils::RawFdContainer,
};

/// How long connecting takes at most.
pub const CONNECT_LIMIT: Duration = Duration::from_secs(3);

pub type X11Connection = RustConnection<TimedStream>;

/// The times of the thread that serves a clipboard, see `serve_requests` in `x11.rs`.
///
/// 服务剪贴板的线程所用的各个时间，见 `x11.rs` 的 `serve_requests`。
#[derive(Clone, Copy, Debug)]
pub struct ServeTimes {
	/// One wait for an event, before the server itself is asked whether it is still there.
	/// 一次等事件的时长；过了就直接问服务器本身还在不在。
	pub step: Duration,
	/// How long the server has to answer one such question.
	/// 服务器回答这样一次询问的时限。
	pub probe: Duration,
	/// While an event is handled: for one answer of the server, and for it to take anything at
	/// all of what is written.
	/// 处理一个事件期间：等服务器一次回答、以及等它收走写出内容的任何一部分的时限。
	pub handle: Duration,
	/// Serving ends when nothing has come from the server for this long.
	/// 服务器这么久什么都没来，服务线程就结束。
	pub give_up: Duration,
}

const SERVE_TIMES: ServeTimes = ServeTimes {
	step: Duration::from_secs(10),
	probe: Duration::from_secs(2),
	handle: Duration::from_secs(30),
	give_up: Duration::from_secs(30),
};

static TEST_TIMES: OnceLock<ServeTimes> = OnceLock::new();

/// Only for tests, so that they need not wait that long. Nothing from outside the program, such
/// as the environment, changes these times.
///
/// 只给测试用，免得要等那么久。程序以外的东西（例如环境变量）改不了这些时间。
#[doc(hidden)]
pub fn set_serve_times_for_tests(times: ServeTimes) {
	TEST_TIMES.set(times).expect("set once, before the first clipboard");
}

pub(super) fn serve_times() -> ServeTimes {
	*TEST_TIMES.get().unwrap_or(&SERVE_TIMES)
}

/// Every wait for the server ends at the limit, with `TimedOut`.
///
/// 每次等服务器，到了时限就以 `TimedOut` 结束。
pub struct TimedStream {
	inner: DefaultStream,
	limits: Mutex<Limits>,
}

#[derive(Default)]
struct Limits {
	until: Option<Instant>,
	/// If set, waits to write do not end at `until`, but when the server has taken nothing for
	/// this long.
	/// 设了它，写入的等待不在 `until` 结束，而在服务器连续这么久什么都没收走时结束。
	write_patience: Option<Duration>,
	/// Since when the server takes nothing.
	/// 服务器从什么时候起什么都没收走。
	stuck_since: Option<Instant>,
}

impl TimedStream {
	/// The server may take its time from now on.
	pub fn without_limit(&self) {
		self.limits.lock().until = None;
	}

	/// The limit anew. The serving thread of a clipboard does this before every wait, see
	/// `serve_requests` in `x11.rs`.
	///
	/// A wait to read that runs into the limit does not harm the connection: the next one gets
	/// its own time. A wait to write does: part of a request may have gone out, and the server
	/// would take whatever is written next for the rest of it. So that one also shuts the
	/// connection, see `poll`.
	///
	/// 重新设时限。服务剪贴板的线程每次等待前都这样做，见 `x11.rs` 的 `serve_requests`。
	///
	/// 等着读而超时，不损害连接：下一次等待有自己的时间。等着写而超时则不然：一个请求可能只发出了一部分，
	/// 之后写的内容会被服务器当成它的后半截。所以这时连接同时被关掉，见 `poll`。
	pub fn set_until(&self, until: Instant) {
		self.limits.lock().until = Some(until);
	}

	/// From now on writing has no fixed end: it fails when the server has taken nothing for
	/// `patience`. Large content over a slow connection may take longer than any one limit.
	///
	/// 从此写入没有固定的终点：服务器连续 `patience` 什么都没收走，才算失败。内容大、连接慢时，
	/// 总时间可以超过任何一个固定时限。
	pub fn set_write_patience(&self, patience: Duration) {
		self.limits.lock().write_patience = Some(patience);
	}

	/// Ends the connection for good, also while others still hold it: closing alone would wait
	/// for the last of them. The server then gives up what belongs to the connection — our
	/// window, and with it the clipboard — as soon as it runs again. All waits on it end.
	///
	/// 彻底结束这条连接，即使别处还持有它（只靠关闭描述符，要等最后一个持有者放手）。服务器一恢复运行，
	/// 就会收回属于这条连接的东西：我们的窗口，以及剪贴板的所有权。连接上的等待全部结束。
	pub fn shut(&self) {
		// SAFETY: the descriptor lives as long as `self`.
		unsafe { libc::shutdown(self.inner.as_raw_fd(), libc::SHUT_RDWR) };
	}

	/// Waits up to `left`; what happened, 0 if nothing did.
	///
	/// 最多等 `left`；返回发生了什么，什么都没发生为 0（被信号打断也当作没发生）。
	fn poll_once(&self, events: libc::c_short, left: Duration) -> io::Result<libc::c_short> {
		let mut fd = libc::pollfd { fd: self.inner.as_raw_fd(), events, revents: 0 };
		let left = if left.is_zero() { 0 } else { left.as_millis() as libc::c_int + 1 };
		// SAFETY: one valid pollfd, and its descriptor lives as long as `self`.
		if unsafe { libc::poll(&mut fd, 1, left) } < 0 {
			let error = io::Error::last_os_error();
			if error.kind() != io::ErrorKind::Interrupted {
				return Err(error);
			}
			return Ok(0);
		}
		Ok(fd.revents)
	}

	/// Until it can be written, or there is something to read: the server may be waiting for us
	/// to read. The time runs on while there is only something to read.
	///
	/// 等到可以写，或者有东西可读为止：服务器可能正等着我们读。只有东西可读时，计时不停。
	fn poll_to_write(&self, patience: Duration) -> io::Result<()> {
		let since = *self.limits.lock().stuck_since.get_or_insert_with(Instant::now);
		loop {
			let left = patience.saturating_sub(since.elapsed());
			let got = self.poll_once(libc::POLLIN | libc::POLLOUT, left)?;
			if got & !libc::POLLIN != 0 {
				self.limits.lock().stuck_since = None;
				return Ok(());
			}
			if left.is_zero() {
				self.shut();
				// Not `TimedOut`: this connection is over, and nobody may try again on it.
				// 不报 `TimedOut`：这条连接已经结束，谁也不能在它上面重试。
				return Err(io::Error::new(
					io::ErrorKind::BrokenPipe,
					"the X11 server takes nothing any more",
				));
			}
			if got != 0 {
				return Ok(());
			}
		}
	}

	/// Without SIGPIPE: x11rb sends without `MSG_NOSIGNAL`, and in a program whose `main` is not
	/// Rust's that signal ends the program when the connection is over.
	///
	/// 不产生 SIGPIPE：x11rb 发送时没有 `MSG_NOSIGNAL`；`main` 不是 Rust 的程序里，连接一断，
	/// 这个信号会结束整个程序。
	fn send(&self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
		// SAFETY: all zeros is a valid, empty msghdr.
		let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
		// `IoSlice` is an iovec on Unix, and sending does not change it.
		msg.msg_iov = bufs.as_ptr() as *mut libc::iovec;
		// Not more than the kernel takes at once; the rest is sent by the next call.
		msg.msg_iovlen = bufs.len().min(1024) as _;
		loop {
			// SAFETY: `msg` points to `bufs`, which outlives the call, and the descriptor lives as
			// long as `self`.
			let n =
				unsafe { libc::sendmsg(self.inner.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
			if n >= 0 {
				return Ok(n as usize);
			}
			let error = io::Error::last_os_error();
			if error.kind() != io::ErrorKind::Interrupted {
				return Err(error);
			}
		}
	}
}

impl AsFd for TimedStream {
	fn as_fd(&self) -> BorrowedFd<'_> {
		self.inner.as_fd()
	}
}

impl Stream for TimedStream {
	fn poll(&self, mode: PollMode) -> io::Result<()> {
		let (until, patience) = {
			let limits = self.limits.lock();
			(limits.until, limits.write_patience)
		};
		if let (true, Some(patience)) = (mode.writable(), patience) {
			return self.poll_to_write(patience);
		}
		let Some(until) = until else {
			return self.inner.poll(mode);
		};
		let mut events = 0;
		if mode.readable() {
			events |= libc::POLLIN;
		}
		if mode.writable() {
			events |= libc::POLLOUT;
		}
		loop {
			let left = left(until).map_err(|e| {
				if mode.writable() {
					// See `set_until`.
					self.shut();
				}
				e
			})?;
			if self.poll_once(events, left)? != 0 {
				return Ok(());
			}
		}
	}

	fn read(&self, buf: &mut [u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
		self.inner.read(buf, fds)
	}

	fn write(&self, buf: &[u8], fds: &mut Vec<RawFdContainer>) -> io::Result<usize> {
		if fds.is_empty() {
			return self.send(&[io::IoSlice::new(buf)]);
		}
		self.inner.write(buf, fds)
	}

	fn write_vectored(
		&self,
		bufs: &[io::IoSlice<'_>],
		fds: &mut Vec<RawFdContainer>,
	) -> io::Result<usize> {
		if fds.is_empty() {
			return self.send(bufs);
		}
		self.inner.write_vectored(bufs, fds)
	}
}

fn left(until: Instant) -> io::Result<Duration> {
	let left = until.saturating_duration_since(Instant::now());
	if left.is_zero() {
		return Err(io::Error::new(io::ErrorKind::TimedOut, "the X11 server does not answer"));
	}
	Ok(left)
}

/// As `RustConnection::connect(None)`. The limit stays: [`TimedStream::set_until`] sets it anew.
///
/// 同 `RustConnection::connect(None)`。时限一直保留，由 [`TimedStream::set_until`] 重新设定。
pub fn connect(until: Instant) -> Result<(X11Connection, usize), ConnectError> {
	let display = parse_display(None)?;
	let screen = display.screen.into();
	let mut error = None;
	for address in display.connect_instruction() {
		match open(&address, until) {
			Ok((inner, (family, peer))) => {
				// Without the authorization if there is none, as x11rb does.
				let (name, data) = get_auth(family, &peer, display.display)
					.unwrap_or(None)
					.unwrap_or_default();
				let limits = Limits { until: Some(until), ..Default::default() };
				let stream = TimedStream { inner, limits: Mutex::new(limits) };
				let conn =
					RustConnection::connect_to_stream_with_auth_info(stream, screen, name, data)?;
				return Ok((conn, screen));
			}
			Err(e) => error = Some(e),
		}
	}
	Err(match error {
		Some(e) => ConnectError::IoError(e),
		None => DisplayParsingError::Unknown.into(),
	})
}

fn open(
	address: &ConnectAddress<'_>,
	until: Instant,
) -> io::Result<(DefaultStream, (Family, Vec<u8>))> {
	match address {
		ConnectAddress::Hostname(host, port) => {
			let mut error = io::Error::new(io::ErrorKind::NotFound, "no address");
			for addr in (*host, *port).to_socket_addrs()? {
				match TcpStream::connect_timeout(&addr, left(until)?) {
					Ok(stream) => return DefaultStream::from_tcp_stream(stream),
					Err(e) => error = e,
				}
			}
			Err(error)
		}
		ConnectAddress::Socket(path) => {
			// The abstract name first, as x11rb does.
			#[cfg(any(target_os = "linux", target_os = "android"))]
			if let Ok(stream) = open_unix(&format!("\0{path}"), until) {
				return DefaultStream::from_unix_stream(stream.into());
			}
			DefaultStream::from_unix_stream(open_unix(path, until)?.into())
		}
		_ => Err(io::Error::new(io::ErrorKind::Unsupported, "unknown kind of address")),
	}
}

fn open_unix(path: &str, until: Instant) -> io::Result<Socket> {
	let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
	// A server that hangs does not accept; when its queue is full, connecting waits.
	socket.set_write_timeout(Some(left(until)?))?;
	socket.connect(&SockAddr::unix(path)?)?;
	Ok(socket)
}
