/*
SPDX-License-Identifier: Apache-2.0 OR MIT

Copyright 2022 The Arboard contributors

The project to which this file belongs is licensed under either of
the Apache 2.0 or the MIT license at the licensee's choice. The terms
and conditions of the chosen license apply to this file.
*/

// More info about using the clipboard on X11:
// https://tronche.com/gui/x/icccm/sec-2.html#s-2.6
// https://freedesktop.org/wiki/ClipboardManager/

use std::{
	borrow::Cow,
	cell::RefCell,
	collections::{hash_map::Entry, HashMap},
	sync::{
		atomic::{AtomicBool, AtomicU64, Ordering},
		Arc,
	},
	thread::JoinHandle,
	thread_local,
	time::{Duration, Instant},
	usize, vec,
};

use log::{error, trace, warn};
use parking_lot::{Condvar, Mutex, MutexGuard, RwLock};
use x11rb::{
	connection::Connection,
	protocol::{
		xproto::{
			Atom, AtomEnum, ConnectionExt as _, CreateWindowAux, EventMask, PropMode, Property,
			PropertyNotifyEvent, SelectionNotifyEvent, SelectionRequestEvent, Time, WindowClass,
			SELECTION_NOTIFY_EVENT,
		},
		Event,
	},
	wrapper::ConnectionExt as _,
	COPY_DEPTH_FROM_PARENT, COPY_FROM_PARENT, NONE,
};

use super::encode_as_png;
use super::qrd_connect::{self, serve_times, X11Connection, CONNECT_LIMIT};
use super::{into_unknown, LinuxClipboardKind, WaitConfig};
use crate::{common::ScopeGuard, ClipboardData, ClipboardFormat, Error};
use crate::{ImageData, ImageRgba};

type Result<T, E = Error> = std::result::Result<T, E>;

static CLIPBOARD: Mutex<Option<GlobalClipboard>> = parking_lot::const_mutex(None);

x11rb::atom_manager! {
	pub Atoms: AtomCookies {
		CLIPBOARD,
		PRIMARY,
		SECONDARY,

		CLIPBOARD_MANAGER,
		SAVE_TARGETS,
		TARGETS,
		ATOM,
		INCR,

		UTF8_STRING,
		UTF8_MIME_0: b"text/plain;charset=utf-8",
		UTF8_MIME_1: b"text/plain;charset=UTF-8",
		// Text in ISO Latin-1 encoding
		// See: https://tronche.com/gui/x/icccm/sec-2.html#s-2.6.2
		STRING,
		// Text in unknown encoding
		// See: https://tronche.com/gui/x/icccm/sec-2.html#s-2.6.2
		TEXT,
		TEXT_MIME_UNKNOWN: b"text/plain",

		RTF: b"text/rtf",
		HTML: b"text/html",

		PNG_MIME: b"image/png",

		SVG_MIME: b"image/svg+xml",

		// Works on KDE Plasma
		URL_LIST: b"text/uri-list",

		// These are some special formats that are used by some file managers
		// Works on GNOME
		X_SPECIAL_GNOME_COPIED_FILES: b"x-special/gnome-copied-files",
		X_SPECIAL_NAUTILUS_CLIPBOARD: b"x-special/nautilus-clipboard",

		// This is just some random name for the property on our window, into which
		// the clipboard owner writes the data we requested.
		ARBOARD_CLIPBOARD,
	}
}

thread_local! {
	static ATOM_NAME_CACHE: RefCell<HashMap<Atom, &'static str>> = Default::default();
}

// Some clipboard items, like images, may take a very long time to produce a
// `SelectionNotify`. Multiple seconds long.
const LONG_TIMEOUT_DUR: Duration = Duration::from_millis(4000);
// QRDESK: upstream waits 10 ms for each segment, and calls what comes later "not available".
const SHORT_TIMEOUT_DUR: Duration = Duration::from_millis(2000);
// QRDESK: for one read, where the caller has not set a limit for all formats.
const READ_LIMIT: Duration = Duration::from_secs(10);
const NO_ANSWER: &str = "the program that owns the clipboard does not answer";
const STOPPED: &str = "the program that owns the clipboard stopped in the middle of its answer";
// QRDESK: how long the teardown of a clipboard waits at most before it goes on alone, see
// `Clipboard::drop`.
//
// QRDESK：剪贴板关停最多等这么久，之后不再等、自行继续，见 `Clipboard::drop`。
const TEARDOWN_LIMIT: Duration = Duration::from_secs(3);
// QRDESK: so many questions in a row without an answer before serving ends, however long it took:
// after a time in which this program did not run, the clock alone says nothing about the server.
//
// QRDESK：至少连续这么多次问而不答，服务线程才结束，不管过了多久：本程序自己停顿过一段时间之后，
// 光看时钟说明不了服务器的情况。
const MIN_MISSES: u32 = 3;

/// QRDESK: whether the X11 server was asked to answer before its limit was over, and did not.
/// Only this tells a quiet or hung server from a broken connection: the connection stays usable.
///
/// QRDESK：是否要求 X11 服务器在时限内回答而它没有答。只有这种错误说明服务器安静或卡住、
/// 而不是连接断了：连接仍可继续用。
fn qrd_is_timed_out(e: &x11rb::errors::ConnectionError) -> bool {
	matches!(
		e,
		x11rb::errors::ConnectionError::IoError(e) if e.kind() == std::io::ErrorKind::TimedOut
	)
}

/// QRDESK: for the formats that are read together.
#[derive(Clone, Default)]
struct ReadLimits {
	until: Option<Instant>,
	/// What the owner has. None: not known.
	offered: Option<Vec<Atom>>,
}

#[derive(Debug, PartialEq, Eq)]
enum ManagerHandoverState {
	Idle,
	InProgress,
	Finished,
}

struct GlobalClipboard {
	inner: Arc<Inner>,

	/// Join handle to the thread which serves selection requests.
	server_handle: JoinHandle<()>,
}

struct XContext {
	conn: X11Connection,
	win_id: u32,
}

struct Inner {
	/// The context for the thread which serves clipboard read
	/// requests coming to us.
	server: XContext,
	atoms: Atoms,

	clipboard: Selection,
	primary: Selection,
	secondary: Selection,

	handover_state: Mutex<ManagerHandoverState>,
	handover_cv: Condvar,

	serve_stopped: AtomicBool,
}

impl XContext {
	// QRDESK: upstream has no limit. It stays with the connection.
	fn new(until: Instant) -> Result<Self> {
		// create a new connection to an X11 server
		let (conn, screen_num) =
			qrd_connect::connect(until).map_err(|e| into_unknown("no X11 connection", e))?;
		let screen = conn
			.setup()
			.roots
			.get(screen_num)
			.ok_or(Error::Unknown { description: String::from("no screen found") })?;
		let win_id = conn.generate_id().map_err(|e| into_unknown("failed to gen id", e))?;

		let event_mask =
            // Just in case that some program reports SelectionNotify events
            // with XCB_EVENT_MASK_PROPERTY_CHANGE mask.
            EventMask::PROPERTY_CHANGE |
            // To receive DestroyNotify event and stop the message loop.
            EventMask::STRUCTURE_NOTIFY;
		// create the window
		conn.create_window(
			// copy as much as possible from the parent, because no other specific input is needed
			COPY_DEPTH_FROM_PARENT,
			win_id,
			screen.root,
			0,
			0,
			1,
			1,
			0,
			WindowClass::COPY_FROM_PARENT,
			COPY_FROM_PARENT,
			// don't subscribe to any special events because we are requesting everything we need ourselves
			&CreateWindowAux::new().event_mask(event_mask),
		)
		.map_err(|e| into_unknown("failed to create window", e))?;
		conn.flush().map_err(|e| into_unknown("failed to flush conn", e))?;

		Ok(Self { conn, win_id })
	}
}

#[derive(Default)]
struct Selection {
	data: RwLock<Option<Vec<ClipboardDataX11>>>,
	/// QRDESK: how many writes put content into `data`. `SelectionClear` asks the server with no
	/// lock held and looks here again once it has the write lock: a write that came in between
	/// is not the old content to drop, see `serve_requests`.
	///
	/// QRDESK：写入 `data` 的次数。`SelectionClear` 先在无锁状态下问服务器，拿到写锁后再看这里：
	/// 期间夹进的那次写入不是该清的旧内容，见 `serve_requests`。
	writes: AtomicU64,
	/// Mutex around nothing to use with the below condvar.
	mutex: Mutex<()>,
	/// A condvar that is notified when the contents of this clipboard are changed.
	///
	/// This is associated with `Self::mutex`.
	data_changed: Condvar,
}

impl Selection {
	/// QRDESK: whether `SelectionClear` may drop the content now: we did not become the owner
	/// again, and no write came between `writes_then` — the count from before the server was
	/// asked — and now.
	///
	/// QRDESK：`SelectionClear` 现在能否清掉内容：我们没有重新成为所有者，并且从 `writes_then`
	/// （询问服务器之前读到的计数）到现在没有夹进任何写入。防的是询问期间无锁造成的检查后使用竞态。
	fn qrd_may_clear(&self, writes_then: u64, owner_again: bool) -> bool {
		!owner_again && self.writes.load(Ordering::SeqCst) == writes_then
	}
}

#[derive(Debug, Clone)]
struct ClipboardDataX11 {
	bytes: Vec<u8>,

	/// The atom representing the format in which the data is encoded.
	format: Atom,
}

enum ReadSelNotifyResult {
	GotData(Vec<u8>),
	IncrStarted,
	EventNotRecognized,
}

impl Inner {
	fn new() -> Result<Self> {
		let server = XContext::new(Instant::now() + CONNECT_LIMIT)?;
		let atoms = Atoms::new(&server.conn)
			.map_err(|e| into_unknown("failed to new atoms", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply", e))?;
		// QRDESK: the serving thread sets the limit anew before every wait. Writing ends when the
		// server takes nothing, whichever thread writes. See `serve_requests`.
		//
		// QRDESK：服务线程每次等待前都重新设时限；写入则在服务器什么都不收时结束，不论哪个线程在写。
		// 见 `serve_requests`。
		let times = serve_times();
		server.conn.stream().set_until(Instant::now() + times.step);
		server.conn.stream().set_write_patience(times.handle);

		Ok(Self {
			server,
			atoms,
			clipboard: Selection::default(),
			primary: Selection::default(),
			secondary: Selection::default(),
			handover_state: Mutex::new(ManagerHandoverState::Idle),
			handover_cv: Condvar::new(),
			serve_stopped: AtomicBool::new(false),
		})
	}

	fn write(
		&self,
		data: Vec<ClipboardDataX11>,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		if self.serve_stopped.load(Ordering::Relaxed) {
			return Err(Error::Unknown {
                description: "The clipboard handler thread seems to have stopped. Logging messages may reveal the cause. (See the `log` crate.)".into()
            });
		}

		let server_win = self.server.win_id;

		// QRDESK: the content first, and nobody reads it before we own the clipboard. Upstream did
		// it the other way round: whoever is told of the new owner at once got the old content.
		let kind = selection;
		let selection = self.selection_of(kind);
		let mut data_guard = selection.data.write();
		*data_guard = Some(data);
		// QRDESK: counted, so that a `SelectionClear` that asks the server while this is written
		// does not drop it, see `serve_requests`.
		//
		// QRDESK：计数，好让此刻正在问服务器的 `SelectionClear` 不把它清掉，见 `serve_requests`。
		selection.writes.fetch_add(1, Ordering::SeqCst);

		// ICCCM version 2, section 2.6.1.3 states that we should re-assert ownership whenever data
		// changes.
		self.server
			.conn
			.set_selection_owner(server_win, self.atom_of(kind), Time::CURRENT_TIME)
			.map_err(|_| Error::ClipboardOccupied)?;

		self.server.conn.flush().map_err(|e| into_unknown("failed to flush conn", e))?;

		// `serve_requests` will take care of the rest.

		// Lock the mutex to both ensure that no wakers of `data_changed` can wake us between
		// dropping the `data_guard` and calling `wait[_for]` and that we don't we wake other
		// threads in that position.
		let mut guard = selection.mutex.lock();

		// Notify any existing waiting threads that we have changed the data in the selection.
		// It is important that the mutex is locked to prevent this notification getting lost.
		selection.data_changed.notify_all();

		match wait {
			WaitConfig::None => {}
			WaitConfig::Forever => {
				drop(data_guard);
				selection.data_changed.wait(&mut guard);
			}

			WaitConfig::Until(deadline) => {
				drop(data_guard);
				selection.data_changed.wait_until(&mut guard, deadline);
			}
		}

		Ok(())
	}

	/// `formats` must be a slice of atoms, where each atom represents a target format.
	/// The first format from `formats`, which the clipboard owner supports will be the
	/// format of the return value.
	fn read(
		&self,
		formats: &[Atom],
		selection: LinuxClipboardKind,
		limits: &ReadLimits,
	) -> Result<ClipboardDataX11> {
		// QRDESK: also the question for the owner has a limit, so it goes this way.
		let until = limits.until.unwrap_or_else(|| Instant::now() + READ_LIMIT);
		let reader = XContext::new(until)?;
		// if we are the current owner, we can get the current clipboard ourselves
		if self.owner(&reader, selection)? == self.server.win_id {
			let data = self.selection_of(selection).data.read();
			if let Some(data_list) = &*data {
				for data in data_list {
					for format in formats {
						if *format == data.format {
							return Ok(data.clone());
						}
					}
				}
			}
			return Err(Error::ContentNotAvailable);
		}
		// if let Some(data) = self.data.read().clone() {
		//     return Ok(data)
		// }

		trace!("Trying to get the clipboard data.");
		for format in formats {
			// QRDESK: some programs answer every question with the only thing they have.
			if limits.offered.as_ref().map_or(false, |offered| !offered.contains(format)) {
				continue;
			}
			match self.read_single(&reader, selection, *format, until) {
				Ok(bytes) => {
					return Ok(ClipboardDataX11 { bytes, format: *format });
				}
				Err(Error::ContentNotAvailable) => {
					continue;
				}
				Err(e) => return Err(e),
			}
		}
		Err(Error::ContentNotAvailable)
	}

	/// QRDESK: the formats that the owner has. `Ok(None)`: it does not say, or that is us.
	fn offered(&self, selection: LinuxClipboardKind, until: Instant) -> Result<Option<Vec<Atom>>> {
		let reader = XContext::new(until)?;
		let owner = self.owner(&reader, selection)?;
		if owner == NONE {
			return Ok(Some(vec![]));
		}
		if owner == self.server.win_id {
			return Ok(None);
		}
		match self.read_single(&reader, selection, self.atoms.TARGETS, until) {
			Ok(bytes) => {
				let atoms = bytes.chunks_exact(4);
				let atoms: Vec<Atom> =
					atoms.map(|b| Atom::from_ne_bytes([b[0], b[1], b[2], b[3]])).collect();
				Ok(Some(atoms).filter(|atoms| !atoms.is_empty()))
			}
			Err(Error::ContentNotAvailable) => Ok(None),
			Err(e) => Err(e),
		}
	}

	/// QRDESK: asks over the connection of `reader`, which has a limit.
	fn owner(&self, reader: &XContext, selection: LinuxClipboardKind) -> Result<u32> {
		// The numbers of `atoms` are those of the server that is gone.
		if self.serve_stopped.load(Ordering::Relaxed) {
			return Err(Error::Unknown {
				description: "the X11 connection of this clipboard broke".into(),
			});
		}
		let owner = reader
			.conn
			.get_selection_owner(self.atom_of(selection))
			.map_err(|e| into_unknown("failed to get selection owner", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply the selection owner", e))?;
		Ok(owner.owner)
	}

	/// QRDESK: an answer that does not come, or stops, is an error, and not
	/// `ContentNotAvailable`.
	fn read_single(
		&self,
		reader: &XContext,
		selection: LinuxClipboardKind,
		target_format: Atom,
		until: Instant,
	) -> Result<Vec<u8>> {
		// Delete the property so that we can detect (using property notify)
		// when the selection owner receives our request.
		reader
			.conn
			.delete_property(reader.win_id, self.atoms.ARBOARD_CLIPBOARD)
			.map_err(|e| into_unknown("failed to delete clipboard property", e))?;

		// request to convert the clipboard selection to our data type(s)
		reader
			.conn
			.convert_selection(
				reader.win_id,
				self.atom_of(selection),
				target_format,
				self.atoms.ARBOARD_CLIPBOARD,
				Time::CURRENT_TIME,
			)
			.map_err(|e| into_unknown("failed to convert selection", e))?;
		reader.conn.sync().map_err(|e| into_unknown("failed to sync conn", e))?;

		trace!("Finished `convert_selection`");

		let mut incr_data: Vec<u8> = Vec::new();
		let mut using_incr = false;

		let mut timeout_end = Instant::now() + LONG_TIMEOUT_DUR;

		while Instant::now() < timeout_end.min(until) {
			let event =
				reader.conn.poll_for_event().map_err(|e| into_unknown("failed to poll", e))?;
			let event = match event {
				Some(e) => e,
				None => {
					std::thread::sleep(Duration::from_millis(1));
					continue;
				}
			};
			match event {
				// The first response after requesting a selection.
				Event::SelectionNotify(event) => {
					trace!("Read SelectionNotify");
					let result = self.handle_read_selection_notify(
						reader,
						target_format,
						&mut using_incr,
						&mut incr_data,
						event,
					)?;
					match result {
						ReadSelNotifyResult::GotData(data) => return Ok(data),
						ReadSelNotifyResult::IncrStarted => {
							// This means we received an indication that an the
							// data is going to be sent INCRementally. Let's
							// reset our timeout.
							timeout_end = Instant::now() + SHORT_TIMEOUT_DUR;
						}
						ReadSelNotifyResult::EventNotRecognized => (),
					}
				}
				// If the previous SelectionNotify event specified that the data
				// will be sent in INCR segments, each segment is transferred in
				// a PropertyNotify event.
				Event::PropertyNotify(event) => {
					let result = self.handle_read_property_notify(
						reader,
						target_format,
						using_incr,
						&mut incr_data,
						&mut timeout_end,
						event,
					)?;
					if result {
						return Ok(incr_data);
					}
				}
				_ => log::trace!("An unexpected event arrived while reading the clipboard."),
			}
		}
		let description = if using_incr { STOPPED } else { NO_ANSWER };
		Err(Error::Unknown { description: description.to_owned() })
	}

	fn atom_of(&self, selection: LinuxClipboardKind) -> Atom {
		match selection {
			LinuxClipboardKind::Clipboard => self.atoms.CLIPBOARD,
			LinuxClipboardKind::Primary => self.atoms.PRIMARY,
			LinuxClipboardKind::Secondary => self.atoms.SECONDARY,
		}
	}

	fn selection_of(&self, selection: LinuxClipboardKind) -> &Selection {
		match selection {
			LinuxClipboardKind::Clipboard => &self.clipboard,
			LinuxClipboardKind::Primary => &self.primary,
			LinuxClipboardKind::Secondary => &self.secondary,
		}
	}

	fn kind_of(&self, atom: Atom) -> Option<LinuxClipboardKind> {
		match atom {
			a if a == self.atoms.CLIPBOARD => Some(LinuxClipboardKind::Clipboard),
			a if a == self.atoms.PRIMARY => Some(LinuxClipboardKind::Primary),
			a if a == self.atoms.SECONDARY => Some(LinuxClipboardKind::Secondary),
			_ => None,
		}
	}

	fn is_owner(&self, selection: LinuxClipboardKind) -> Result<bool> {
		let current = self
			.server
			.conn
			.get_selection_owner(self.atom_of(selection))
			.map_err(|e| into_unknown("failed to get selection owner", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply if is owner", e))?
			.owner;

		Ok(current == self.server.win_id)
	}

	fn atom_name(&self, atom: x11rb::protocol::xproto::Atom) -> Result<String> {
		String::from_utf8(
			self.server
				.conn
				.get_atom_name(atom)
				.map_err(|e| into_unknown("failed to get atom name", e))?
				.reply()
				.map_err(|e| into_unknown("failed to reply atom name", e))?
				.name,
		)
		.map_err(|e| into_unknown("failed to convert atom name to utf8", e))
	}
	fn atom_name_dbg(&self, atom: x11rb::protocol::xproto::Atom) -> &'static str {
		ATOM_NAME_CACHE.with(|cache| {
			let mut cache = cache.borrow_mut();
			match cache.entry(atom) {
				Entry::Occupied(entry) => *entry.get(),
				Entry::Vacant(entry) => {
					let s = self
						.atom_name(atom)
						.map(|s| Box::leak(s.into_boxed_str()) as &str)
						.unwrap_or("FAILED-TO-GET-THE-ATOM-NAME");
					entry.insert(s);
					s
				}
			}
		})
	}

	fn handle_read_selection_notify(
		&self,
		reader: &XContext,
		target_format: u32,
		using_incr: &mut bool,
		incr_data: &mut Vec<u8>,
		event: SelectionNotifyEvent,
	) -> Result<ReadSelNotifyResult> {
		// The property being set to NONE means that the `convert_selection`
		// failed.

		// According to: https://tronche.com/gui/x/icccm/sec-2.html#s-2.4
		// the target must be set to the same as what we requested.
		if event.property == NONE || event.target != target_format {
			return Err(Error::ContentNotAvailable);
		}
		if self.kind_of(event.selection).is_none() {
			log::info!("Received a SelectionNotify for a selection other than CLIPBOARD, PRIMARY or SECONDARY. This is unexpected.");
			return Ok(ReadSelNotifyResult::EventNotRecognized);
		}
		if *using_incr {
			log::warn!("Received a SelectionNotify while already expecting INCR segments.");
			return Ok(ReadSelNotifyResult::EventNotRecognized);
		}
		// QRDESK: the list of targets comes as a list of atoms.
		let is_list = target_format == self.atoms.TARGETS;
		let type_ = if is_list { AtomEnum::ANY.into() } else { event.target };
		// request the selection
		let mut reply = reader
			.conn
			.get_property(true, event.requestor, event.property, type_, 0, u32::MAX / 4)
			.map_err(|e| into_unknown("failed to get property", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply getting property", e))?;

		// trace!("Property.type: {:?}", self.atom_name(reply.type_));

		// we found something
		if reply.type_ == target_format || (is_list && reply.type_ == self.atoms.ATOM) {
			Ok(ReadSelNotifyResult::GotData(reply.value))
		} else if reply.type_ == self.atoms.INCR {
			// Note that we call the get_property again because we are
			// indicating that we are ready to receive the data by deleting the
			// property, however deleting only works if the type matches the
			// property type. But the type didn't match in the previous call.
			reply = reader
				.conn
				.get_property(
					true,
					event.requestor,
					event.property,
					self.atoms.INCR,
					0,
					u32::MAX / 4,
				)
				.map_err(|e| into_unknown("failed to get property", e))?
				.reply()
				.map_err(|e| into_unknown("failed to reply getting property", e))?;
			log::trace!("Receiving INCR segments");
			*using_incr = true;
			if reply.value_len == 4 {
				let min_data_len = reply.value32().and_then(|mut vals| vals.next()).unwrap_or(0);
				incr_data.reserve(min_data_len as usize);
			}
			Ok(ReadSelNotifyResult::IncrStarted)
		} else {
			// this should never happen, we have sent a request only for supported types
			Err(Error::Unknown {
				description: String::from("incorrect type received from clipboard"),
			})
		}
	}

	/// Returns Ok(true) when the incr_data is ready
	fn handle_read_property_notify(
		&self,
		reader: &XContext,
		target_format: u32,
		using_incr: bool,
		incr_data: &mut Vec<u8>,
		timeout_end: &mut Instant,
		event: PropertyNotifyEvent,
	) -> Result<bool> {
		if event.atom != self.atoms.ARBOARD_CLIPBOARD || event.state != Property::NEW_VALUE {
			return Ok(false);
		}
		if !using_incr {
			// This must mean the selection owner received our request, and is
			// now preparing the data
			return Ok(false);
		}
		let reply = reader
			.conn
			.get_property(true, event.window, event.atom, target_format, 0, u32::MAX / 4)
			.map_err(|e| into_unknown("failed to get property", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply getting property", e))?;

		// log::trace!("Received segment. value_len {}", reply.value_len,);
		if reply.value_len == 0 {
			// This indicates that all the data has been sent.
			return Ok(true);
		}
		incr_data.extend(reply.value);

		// Let's reset our timeout, since we received a valid chunk.
		*timeout_end = Instant::now() + SHORT_TIMEOUT_DUR;

		// Not yet complete
		Ok(false)
	}

	fn handle_selection_request(&self, event: SelectionRequestEvent) -> Result<()> {
		let selection = match self.kind_of(event.selection) {
			Some(kind) => kind,
			None => {
				warn!("Received a selection request to a selection other than the CLIPBOARD, PRIMARY or SECONDARY. This is unexpected.");
				return Ok(());
			}
		};

		let success;
		// we are asked for a list of supported conversion targets
		if event.target == self.atoms.TARGETS {
			trace!("Handling TARGETS, dst property is {}", self.atom_name_dbg(event.property));
			let mut targets = Vec::with_capacity(10);
			targets.push(self.atoms.TARGETS);
			targets.push(self.atoms.SAVE_TARGETS);
			let data = self.selection_of(selection).data.read();
			if let Some(data_list) = &*data {
				for data in data_list {
					targets.push(data.format);
					if data.format == self.atoms.UTF8_STRING {
						// When we are storing a UTF8 string,
						// add all equivalent formats to the supported targets
						targets.push(self.atoms.UTF8_MIME_0);
						targets.push(self.atoms.UTF8_MIME_1);
					}
				}
			}
			self.server
				.conn
				.change_property32(
					PropMode::REPLACE,
					event.requestor,
					event.property,
					// TODO: change to `AtomEnum::ATOM`
					self.atoms.ATOM,
					&targets,
				)
				.map_err(|e| into_unknown("failed to change property32", e))?;
			self.server.conn.flush().map_err(|e| into_unknown("failed to flush conn", e))?;
			success = true;
		} else {
			trace!("Handling request for (probably) the clipboard contents.");
			let data = self.selection_of(selection).data.read();
			if let Some(data_list) = &*data {
				success = match data_list.iter().find(|d| d.format == event.target) {
					Some(data) => {
						self.server
							.conn
							.change_property8(
								PropMode::REPLACE,
								event.requestor,
								event.property,
								event.target,
								&data.bytes,
							)
							.map_err(|e| into_unknown("failed to change property8", e))?;
						self.server
							.conn
							.flush()
							.map_err(|e| into_unknown("failed to flush conn", e))?;
						true
					}
					None => false,
				};
			} else {
				// This must mean that we lost ownership of the data
				// since the other side requested the selection.
				// Let's respond with the property set to none.
				success = false;
			}
		}
		// on failure we notify the requester of it
		let property = if success { event.property } else { AtomEnum::NONE.into() };
		// tell the requestor that we finished sending data
		self.server
			.conn
			.send_event(
				false,
				event.requestor,
				EventMask::NO_EVENT,
				SelectionNotifyEvent {
					response_type: SELECTION_NOTIFY_EVENT,
					sequence: event.sequence,
					time: event.time,
					requestor: event.requestor,
					selection: event.selection,
					target: event.target,
					property,
				},
			)
			.map_err(|e| into_unknown("failed to send event", e))?;

		self.server.conn.flush().map_err(|e| into_unknown("failed to send flush", e))
	}

	fn ask_clipboard_manager_to_request_our_data(&self) -> Result<()> {
		if self.server.win_id == 0 {
			// This shouldn't really ever happen but let's just check.
			error!("The server's window id was 0. This is unexpected");
			return Ok(());
		}

		if !self.is_owner(LinuxClipboardKind::Clipboard)? {
			// We are not owning the clipboard, nothing to do.
			return Ok(());
		}
		if self.selection_of(LinuxClipboardKind::Clipboard).data.read().is_none() {
			// If we don't have any data, there's nothing to do.
			return Ok(());
		}

		// It's important that we lock the state before sending the request
		// because we don't want the request server thread to lock the state
		// after the request but before we can lock it here.
		let mut handover_state = self.handover_state.lock();

		trace!("Sending the data to the clipboard manager");
		self.server
			.conn
			.convert_selection(
				self.server.win_id,
				self.atoms.CLIPBOARD_MANAGER,
				self.atoms.SAVE_TARGETS,
				self.atoms.ARBOARD_CLIPBOARD,
				Time::CURRENT_TIME,
			)
			.map_err(|e| into_unknown("failed to convert selection", e))?;
		self.server.conn.flush().map_err(|e| into_unknown("failed to flush conn", e))?;

		*handover_state = ManagerHandoverState::InProgress;
		let max_handover_duration = Duration::from_millis(100);

		// Note that we are using a parking_lot condvar here, which doesn't wake up
		// spuriously
		let result = self.handover_cv.wait_for(&mut handover_state, max_handover_duration);

		if *handover_state == ManagerHandoverState::Finished {
			return Ok(());
		}
		if result.timed_out() {
			warn!("Could not hand the clipboard contents over to the clipboard manager. The request timed out.");
			return Ok(());
		}

		Err(Error::Unknown {
			description: "The handover was not finished and the condvar didn't time out, yet the condvar wait ended. This should be unreachable.".into()
		})
	}
}

fn serve_requests(context: Arc<Inner>) -> Result<(), Box<dyn std::error::Error>> {
	fn handover_finished(clip: &Arc<Inner>, mut handover_state: MutexGuard<ManagerHandoverState>) {
		log::trace!("Finishing clipboard manager handover.");
		*handover_state = ManagerHandoverState::Finished;

		// Not sure if unlocking the mutex is necessary here but better safe than sorry.
		drop(handover_state);

		clip.handover_cv.notify_all();
	}

	trace!("Started serve requests thread.");

	let stream = context.server.conn.stream();
	let _guard = ScopeGuard::new(|| {
		context.serve_stopped.store(true, Ordering::Relaxed);
		// QRDESK: whoever holds a `Clipboard` holds the connection, and the server would take us
		// for the owner of the clipboard as long: other programs would ask, and nobody answers.
		//
		// QRDESK：谁持有 `Clipboard`，谁就持有这条连接；那样服务器会一直认为剪贴板归我们，
		// 别的程序来要内容却没有人回答。
		stream.shut();
	});

	let mut written = false;
	let mut notified = false;

	// QRDESK: when the last thing came from the server, and how many questions it has left
	// unanswered since.
	//
	// QRDESK：服务器最后一次有东西来是什么时候，以及此后有多少次询问它没有回答。
	let times = serve_times();
	let mut alive = Instant::now();
	let mut misses = 0;
	// Those for which the server did not say who owns the selection.
	// 服务器还没说清归谁所有的那些 SelectionClear，等它有回答再处理。
	let mut unsure = Vec::new();

	loop {
		// QRDESK: the server is there again. At once, and not when it is quiet: other events may
		// keep coming.
		//
		// QRDESK：服务器又有回应了。马上再问，不等安静下来：别的事件可能一直来。
		let again = if misses == 0 { unsure.pop() } else { None };
		// QRDESK: when nothing came for a while, the server itself is asked, and if it answers it
		// is just quiet. A server may stop for some seconds and go on (a computer under load, a
		// program that grabs the server), so one missing answer means little. When nothing has
		// come for `give_up`, serving ends and shuts the connection: waiting for ever would leave
		// the clipboard dead until the program ends. The next `Clipboard::new` makes a new one.
		//
		// While questions are open nothing is waited for here: what has come was read along with
		// the last question.
		//
		// QRDESK：一段时间没有动静，就问服务器本身；它答了，就只是安静而已。服务器可能停几秒再继续
		//（电脑很忙，或者有程序独占了服务器），所以少一次回答说明不了什么。`give_up` 之内什么都没来过，
		// 服务才结束，并关掉连接：一直等下去，剪贴板到程序结束都不能用。下一次 `Clipboard::new` 会建新的。
		//
		// 有问题还没得到回答时，这里不再等：已经来了的东西，上一次提问时就一起读进来了。
		let wait = if misses == 0 { times.step } else { Duration::ZERO };
		stream.set_until(Instant::now() + wait);
		let event = match again.map_or_else(
			|| context.server.conn.wait_for_event(),
			|event| Ok(Event::SelectionClear(event)),
		) {
			Ok(event) => event,
			Err(e) if qrd_is_timed_out(&e) => {
				stream.set_until(Instant::now() + times.probe);
				let probe = context
					.server
					.conn
					.get_input_focus()
					.map_err(x11rb::errors::ReplyError::from)
					.and_then(|cookie| cookie.reply());
				match probe {
					Ok(_) => {}
					Err(x11rb::errors::ReplyError::ConnectionError(e)) if qrd_is_timed_out(&e) => {
						misses += 1;
						if misses >= MIN_MISSES && alive.elapsed() >= times.give_up {
							warn!("The X11 server does not answer ({e}); the clipboard serving ends.");
							return Err(Box::new(e));
						}
						continue;
					}
					Err(e) => return Err(Box::new(e)),
				}
				misses = 0;
				alive = Instant::now();
				// All quiet, nothing is wrong. 只是安静，没有问题。
				continue;
			}
			Err(e) => return Err(Box::new(into_unknown("failed to wait for event", e))),
		};
		misses = 0;
		alive = Instant::now();
		// QRDESK: handling gets a time of its own, however little was left of the wait: it may
		// have to ask the server. For writing see `TimedStream::set_write_patience`.
		//
		// QRDESK：处理事件有自己的时间，与等待还剩多少无关：处理时可能要问服务器。
		// 写入见 `TimedStream::set_write_patience`。
		stream.set_until(Instant::now() + times.handle);
		match event {
			Event::DestroyNotify(_) => {
				// This window is being destroyed.
				trace!("Clipboard server window is being destroyed x_x");
				return Ok(());
			}
			Event::SelectionClear(event) => {
				// TODO: check if this works
				// Someone else has new content in the clipboard, so it is
				// notifying us that we should delete our data now.
				trace!("Somebody else owns the clipboard now");

				if let Some(kind) = context.kind_of(event.selection) {
					let selection = context.selection_of(kind);
					// QRDESK: the question to the server waits for its answer, and no lock may
					// wait with it: a server that answers nothing would else hold every reader
					// and writer of this selection for good. The count of the writes tells
					// whether one came while the answer was on its way: its content is that of
					// the next `write` then, and may not be dropped, see `write`.
					//
					// QRDESK：向服务器的询问要等它的回答，任何锁都不能陪着等：服务器若什么也不答，
					// 这个 selection 的所有读写都会被永久卡住。写入计数说明询问期间是否夹进了一次
					// 本地写入：那样内容已属于下一次 `write`，不能清掉，见 `write`。
					//
					// The lock while the count is read: a write that has counted itself but not
					// yet told the server would else be taken for an old one.
					//
					// 读计数时要拿一下锁：否则一次写入已经计了数、却还没告诉服务器，会被当成旧的。
					let writes = {
						let _data = selection.data.read();
						selection.writes.load(Ordering::SeqCst)
					};
					let owner_again = match context.is_owner(kind) {
						Ok(owner_again) => owner_again,
						Err(e) => {
							// Not known, so nothing is dropped. Asked again when the server
							// answers; that it did not counts as the first miss.
							//
							// 不知道，就什么也不清。等服务器有回答了再问；这一次没回答，算第一次。
							warn!("Not known who owns the clipboard: {e}");
							unsure.push(event);
							misses = 1;
							continue;
						}
					};
					let mut data_guard = selection.data.write();
					if !selection.qrd_may_clear(writes, owner_again) {
						continue;
					}
					*data_guard = None;

					// It is important that this mutex is locked at the time of calling
					// `notify_all` to prevent notifications getting lost in case the sleeping
					// thread has unlocked its `data_guard` and is just about to sleep.
					// It is also important that the RwLock is kept write-locked for the same
					// reason.
					let _guard = selection.mutex.lock();
					selection.data_changed.notify_all();
				}
			}
			Event::SelectionRequest(event) => {
				trace!(
					"SelectionRequest - selection is: {}, target is {}",
					context.atom_name_dbg(event.selection),
					context.atom_name_dbg(event.target),
				);
				// Someone is requesting the clipboard content from us.
				context
					.handle_selection_request(event)
					.map_err(|e| into_unknown("failed to handle selection request", e))?;
				// QRDESK: writing much may have taken long.
				// QRDESK：写很多内容可能用了很久，这不算服务器无响应。
				alive = Instant::now();

				// if we are in the progress of saving to the clipboard manager
				// make sure we save that we have finished writing
				let handover_state = context.handover_state.lock();
				if *handover_state == ManagerHandoverState::InProgress {
					// Only set written, when the actual contents were written,
					// not just a response to what TARGETS we have.
					if event.target != context.atoms.TARGETS {
						trace!("The contents were written to the clipboard manager.");
						written = true;
						// if we have written and notified, make sure to notify that we are done
						if notified {
							handover_finished(&context, handover_state);
						}
					}
				}
			}
			Event::SelectionNotify(event) => {
				// We've requested the clipboard content and this is the answer.
				// Considering that this thread is not responsible for reading
				// clipboard contents, this must come from the clipboard manager
				// signaling that the data was handed over successfully.
				if event.selection != context.atoms.CLIPBOARD_MANAGER {
					error!("Received a `SelectionNotify` from a selection other than the CLIPBOARD_MANAGER. This is unexpected in this thread.");
					continue;
				}
				let handover_state = context.handover_state.lock();
				if *handover_state == ManagerHandoverState::InProgress {
					// Note that some clipboard managers send a selection notify
					// before even sending a request for the actual contents.
					// (That's why we use the "notified" & "written" flags)
					trace!("The clipboard manager indicated that it's done requesting the contents from us.");
					notified = true;

					// One would think that we could also finish if the property
					// here is set 0, because that indicates failure. However
					// this is not the case; for example on KDE plasma 5.18, we
					// immediately get a SelectionNotify with property set to 0,
					// but following that, we also get a valid SelectionRequest
					// from the clipboard manager.
					if written {
						handover_finished(&context, handover_state);
					}
				}
			}
			_event => {
				// May be useful for debugging but nothing else really.
				// trace!("Received unwanted event: {:?}", event);
			}
		}
	}
}

pub(crate) struct Clipboard {
	inner: Arc<Inner>,
	/// QRDESK: set while `qrd_get_formats` runs.
	limits: ReadLimits,
}

impl Clipboard {
	pub(crate) fn new() -> Result<Self> {
		let mut global_cb = CLIPBOARD.lock();
		if let Some(global_cb) = &*global_cb {
			// QRDESK: its thread ends when the connection breaks, and nothing works on it after
			// that. Upstream hands it out all the same.
			if !global_cb.inner.serve_stopped.load(Ordering::Relaxed) {
				return Ok(Self { inner: Arc::clone(&global_cb.inner), limits: Default::default() });
			}
		}
		*global_cb = None;
		// At this point we know that the clipboard does not exist.
		let ctx = Arc::new(Inner::new()?);
		let join_handle;
		{
			let ctx = Arc::clone(&ctx);
			join_handle = std::thread::spawn(move || {
				if let Err(error) = serve_requests(ctx) {
					error!("Worker thread errored with: {}", error);
				}
			});
		}
		*global_cb = Some(GlobalClipboard { inner: Arc::clone(&ctx), server_handle: join_handle });
		Ok(Self { inner: ctx, limits: Default::default() })
	}

	pub(crate) fn get_text(&self, selection: LinuxClipboardKind) -> Result<String> {
		let formats = [
			self.inner.atoms.UTF8_STRING,
			self.inner.atoms.UTF8_MIME_0,
			self.inner.atoms.UTF8_MIME_1,
			self.inner.atoms.STRING,
			self.inner.atoms.TEXT,
			self.inner.atoms.TEXT_MIME_UNKNOWN,
		];
		let result = self.inner.read(&formats, selection, &self.limits)?;
		if result.format == self.inner.atoms.STRING {
			// ISO Latin-1
			// See: https://stackoverflow.com/questions/28169745/what-are-the-options-to-convert-iso-8859-1-latin-1-to-a-string-utf-8
			Ok(result.bytes.into_iter().map(|c| c as char).collect())
		} else {
			String::from_utf8(result.bytes)
				.map_err(|e| into_unknown("failed to convert from utf8", e))
		}
	}

	pub(crate) fn set_text(
		&self,
		message: Cow<'_, str>,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.text_to_clip_data(message)];
		self.inner.write(data, selection, wait)
	}

	fn text_to_clip_data(&self, text: Cow<'_, str>) -> ClipboardDataX11 {
		ClipboardDataX11 {
			bytes: text.into_owned().into_bytes(),
			format: self.inner.atoms.UTF8_STRING,
		}
	}

	pub(crate) fn get_rtf(&self, selection: LinuxClipboardKind) -> Result<String> {
		let formats = [self.inner.atoms.RTF];
		let result = self.inner.read(&formats, selection, &self.limits)?;
		String::from_utf8(result.bytes).map_err(|e| into_unknown("failed to convert from utf8", e))
	}

	pub(crate) fn set_rtf(
		&self,
		message: Cow<'_, str>,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.rtf_to_clip_data(message)];
		self.inner.write(data, selection, wait)
	}

	fn rtf_to_clip_data(&self, text: Cow<'_, str>) -> ClipboardDataX11 {
		ClipboardDataX11 { bytes: text.into_owned().into_bytes(), format: self.inner.atoms.RTF }
	}

	pub(crate) fn get_html(&self, selection: LinuxClipboardKind) -> Result<String> {
		let formats = [self.inner.atoms.HTML];
		let result = self.inner.read(&formats, selection, &self.limits)?;
		String::from_utf8(result.bytes).map_err(|e| into_unknown("failed to convert from utf8", e))
	}

	pub(crate) fn set_html(
		&self,
		html: Cow<'_, str>,
		alt: Option<Cow<'_, str>>,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let mut data = vec![];
		if let Some(alt_text) = alt {
			data.push(self.text_to_clip_data(alt_text));
		}
		data.push(self.html_to_clip_data(html));
		self.inner.write(data, selection, wait)
	}

	fn html_to_clip_data(&self, html: Cow<'_, str>) -> ClipboardDataX11 {
		ClipboardDataX11 { bytes: html.into_owned().into_bytes(), format: self.inner.atoms.HTML }
	}

	pub(crate) fn get_image(&self, selection: LinuxClipboardKind) -> Result<ImageData<'static>> {
		let formats = [self.inner.atoms.SVG_MIME, self.inner.atoms.PNG_MIME];
		let result = self.inner.read(&formats, selection, &self.limits)?;
		match result.format {
			atom if atom == self.inner.atoms.SVG_MIME => self.get_image_svg(selection),
			atom if atom == self.inner.atoms.PNG_MIME => self.get_image_png(selection),
			_ => Err(Error::ContentNotAvailable),
		}
	}

	pub(crate) fn get_image_rgba(
		&self,
		selection: LinuxClipboardKind,
	) -> Result<ImageData<'static>> {
		let formats = [self.inner.atoms.PNG_MIME];
		let bytes = self.inner.read(&formats, selection, &self.limits)?.bytes;
		let image_data = super::decode_from_png(bytes)?;
		Ok(ImageData::Rgba(image_data))
	}

	pub(crate) fn get_image_png(
		&self,
		selection: LinuxClipboardKind,
	) -> Result<ImageData<'static>> {
		let formats = [self.inner.atoms.PNG_MIME];
		let bytes = self.inner.read(&formats, selection, &self.limits)?.bytes;
		Ok(ImageData::png(bytes.into()))
	}

	pub(crate) fn get_image_svg(
		&self,
		selection: LinuxClipboardKind,
	) -> Result<ImageData<'static>> {
		let formats = [self.inner.atoms.SVG_MIME];
		let bytes = self.inner.read(&formats, selection, &self.limits)?.bytes;
		let svg =
			String::from_utf8(bytes).map_err(|e| into_unknown("failed to convert from utf8", e))?;
		Ok(ImageData::svg(svg))
	}

	pub(crate) fn set_image(
		&self,
		image: ImageData,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		match image {
			ImageData::Rgba(data) => self.set_image_rgba(data, selection, wait),
			ImageData::Png(png) => self.set_image_png(png.to_vec(), selection, wait),
			ImageData::Svg(svg) => self.set_image_svg(svg, selection, wait),
		}
	}

	pub(crate) fn set_image_rgba(
		&self,
		image: ImageRgba,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.rgba_to_clip_data(image)?];
		self.inner.write(data, selection, wait)
	}

	fn rgba_to_clip_data(&self, image: ImageRgba) -> Result<ClipboardDataX11> {
		let encoded = encode_as_png(&image)?;
		Ok(ClipboardDataX11 { bytes: encoded, format: self.inner.atoms.PNG_MIME })
	}

	pub(crate) fn set_image_png(
		&self,
		png: Vec<u8>,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.png_to_clip_data(png)];
		self.inner.write(data, selection, wait)
	}

	fn png_to_clip_data(&self, png: Vec<u8>) -> ClipboardDataX11 {
		ClipboardDataX11 { bytes: png, format: self.inner.atoms.PNG_MIME }
	}

	pub(crate) fn set_image_svg(
		&self,
		svg: String,
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.svg_to_clip_data(svg)];
		self.inner.write(data, selection, wait.clone())
	}

	fn svg_to_clip_data(&self, svg: String) -> ClipboardDataX11 {
		ClipboardDataX11 { bytes: svg.into_bytes(), format: self.inner.atoms.SVG_MIME }
	}

	pub(crate) fn get_file_urls(
		&self,
		selection: LinuxClipboardKind,
	) -> Result<Vec<String>, Error> {
		let formats = [
			self.inner.atoms.URL_LIST,
			self.inner.atoms.X_SPECIAL_GNOME_COPIED_FILES,
			self.inner.atoms.X_SPECIAL_NAUTILUS_CLIPBOARD,
		];
		let result = self.inner.read(&formats, selection, &self.limits)?;
		super::url::parse_plain_uri_list(result.bytes)
	}

	fn file_urls_to_clip_data(&self, urls: &[String]) -> Vec<ClipboardDataX11> {
		let urls: Vec<String> = urls.iter().map(|s| super::url::encode_path_to_uri(s)).collect();
		let urls = urls.join("\n");
		let text_uri_list_data = urls.as_bytes().to_vec();
		let gnome_copied_files_data = ["copy\n".as_bytes(), urls.as_bytes()].concat();
		vec![
			ClipboardDataX11 { bytes: text_uri_list_data, format: self.inner.atoms.URL_LIST },
			ClipboardDataX11 {
				bytes: gnome_copied_files_data.clone(),
				format: self.inner.atoms.X_SPECIAL_GNOME_COPIED_FILES,
			},
			ClipboardDataX11 {
				bytes: gnome_copied_files_data.clone(),
				format: self.inner.atoms.X_SPECIAL_NAUTILUS_CLIPBOARD,
			},
		]
	}

	pub(crate) fn get_special(
		&self,
		format_name: &str,
		selection: LinuxClipboardKind,
	) -> Result<Vec<u8>, Error> {
		let atom = self
			.inner
			.server
			.conn
			.intern_atom(false, format_name.as_bytes())
			.map_err(|e| into_unknown("failed to get atom identifier", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply", e))?
			.atom;
		let formats = [atom];
		self.inner.read(&formats, selection, &self.limits).map(|data| data.bytes)
	}

	pub(crate) fn set_special(
		&self,
		format_name: &str,
		data: &[u8],
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<()> {
		let data = vec![self.special_to_clip_data(format_name, data)?];
		self.inner.write(data, selection, wait)
	}

	fn special_to_clip_data(&self, format_name: &str, data: &[u8]) -> Result<ClipboardDataX11> {
		let atom = self
			.inner
			.server
			.conn
			.intern_atom(false, format_name.as_bytes())
			.map_err(|e| into_unknown("failed to get atom identifier", e))?
			.reply()
			.map_err(|e| into_unknown("failed to reply", e))?
			.atom;
		Ok(ClipboardDataX11 { bytes: data.to_vec(), format: atom })
	}

	/// QRDESK: what could be read until `until`, and what went wrong first, if anything did.
	/// Whoever does not answer for one format is not asked for the others.
	pub(crate) fn qrd_get_formats(
		&mut self,
		formats: &[ClipboardFormat],
		selection: LinuxClipboardKind,
		until: Instant,
	) -> (Vec<ClipboardData>, Option<Error>) {
		let offered = match self.inner.offered(selection, until) {
			Ok(offered) => offered,
			Err(e) => return (vec![], Some(e)),
		};
		self.limits = ReadLimits { until: Some(until), offered };
		let mut data = vec![];
		let mut failed = None;
		for format in formats {
			match self.get_formats(std::slice::from_ref(format), selection) {
				Ok(d) => data.extend(d.into_iter().filter(|d| !matches!(d, ClipboardData::None))),
				Err(e) if super::qrd_is_unreadable(&e) => {
					log::warn!("Clipboard: {format:?} left out: {e}")
				}
				Err(e) => {
					let is_silent = matches!(&e, Error::Unknown { description }
						if description == NO_ANSWER || description == STOPPED);
					failed.get_or_insert(e);
					if is_silent || Instant::now() >= until {
						break;
					}
				}
			}
		}
		self.limits = Default::default();
		(data, failed)
	}

	pub(crate) fn get_formats(
		&self,
		formats: &[ClipboardFormat],
		selection: LinuxClipboardKind,
	) -> Result<Vec<ClipboardData>, Error> {
		let mut results = Vec::new();
		let mut err = None;
		let mut err_count = 0;
		for format in formats {
			match format {
				ClipboardFormat::Text => match self.get_text(selection) {
					Ok(text) => results.push(ClipboardData::Text(text)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting text: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::Rtf => match self.get_rtf(selection) {
					Ok(rtf) => results.push(ClipboardData::Rtf(rtf)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting rtf: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::Html => match self.get_html(selection) {
					Ok(html) => results.push(ClipboardData::Html(html)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting html: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::ImageRgba => match self.get_image_rgba(selection) {
					Ok(image) => results.push(ClipboardData::Image(image)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting image: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::ImagePng => match self.get_image_png(selection) {
					Ok(image) => results.push(ClipboardData::Image(image)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting image: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::ImageSvg => match self.get_image_svg(selection) {
					Ok(image) => results.push(ClipboardData::Image(image)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting image: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::FileUrl => match self.get_file_urls(selection) {
					Ok(urls) => results.push(ClipboardData::FileUrl(urls)),
					Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
					Err(e) => {
						log::debug!("Error while getting file urls: {:?}", e);
						results.push(ClipboardData::None);
						err = Some(e);
						err_count += 1;
					}
				},
				ClipboardFormat::Special(format_name) => {
					match self.get_special(format_name, selection) {
						Ok(data) => {
							results.push(ClipboardData::Special((format_name.to_string(), data)))
						}
						Err(Error::ContentNotAvailable) => results.push(ClipboardData::None),
						Err(e) => {
							log::debug!("Error while getting special: {:?}", e);
							results.push(ClipboardData::None);
							err = Some(e);
							err_count += 1;
						}
					}
				}
			}
		}
		if err_count == formats.len() {
			if let Some(e) = err {
				Err(e)
			} else {
				// unreachable!() because `err_count == formats.len()`
				Ok(results)
			}
		} else {
			Ok(results)
		}
	}

	pub(crate) fn set_formats(
		&self,
		data: &[ClipboardData],
		selection: LinuxClipboardKind,
		wait: WaitConfig,
	) -> Result<(), Error> {
		let mut vec_data_x11 = Vec::new();
		for d in data {
			match d {
				ClipboardData::Text(text) => vec_data_x11.push(self.text_to_clip_data(text.into())),
				ClipboardData::Rtf(rtf) => vec_data_x11.push(self.rtf_to_clip_data(rtf.into())),
				ClipboardData::Html(html) => vec_data_x11.push(self.html_to_clip_data(html.into())),
				ClipboardData::Image(image) => match image {
					ImageData::Rgba(data) => {
						vec_data_x11.push(self.rgba_to_clip_data(data.clone())?)
					}
					ImageData::Png(png) => vec_data_x11.push(self.png_to_clip_data(png.to_vec())),
					ImageData::Svg(svg) => vec_data_x11.push(self.svg_to_clip_data(svg.clone())),
				},
				ClipboardData::FileUrl(urls) => {
					vec_data_x11.extend(self.file_urls_to_clip_data(&urls));
				}
				ClipboardData::Special((format_name, data)) => {
					vec_data_x11.push(self.special_to_clip_data(format_name, data)?)
				}
				_ => {}
			}
		}
		self.inner.write(vec_data_x11, selection, wait)
	}
}

impl Drop for Clipboard {
	fn drop(&mut self) {
		// There are always at least 3 owners:
		// the global, the server thread, and one `Clipboard::inner`
		const MIN_OWNERS: usize = 3;

		// We start with locking the global guard to prevent race
		// conditions below.
		let mut global_cb = CLIPBOARD.lock();
		// QRDESK: the global one may be a newer one, see `new`. Upstream looks at the count only
		// and would take that away, and wait for its thread, when three of the old are left.
		let is_global = match &*global_cb {
			Some(global_cb) => Arc::ptr_eq(&global_cb.inner, &self.inner),
			None => false,
		};
		if !(is_global && Arc::strong_count(&self.inner) == MIN_OWNERS) {
			return;
		}
		// QRDESK: what follows asks the X server and waits for the server thread; on a server
		// that hangs — no end of the connection, but no answer either — both would take for
		// ever, with the lock above held: every clipboard for good. The global entry is taken
		// here, and only here — a later `Drop` of the same inner sees another global or none —
		// and the rest happens in a helper thread: the lock is released at once, and this
		// thread waits only so long. Whoever needs a clipboard next gets a new one, see `new`.
		//
		// QRDESK：接下来要先问 X 服务器、再等服务线程；服务器挂死时——连接不断、也不应答——两件事
		// 都永远完不成，还会一直占着上面这把全局锁：整个剪贴板就此卡死。全局项在这里、且只在这里
		// take 一次——同一 inner 之后的 `Drop` 看到的已是别的全局项或空——其余步骤放进辅助线程：
		// 锁立刻释放，本线程也只等有限的时间。之后谁需要剪贴板就新建，见 `new`。
		let taken = global_cb.take();
		drop(global_cb);
		let inner = Arc::clone(&self.inner);
		let (done, is_done) = std::sync::mpsc::channel::<()>();
		std::thread::spawn(move || {
			qrd_teardown(inner, taken);
			let _ = done.send(());
		});
		if is_done.recv_timeout(TEARDOWN_LIMIT).is_err() {
			warn!(
				"The clipboard teardown did not end within {:?}; it goes on without us.",
				TEARDOWN_LIMIT
			);
		}
	}
}

/// QRDESK: the handover to the clipboard manager, the end of our window, and of the serving
/// thread. Errors only end up in the log: whatever still works should still happen. On a server
/// that hangs this never ends; its caller waits only so long, see [`Clipboard::drop`].
///
/// QRDESK：向剪贴板管理器交接、销毁窗口、等服务线程。错误只进日志：还能做的都照做。服务器挂死时
/// 这里永远结束不了；调用方只等有限的时间，见 [`Clipboard::drop`]。
fn qrd_teardown(inner: Arc<Inner>, global_cb: Option<GlobalClipboard>) {
	if let Err(e) = inner.ask_clipboard_manager_to_request_our_data() {
		error!("Could not hand the clipboard data over to the clipboard manager: {}", e);
	}
	if let Err(e) = inner.server.conn.destroy_window(inner.server.win_id) {
		error!("Failed to destroy the clipboard window. Error: {}", e);
	}
	if let Err(e) = inner.server.conn.flush() {
		error!("Failed to flush the clipboard window. Error: {}", e);
	}
	if let Some(global_cb) = global_cb {
		if let Err(e) = global_cb.server_handle.join() {
			// Let's try extracting the error message
			let message;
			if let Some(msg) = e.downcast_ref::<&'static str>() {
				message = Some((*msg).to_string());
			} else if let Some(msg) = e.downcast_ref::<String>() {
				message = Some(msg.clone());
			} else {
				message = None;
			}
			if let Some(message) = message {
				error!(
					"The clipboard server thread panicked. Panic message: '{}'",
					message,
				);
			} else {
				error!("The clipboard server thread panicked.");
			}
		}
	}
}
