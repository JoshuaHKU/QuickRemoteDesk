//! QRDesk 1.0 b32: in-session path migration.
//!
//! A session's encryption state (`tcp::Encrypt`: key, send and receive
//! counters) is independent of the transport under it. `MigStream` keeps that
//! state itself and moves the session between transport *paths* (TCP or KCP
//! framed connections to the same peer) without a new handshake:
//!
//! * Every path has a reader and a writer task. A path is in **control** mode
//!   (measurement and keep-alive frames only) or in **session** mode (it
//!   carries the encrypted session frames, in order). At any time exactly one
//!   path per direction is in session mode.
//! * Switching a direction from path A to B: the sender writes the 8-byte
//!   marker `QSWO epoch` as its last frame on A and `QSST epoch` as its first
//!   frame on B, then sends everything else on B. The receiver reads A until
//!   `QSWO`, then continues on B after `QSST`. Session frames are therefore
//!   delivered in the order they were encrypted and the counters stay in step.
//!   Markers are 8 bytes; a sealed frame is at least 16, so they cannot be
//!   mistaken for session data (version 2 authenticates them instead, see
//!   below). The controller decides; the controlled side
//!   mirrors each switch.
//! * Control frames (pings, trains, keep-alives, resume frames) never go out
//!   on a path this side sends session frames on: the peer reads that path in
//!   session mode and would try to decrypt them. The writer enforces this, and
//!   a reader in session mode drops frames too short to be sealed.
//! * Resume (the session path died): the last few seconds of sent frames are
//!   kept. Over a path that is still alive, the controller sends
//!   `RESUME(epoch, last received counter)`; the controlled side answers
//!   `RESUME_ACK(epoch, its last received counter)`; each side then sends
//!   `QSST` and replays the frames the other has not seen.
//! * Session-level control messages (path requests and offers, session
//!   round-trip pings) are ordinary sealed frames whose plaintext starts with
//!   a 0 byte, which no protobuf `Message` encoding does.
//! * b39 (version 2): when both ends announce version 2, every control frame
//!   (markers included) carries a MAC keyed from the session key, so a frame
//!   injected into a path (a spoofed UDP segment on a KCP path is enough on a
//!   LAN) is ignored. See "Control-frame authentication" below. With a
//!   version 1 peer nothing changes on the wire.
//!
//! The policy (when to look for a path, which one to take) lives in the
//! client's `qrd_pathfinder`; this module only moves frames.
//!
//! 会话内换路：在不重新握手的情况下，把会话从一条传输路径换到另一条（TCP 或 KCP）。
//! 加密状态（密钥和收发计数）由 `MigStream` 自己保管，与路径无关。
//! * 每条路径要么是控制模式（只测速、保活），要么是会话模式；每个方向同一时刻只有
//!   一条路径承载会话数据。
//! * 换路时，发送方在旧路径末尾写 `QSWO`、新路径开头写 `QSST`；接收方照此衔接，所以
//!   数据帧始终按加密时的顺序送达，两边的计数不会错开。
//! * 会话路径断了：最近几秒发过的帧还留着，双方通过另一条活着的路径告知各自收到哪里，
//!   再补发对方没收到的。
//! * 第 2 版起控制帧带 MAC，注入的伪造帧会被忽略。
//! 何时换、换到哪条，由客户端的 `qrd_pathfinder` 决定，这里只负责搬运数据帧。

use crate::{
    bail,
    bytes::{BufMut, Bytes, BytesMut},
    tcp::{Encrypt, FramedStream},
    ResultType,
};
use futures::{SinkExt, StreamExt};
use std::{
    collections::VecDeque,
    future::Future,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch, Notify};
use zeroize::Zeroizing;

/// Migration protocol version this build speaks (`LoginRequest.qrd_path_v`,
/// `PeerInfo.qrd_path_v`). 1: b32; 2: b39, authenticated control frames.
pub const VERSION: u32 = 2;
/// The first version with authenticated control frames.
pub const AUTH_VERSION: u32 = 2;

/// The version a session runs at, given what the peer announced: the
/// controlled side answers `PeerInfo.qrd_path_v` with this, and both ends
/// pass it to [`MigCtl::set_version`]. A version 1 peer (b32–b38) only checks
/// for a value of at least 1, so answering it with 1 is what it expects.
///
/// 双方取较低的版本。只会说第 1 版的旧端收到 1，正是它期望的值。
pub fn negotiate(peer: u32) -> u32 {
    peer.min(VERSION)
}

/// Session pings sent because the controller heard nothing for a while carry
/// this bit. The controlled side takes one as a sign that the controller does
/// not hear it (see [`MigStream`]'s resume check).
pub const QUIET_PING: u32 = 0x8000_0000;

const M_START: &[u8; 4] = b"QSST";
const M_SWITCH_OUT: &[u8; 4] = b"QSWO";
const MARKER_LEN: usize = 8;

/// Control-mode frame types (first byte).
const C_PING: u8 = b'P';
const C_PONG: u8 = b'O';
const C_TRAIN_REQ: u8 = b'T';
const C_TRAIN: u8 = b'R';
const C_KEEP: u8 = b'K';
const C_RESUME: u8 = b'q';
const C_RESUME_ACK: u8 = b'a';

/// Session-level control (sealed; plaintext `0, kind, payload`).
const S_CTL: u8 = 1;
const S_PING: u8 = 2;
const S_PONG: u8 = 3;

/// Unsent session bytes queued for one path before `send` waits.
const QUEUE_LIMIT: usize = 256 * 1024;
/// Replay buffer: sent frames younger than this (and within RING_BYTES) are
/// kept for a resume.
const RING_AGE: Duration = Duration::from_secs(5);
const RING_BYTES: usize = 16 << 20;
/// Hard cap while a resume is pending (sends keep landing in the buffer).
const RING_BYTES_SUSPENDED: usize = 32 << 20;
/// How long a session waits for a resume before it gives up.
pub const RESUME_TIMEOUT: Duration = Duration::from_secs(10);
/// A path counts as alive if it received something this recently.
pub const ALIVE_WITHIN: Duration = Duration::from_secs(10);
/// Most frames in one train; larger requests are clamped.
pub const TRAIN_MAX_FRAMES: u16 = 128;
/// Largest train frame in bytes; larger requests are clamped.
pub const TRAIN_MAX_SIZE: u16 = 1400;
/// Control bytes (pongs, trains, pings) queued for one path; more are dropped.
const PRIO_LIMIT: usize = 512 * 1024;
/// The shortest sealed frame (the secretbox tag alone).
const MIN_SEALED: usize = sodiumoxide::crypto::secretbox::MACBYTES;

// ---------------------------------------------------------------------------
// Control-frame authentication (b39, version 2)
//
// Version 1 sends control frames in the clear and unauthenticated: a forged
// QSST followed by garbage ends the session, a forged RESUME makes the
// controlled side drop its session path. With version 2 every control frame
// (pings, pongs, trains, keep-alives, resume frames and the QSST / QSWO
// markers) is sent as
//
//     body || nonce (8) || seq (8, big endian) || mac (16)
//
// * mac: BLAKE2b with a 16-byte output, keyed with a subkey of the session
//   key (BLAKE2b-256 keyed with the session key over "qrd-mig-ctl v2"), over
//   `direction || body || nonce || seq`. The direction byte (controller or
//   controlled) keeps a frame from being reflected back to its sender. The
//   body holds the frame kind, and for markers and resume frames the epoch and
//   the counter, so none of them can be altered.
// * nonce: random per path and sending side. A path's reader pins the first
//   nonce it accepts; a nonce already pinned by another path of the session
//   is refused, so a frame captured on one path is not accepted on another.
// * seq: per path and direction, strictly increasing (a path is a reliable,
//   ordered stream), so a frame is not accepted twice on its own path. The
//   session still refuses resume epochs it has seen, as in version 1.
//
// Telling these frames from session data: a path in control mode carries no
// session data, so every frame there must verify and anything else is
// dropped. In session mode the one control frame expected is the peer's QSWO,
// now 40 bytes, which is no longer shorter than a sealed frame. It is
// recognised by its tag, its exact length and a valid mac; a sealed frame
// (random-looking bytes) passes a 128-bit mac with negligible probability, so
// a frame that fails is session data. Frames shorter than a sealed frame are
// dropped as before, and a frame that verifies as any other control frame
// (sent out of turn) is dropped too instead of being decrypted. The writer no
// longer recognises markers by their bytes: they are queued as markers.

const CTL_NONCE: usize = 8;
const CTL_MAC: usize = 16;
/// Bytes an authenticated control frame adds to its body.
const CTL_TRAILER: usize = CTL_NONCE + 8 + CTL_MAC;
/// Session-mode frames longer than this are not checked for a control frame
/// (the largest is a train frame of [`TRAIN_MAX_SIZE`]).
const CTL_CHECK_MAX: usize = 4096;
/// Direction byte in the control-frame MAC (controller -> controlled)...
const DIR_CONTROLLER: u8 = b'C';
/// ...and back, so a frame cannot be reflected to its sender.
const DIR_CONTROLLED: u8 = b'H';

/// BLAKE2b (`generichash`) of `parts` under `key`, `out_len` bytes long.
fn keyed_hash(out_len: usize, key: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
    use sodiumoxide::crypto::generichash::State;
    let mut st = State::new(Some(out_len), Some(key)).ok()?;
    for p in parts {
        st.update(p).ok()?;
    }
    Some(st.finalize().ok()?.as_ref().to_vec())
}

/// The session's control-frame key and the nonces pinned by its paths.
///
/// 本会话控制帧的认证密钥，以及各路径已占用的随机数。
struct AuthState {
    /// None only if the derivation failed (it cannot with these sizes); then
    /// authentication is never turned on. Cleared on drop (doc 46 CC-11).
    key: Option<Zeroizing<Vec<u8>>>,
    controller: bool,
    /// Version 2 negotiated: frames are sealed and must verify.
    on: AtomicBool,
    pinned: Mutex<std::collections::HashSet<[u8; CTL_NONCE]>>,
    /// Every path of the session, those not added to it yet included. See [`Inbound`].
    paths: Mutex<Vec<std::sync::Weak<PathShared>>>,
}

impl AuthState {
    /// Derives the control-frame key from the session key; off until version 2
    /// is negotiated.
    fn new(session_key: &[u8], controller: bool) -> Self {
        Self {
            key: keyed_hash(32, session_key, &[b"qrd-mig-ctl v2"]).map(Zeroizing::new),
            controller,
            on: AtomicBool::new(false),
            pinned: Mutex::new(Default::default()),
            paths: Default::default(),
        }
    }

    /// Whether control frames are sealed (version 2 negotiated).
    fn on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    /// Direction byte of the frames this side sends.
    fn tx_dir(&self) -> u8 {
        if self.controller {
            DIR_CONTROLLER
        } else {
            DIR_CONTROLLED
        }
    }

    /// Direction byte of the frames this side receives.
    fn rx_dir(&self) -> u8 {
        if self.controller {
            DIR_CONTROLLED
        } else {
            DIR_CONTROLLER
        }
    }

    /// MAC over direction, body, path nonce and counter (`None` without a key).
    fn mac(&self, dir: u8, body: &[u8], nonce: &[u8], seq: &[u8]) -> Option<Vec<u8>> {
        keyed_hash(CTL_MAC, self.key.as_ref()?, &[&[dir], body, nonce, seq])
    }

    /// `body | nonce | seq | mac`: a control frame authenticated for this
    /// side's direction (a zero MAC if there is no key, which never verifies).
    ///
    /// 方向字节参与 MAC，帧不能被原样弹回给发送者；没有密钥时写入全零 MAC，
    /// 接收方必定拒绝。
    fn seal(&self, body: &[u8], nonce: &[u8; CTL_NONCE], seq: u64) -> Bytes {
        let seq = seq.to_be_bytes();
        let mut b = BytesMut::with_capacity(body.len() + CTL_TRAILER);
        b.put_slice(body);
        b.put_slice(nonce);
        b.put_slice(&seq);
        match self.mac(self.tx_dir(), body, nonce, &seq) {
            Some(m) => b.put_slice(&m),
            None => b.put_bytes(0, CTL_MAC),
        }
        b.freeze()
    }

    /// Checks a frame from the peer against this path's pin and counter.
    ///
    /// 核对 MAC、本路径绑定的随机数和严格递增的序号：别的路径上截获的帧、
    /// 同一路径上重复的帧都不接受。
    fn verify(&self, rx: &mut RxAuth, b: &[u8]) -> Verified {
        if b.len() <= CTL_TRAILER {
            return Verified::Invalid;
        }
        let body_len = b.len() - CTL_TRAILER;
        let (body, rest) = b.split_at(body_len);
        let (nonce, rest) = rest.split_at(CTL_NONCE);
        let (seq, mac) = rest.split_at(8);
        let Some(want) = self.mac(self.rx_dir(), body, nonce, seq) else {
            return Verified::Invalid;
        };
        if !sodiumoxide::utils::memcmp(&want, mac) {
            return Verified::Invalid;
        }
        let mut n = [0u8; CTL_NONCE];
        n.copy_from_slice(nonce);
        let seq = be_u64(seq);
        if rx.last_seq.is_some_and(|l| seq <= l) {
            return Verified::Stale;
        }
        match rx.pin {
            Some(p) if p != n => return Verified::Stale,
            Some(_) => {}
            None => {
                let fresh = self.pinned.lock().is_ok_and(|mut s| s.insert(n));
                if !fresh {
                    return Verified::Stale;
                }
                rx.pin = Some(n);
            }
        }
        rx.last_seq = Some(seq);
        Verified::Fresh(body_len)
    }
}

/// A path reader's view of the peer's authenticated frames.
#[derive(Default)]
struct RxAuth {
    pin: Option<[u8; CTL_NONCE]>,
    last_seq: Option<u64>,
}

enum Verified {
    /// Genuine and new; the body is the first `n` bytes.
    Fresh(usize),
    /// Genuine but replayed (seen before, or pinned by another path).
    Stale,
    /// Not an authenticated frame from the peer.
    Invalid,
}

/// First bytes a control frame body can start with.
fn ctl_kind(b: u8) -> bool {
    matches!(
        b,
        b'Q' | C_PING | C_PONG | C_TRAIN_REQ | C_TRAIN | C_KEEP | C_RESUME | C_RESUME_ACK
    )
}

/// Spawns paths that share a session's control-frame authentication.
#[derive(Clone, Default)]
pub struct CtlAuth(Option<Arc<AuthState>>);

impl CtlAuth {
    /// [`spawn_path`] for a spare path of this session (control mode).
    pub fn spawn_path(
        &self,
        stream: crate::Stream,
        label: &str,
    ) -> ResultType<(PathHandle, ProbeHandle, tokio::sync::oneshot::Receiver<()>)> {
        let fs = match stream {
            crate::Stream::Tcp(fs) => fs,
            _ => bail!("path migration needs a framed TCP/KCP stream"),
        };
        Ok(spawn_framed(fs, label, false, self.0.clone()))
    }

    /// Whether control frames are authenticated (version 2 negotiated).
    pub fn active(&self) -> bool {
        self.0.as_ref().is_some_and(|a| a.on())
    }
}

// ---------------------------------------------------------------------------
// Paths

#[derive(Debug)]
enum PathIn {
    Frame(BytesMut),
    SwitchOut(u32),
    Start(u32),
    Resume { epoch: u32, last: u64 },
    ResumeAck { epoch: u32, last: u64 },
}

/// A measurement event on a path in control mode.
#[derive(Debug, Clone)]
pub enum ProbeEv {
    Pong {
        seq: u32,
        sent_us: u64,
        at: Instant,
    },
    Train {
        id: u32,
        idx: u16,
        n: u16,
        len: usize,
        at: Instant,
    },
}

struct PathShared {
    id: u32,
    label: String,
    /// 0 control, 1 session (reader side: what the peer sends us here).
    mode: AtomicU8,
    last_rx: Mutex<Instant>,
    /// See [`crate::bytes_codec::BytesCodec::partial_reads`].
    partial_reads: Arc<AtomicU64>,
    /// When the last session frame came, read by the session or not.
    frame_rx: Mutex<Option<Instant>>,
    /// The reader waits for the session to take frames, and so sees nothing new.
    reader_full: AtomicBool,
    closed: AtomicBool,
    /// This side sends session frames on this path (set and cleared by the
    /// writer when it writes QSST / QSWO). Control frames are not sent then.
    sending: AtomicBool,
    queued: AtomicUsize,
    /// Control bytes queued (see [`PRIO_LIMIT`]), and the part of them that
    /// belongs to a train (one train at a time).
    prio_queued: AtomicUsize,
    train_queued: AtomicUsize,
    drained: Notify,
    stop: watch::Sender<bool>,
    created: Instant,
    /// The session's control-frame authentication (None: a path spawned
    /// without a session, as in version 1).
    auth: Option<Arc<AuthState>>,
    /// Our nonce on this path (see the authentication notes).
    nonce: [u8; CTL_NONCE],
}

/// What the session queues for a path's writer, in session order.
enum QItem {
    /// A sealed session frame.
    Data(Bytes),
    /// A QSST / QSWO marker. The writer builds (and, with version 2,
    /// authenticates) it, and knows from this rather than from the bytes that
    /// our session frames start or stop here.
    Mark(&'static [u8; 4], u32),
    /// A control frame that must be written before the marker behind it, see
    /// [`PathHandle::push_ctl_in_order`].
    Ctl(Bytes),
}

impl PathShared {
    /// Version 2 negotiated for this path's session.
    fn auth_on(&self) -> Option<&AuthState> {
        self.auth.as_deref().filter(|a| a.on())
    }

    /// Open and heard from within [`ALIVE_WITHIN`].
    fn alive(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && self
                .last_rx
                .lock()
                .is_ok_and(|t| t.elapsed() < ALIVE_WITHIN)
    }
}

/// The session's end of a path (held by `MigStream`).
pub struct PathHandle {
    shared: Arc<PathShared>,
    q: mpsc::UnboundedSender<QItem>,
    prio: mpsc::UnboundedSender<Bytes>,
    rx: mpsc::Receiver<PathIn>,
    /// The reader has ended and `rx` is drained.
    eof: bool,
}

impl PathHandle {
    /// Process-unique path id.
    pub fn id(&self) -> u32 {
        self.shared.id
    }

    /// Human-readable path name for logs.
    pub fn label(&self) -> &str {
        &self.shared.label
    }

    fn push_data(&self, b: Bytes) -> bool {
        self.shared.queued.fetch_add(b.len(), Ordering::SeqCst);
        self.q.send(QItem::Data(b)).is_ok()
    }

    fn push_mark(&self, tag: &'static [u8; 4], epoch: u32) -> bool {
        self.shared.queued.fetch_add(MARKER_LEN, Ordering::SeqCst);
        self.q.send(QItem::Mark(tag, epoch)).is_ok()
    }

    fn push_prio(&self, b: Bytes) -> bool {
        push_ctl(&self.shared, &self.prio, b)
    }

    /// Queues a control frame behind what the session has queued, for one that has to go out before
    /// the QSST that follows it. As a priority frame it could be overtaken: the writer looks at that
    /// queue first and then at this one, and if both frames came between the two looks, it sent the
    /// QSST and then dropped the control frame.
    ///
    /// 把控制帧排在会话队列里，用于必须先于随后的 QSST 发出的控制帧。走优先队列可能被超过：写任务先看
    /// 优先队列、再看会话队列，两帧恰好在两次查看之间到达时，会先发 QSST，然后把控制帧丢掉。
    fn push_ctl_in_order(&self, b: Bytes) -> bool {
        self.shared.queued.fetch_add(b.len(), Ordering::SeqCst);
        self.q.send(QItem::Ctl(b)).is_ok()
    }
}

impl Drop for PathHandle {
    fn drop(&mut self) {
        let _ = self.shared.stop.send(true);
    }
}

/// The measurement end of a path (held by the path finder).
pub struct ProbeHandle {
    shared: Arc<PathShared>,
    prio: mpsc::UnboundedSender<Bytes>,
    /// Pong and train events measured on this path.
    pub rx: mpsc::UnboundedReceiver<ProbeEv>,
}

impl ProbeHandle {
    /// Process-unique path id.
    pub fn id(&self) -> u32 {
        self.shared.id
    }

    /// Human-readable path name for logs.
    pub fn label(&self) -> &str {
        &self.shared.label
    }

    /// Not closed and received something within [`ALIVE_WITHIN`].
    pub fn alive(&self) -> bool {
        self.shared.alive()
    }

    /// The reader or writer task has ended.
    pub fn closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst)
    }

    /// Time since the path was spawned.
    pub fn age(&self) -> Duration {
        self.shared.created.elapsed()
    }

    /// Whether the peer currently sends session frames on this path.
    pub fn in_session(&self) -> bool {
        self.shared.mode.load(Ordering::SeqCst) == 1
    }

    /// Whether this side sends session frames on this path (no measuring then).
    pub fn sending(&self) -> bool {
        self.shared.sending.load(Ordering::SeqCst)
    }

    /// A ping of `size` bytes on the wire (at least 13, or 45 when
    /// authenticated); the peer echoes `seq` and `sent_us`. False when not
    /// sent (path closed, carries our session frames, or too much queued).
    pub fn ping(&self, seq: u32, sent_us: u64, size: usize) -> bool {
        let body = match self.shared.auth_on() {
            Some(_) => size.saturating_sub(CTL_TRAILER),
            None => size,
        }
        .max(13);
        let mut b = BytesMut::with_capacity(body);
        b.put_u8(C_PING);
        b.put_u32(seq);
        b.put_u64(sent_us);
        while b.len() < body {
            b.put_u8(0);
        }
        push_ctl(&self.shared, &self.prio, b.freeze())
    }

    /// Ask the peer to send a back-to-back train of `n` frames of `size` bytes.
    pub fn train(&self, id: u32, n: u16, size: u16) -> bool {
        let mut b = BytesMut::with_capacity(9);
        b.put_u8(C_TRAIN_REQ);
        b.put_u32(id);
        b.put_u16(n.min(TRAIN_MAX_FRAMES));
        b.put_u16(size.min(TRAIN_MAX_SIZE));
        push_ctl(&self.shared, &self.prio, b.freeze())
    }

    /// Sends a one-byte keep-alive so an idle spare path stays open and alive.
    pub fn keepalive(&self) -> bool {
        push_ctl(&self.shared, &self.prio, Bytes::from_static(&[C_KEEP]))
    }
}

/// Queues a control frame on a path: refused while this side sends session
/// frames there, or when [`PRIO_LIMIT`] bytes are already queued.
///
/// 本端正在这条路径上发会话帧时，拒绝发控制帧：对端会把它当会话数据解密，会话就断了。
fn push_ctl(shared: &PathShared, prio: &mpsc::UnboundedSender<Bytes>, b: Bytes) -> bool {
    if shared.sending.load(Ordering::SeqCst) {
        return false;
    }
    let n = b.len();
    if shared.prio_queued.load(Ordering::SeqCst) + n > PRIO_LIMIT {
        return false;
    }
    let train = b.first() == Some(&C_TRAIN);
    shared.prio_queued.fetch_add(n, Ordering::SeqCst);
    if train {
        shared.train_queued.fetch_add(n, Ordering::SeqCst);
    }
    if prio.send(b).is_err() {
        shared.prio_queued.fetch_sub(n, Ordering::SeqCst);
        if train {
            shared.train_queued.fetch_sub(n, Ordering::SeqCst);
        }
        return false;
    }
    true
}

fn marker(tag: &[u8; 4], epoch: u32) -> Bytes {
    let mut b = BytesMut::with_capacity(MARKER_LEN);
    b.put_slice(tag);
    b.put_u32(epoch);
    b.freeze()
}

/// The epoch of a `tag` marker frame (`QSST` / `QSWO`), if `b` is one.
fn parse_marker(b: &[u8], tag: &[u8; 4]) -> Option<u32> {
    if b.len() == MARKER_LEN && &b[..4] == tag {
        Some(u32::from_be_bytes([b[4], b[5], b[6], b[7]]))
    } else {
        None
    }
}

/// Big-endian u32 from the first 4 bytes (caller checks the length).
fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Big-endian u64 from the first 8 bytes (caller checks the length).
fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// A RESUME / RESUME-ACK frame: kind, epoch and the last session frame
/// counter received.
fn resume_frame(kind: u8, epoch: u32, last: u64) -> Bytes {
    let mut b = BytesMut::with_capacity(13);
    b.put_u8(kind);
    b.put_u32(epoch);
    b.put_u64(last);
    b.freeze()
}

static NEXT_PATH_ID: AtomicU64 = AtomicU64::new(1);

/// Starts the reader and writer tasks of a path. `session` is whether the
/// peer already sends session frames on it (the path the session started
/// on). Returns the session's handle, the measurement handle and a receiver
/// that completes when both tasks have ended (hold a KCP endpoint until then).
/// The path's control frames are never authenticated; a session's spare
/// paths are spawned with [`CtlAuth::spawn_path`].
pub fn spawn_path(
    stream: crate::Stream,
    label: &str,
    session: bool,
) -> ResultType<(PathHandle, ProbeHandle, tokio::sync::oneshot::Receiver<()>)> {
    let fs = match stream {
        crate::Stream::Tcp(fs) => fs,
        _ => bail!("path migration needs a framed TCP/KCP stream"),
    };
    Ok(spawn_framed(fs, label, session, None))
}

/// [`spawn_path`] on the framed stream, with control-frame authentication
/// when `auth` is given: creates the path state and starts its reader and writer.
fn spawn_framed(
    fs: FramedStream,
    label: &str,
    session: bool,
    auth: Option<Arc<AuthState>>,
) -> (PathHandle, ProbeHandle, tokio::sync::oneshot::Receiver<()>) {
    let FramedStream(framed, _addr, _enc, _timeout) = fs;
    let partial_reads = framed.codec().partial_reads();
    let (sink, src) = framed.split();
    let (stop_tx, stop_rx) = watch::channel(false);
    let shared = Arc::new(PathShared {
        id: NEXT_PATH_ID.fetch_add(1, Ordering::SeqCst) as u32,
        label: label.to_owned(),
        mode: AtomicU8::new(if session { 1 } else { 0 }),
        last_rx: Mutex::new(Instant::now()),
        partial_reads,
        frame_rx: Default::default(),
        reader_full: AtomicBool::new(false),
        closed: AtomicBool::new(false),
        sending: AtomicBool::new(session),
        queued: AtomicUsize::new(0),
        prio_queued: AtomicUsize::new(0),
        train_queued: AtomicUsize::new(0),
        drained: Notify::new(),
        stop: stop_tx,
        created: Instant::now(),
        auth,
        nonce: {
            let mut n = [0u8; CTL_NONCE];
            sodiumoxide::randombytes::randombytes_into(&mut n);
            n
        },
    });
    if let Some(mut paths) = shared.auth.as_ref().and_then(|a| a.paths.lock().ok()) {
        paths.retain(|p| p.strong_count() > 0);
        paths.push(Arc::downgrade(&shared));
    }
    let (q_tx, q_rx) = mpsc::unbounded_channel();
    let (prio_tx, prio_rx) = mpsc::unbounded_channel();
    let (in_tx, in_rx) = mpsc::channel(64);
    let (probe_tx, probe_rx) = mpsc::unbounded_channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let w = tokio::spawn(writer(sink, q_rx, prio_rx, shared.clone(), stop_rx.clone()));
    let r = tokio::spawn(reader(
        src,
        in_tx,
        probe_tx,
        prio_tx.clone(),
        shared.clone(),
        stop_rx,
    ));
    tokio::spawn(async move {
        let _ = w.await;
        let _ = r.await;
        let _ = done_tx.send(());
    });
    (
        PathHandle {
            shared: shared.clone(),
            q: q_tx,
            prio: prio_tx.clone(),
            rx: in_rx,
            eof: false,
        },
        ProbeHandle {
            shared,
            prio: prio_tx,
            rx: probe_rx,
        },
        done_rx,
    )
}

type Sink = futures::stream::SplitSink<
    tokio_util::codec::Framed<crate::tcp::DynTcpStream, crate::bytes_codec::BytesCodec>,
    Bytes,
>;
type Src = futures::stream::SplitStream<
    tokio_util::codec::Framed<crate::tcp::DynTcpStream, crate::bytes_codec::BytesCodec>,
>;

/// Path writer: sends priority (control) frames first, then queued session
/// frames and switch markers; seals control frames once authentication is on.
/// Ends on stop or a write error.
///
/// 路径的写任务：控制帧优先，再写排队的会话帧和换路标记。
async fn writer(
    mut sink: Sink,
    mut q: mpsc::UnboundedReceiver<QItem>,
    mut prio: mpsc::UnboundedReceiver<Bytes>,
    shared: Arc<PathShared>,
    mut stop: watch::Receiver<bool>,
) {
    // Counter of the control frames this side sends on the path (version 2).
    let mut seq = 0u64;
    let seal = |seq: &mut u64, body: Bytes| -> Bytes {
        match shared.auth_on() {
            Some(a) => {
                *seq += 1;
                a.seal(&body, &shared.nonce, *seq)
            }
            None => body,
        }
    };
    loop {
        if *stop.borrow() {
            break;
        }
        // `counted`: session-queue bytes to release once written; `mark`:
        // whether our session frames start (QSST) or stop (QSWO) here.
        let (b, counted, mark) = tokio::select! {
            biased;
            _ = stop.changed() => break,
            Some(b) = prio.recv() => {
                shared.prio_queued.fetch_sub(b.len(), Ordering::SeqCst);
                if b.first() == Some(&C_TRAIN) {
                    shared.train_queued.fetch_sub(b.len(), Ordering::SeqCst);
                }
                // The peer reads this path in session mode once our QSST is
                // out: a control frame there would fail its decryption.
                if shared.sending.load(Ordering::SeqCst) {
                    continue;
                }
                (seal(&mut seq, b), None, None)
            }
            Some(item) = q.recv() => match item {
                QItem::Data(b) => {
                    let n = b.len();
                    (b, Some(n), None)
                }
                QItem::Mark(tag, epoch) => (
                    seal(&mut seq, marker(tag, epoch)),
                    Some(MARKER_LEN),
                    Some(tag == M_START),
                ),
                QItem::Ctl(b) => {
                    let n = b.len();
                    (seal(&mut seq, b), Some(n), None)
                }
            },
            else => break,
        };
        let r = tokio::select! {
            r = sink.send(b) => r,
            _ = stop.changed() => break,
        };
        if let Some(n) = counted {
            shared.queued.fetch_sub(n, Ordering::SeqCst);
            shared.drained.notify_waiters();
        }
        if let Err(e) = r {
            crate::log::debug!("qrd_mig: path {} write failed: {}", shared.id, e);
            break;
        }
        if let Some(m) = mark {
            shared.sending.store(m, Ordering::SeqCst);
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
    shared.drained.notify_waiters();
    let _ = shared.stop.send(true);
}

/// Logs dropped frames now and then.
fn note_drop(shared: &PathShared, n: &mut u64, what: &str) {
    *n += 1;
    if *n == 1 || *n % 100 == 0 {
        crate::log::debug!("qrd_mig: path {}: {} {} dropped", shared.id, n, what);
    }
}

/// Path reader: sorts what arrives into session frames, switch markers,
/// control frames (verified once authentication is on) and probe answers;
/// drops what does not belong to the path's mode. Ends on stop, EOF or error.
///
/// 路径的读任务：按模式区分会话帧、换路标记和控制帧，不属于当前模式的一律丢弃，
/// 绝不把控制帧当会话数据去解密。
async fn reader(
    mut src: Src,
    in_tx: mpsc::Sender<PathIn>,
    probe_tx: mpsc::UnboundedSender<ProbeEv>,
    prio_tx: mpsc::UnboundedSender<Bytes>,
    shared: Arc<PathShared>,
    mut stop: watch::Receiver<bool>,
) {
    let mut short_dropped = 0u64;
    let mut ctl_dropped = 0u64;
    let mut rx_auth = RxAuth::default();
    loop {
        if *stop.borrow() {
            break;
        }
        let r = tokio::select! {
            r = src.next() => r,
            _ = stop.changed() => break,
        };
        let b = match r {
            Some(Ok(b)) => b,
            Some(Err(e)) => {
                crate::log::debug!("qrd_mig: path {} read failed: {}", shared.id, e);
                break;
            }
            None => break,
        };
        if let Ok(mut t) = shared.last_rx.lock() {
            *t = Instant::now();
        }
        let auth = shared.auth_on();
        let ev = if shared.mode.load(Ordering::SeqCst) == 1 {
            if b.len() < MIN_SEALED {
                // Too short to be sealed: a control frame the peer sent here
                // out of turn. Decrypting it would end the session. (In
                // version 1 this is also how the 8-byte QSWO is told apart;
                // it is checked first.)
                match parse_marker(&b, M_SWITCH_OUT) {
                    Some(e) if auth.is_none() => {
                        shared.mode.store(0, Ordering::SeqCst);
                        Some(PathIn::SwitchOut(e))
                    }
                    _ => {
                        note_drop(
                            &shared,
                            &mut short_dropped,
                            "short frame(s) in session mode",
                        );
                        None
                    }
                }
            } else if let Some(a) =
                auth.filter(|_| b.len() > CTL_TRAILER && b.len() <= CTL_CHECK_MAX && ctl_kind(b[0]))
            {
                // Version 2: possibly the peer's authenticated QSWO (see the
                // authentication notes); a frame that does not verify is
                // session data.
                match a.verify(&mut rx_auth, &b) {
                    Verified::Fresh(n) => match parse_marker(&b[..n], M_SWITCH_OUT) {
                        Some(e) => {
                            shared.mode.store(0, Ordering::SeqCst);
                            Some(PathIn::SwitchOut(e))
                        }
                        None => {
                            note_drop(
                                &shared,
                                &mut ctl_dropped,
                                "control frame(s) in session mode",
                            );
                            None
                        }
                    },
                    Verified::Stale => {
                        note_drop(&shared, &mut ctl_dropped, "replayed control frame(s)");
                        None
                    }
                    Verified::Invalid => Some(PathIn::Frame(b)),
                }
            } else {
                Some(PathIn::Frame(b))
            }
        } else if let Some(a) = auth {
            // Version 2, control mode: everything here must verify.
            match a.verify(&mut rx_auth, &b) {
                Verified::Fresh(n) => {
                    let body = &b[..n];
                    if let Some(e) = parse_marker(body, M_START) {
                        shared.mode.store(1, Ordering::SeqCst);
                        Some(PathIn::Start(e))
                    } else {
                        control_frame(body, b.len(), &probe_tx, &prio_tx, &shared)
                    }
                }
                Verified::Stale => {
                    note_drop(&shared, &mut ctl_dropped, "replayed control frame(s)");
                    None
                }
                Verified::Invalid => {
                    note_drop(&shared, &mut ctl_dropped, "unauthenticated frame(s)");
                    None
                }
            }
        } else if let Some(e) = parse_marker(&b, M_START) {
            shared.mode.store(1, Ordering::SeqCst);
            Some(PathIn::Start(e))
        } else {
            control_frame(&b, b.len(), &probe_tx, &prio_tx, &shared)
        };
        if let Some(ev) = ev {
            if let (PathIn::Frame(_), Ok(mut t)) = (&ev, shared.frame_rx.lock()) {
                *t = Some(Instant::now());
            }
            shared
                .reader_full
                .store(in_tx.capacity() == 0, Ordering::Relaxed);
            let sent = tokio::select! {
                r = in_tx.send(ev) => r.is_ok(),
                _ = stop.changed() => false,
            };
            shared.reader_full.store(false, Ordering::Relaxed);
            if !sent {
                break;
            }
        }
    }
    shared.closed.store(true, Ordering::SeqCst);
    shared.drained.notify_waiters();
    let _ = shared.stop.send(true);
}

/// Handles a control frame body; `wire_len` is the frame's length on the
/// wire (what a train frame measures).
fn control_frame(
    b: &[u8],
    wire_len: usize,
    probe_tx: &mpsc::UnboundedSender<ProbeEv>,
    prio_tx: &mpsc::UnboundedSender<Bytes>,
    shared: &PathShared,
) -> Option<PathIn> {
    let kind = *b.first()?;
    match kind {
        C_PING if b.len() >= 13 => {
            let mut o = BytesMut::with_capacity(13);
            o.put_u8(C_PONG);
            o.put_slice(&b[1..13]);
            push_ctl(shared, prio_tx, o.freeze());
            None
        }
        C_PONG if b.len() >= 13 => {
            let _ = probe_tx.send(ProbeEv::Pong {
                seq: be_u32(&b[1..5]),
                sent_us: be_u64(&b[5..13]),
                at: Instant::now(),
            });
            None
        }
        // One train at a time per path: a request while the last train is
        // still queued is ignored (a 9-byte request costs up to 179 KB).
        C_TRAIN_REQ if b.len() >= 9 && shared.train_queued.load(Ordering::SeqCst) == 0 => {
            let id = be_u32(&b[1..5]);
            let n = u16::from_be_bytes([b[5], b[6]]).min(TRAIN_MAX_FRAMES);
            let size = u16::from_be_bytes([b[7], b[8]]).clamp(16, TRAIN_MAX_SIZE) as usize;
            // `size` is the length on the wire; the trailer comes on top of
            // the body when authenticated.
            let size = match shared.auth_on() {
                Some(_) => size.saturating_sub(CTL_TRAILER).max(9),
                None => size,
            };
            for idx in 0..n {
                let mut f = BytesMut::with_capacity(size);
                f.put_u8(C_TRAIN);
                f.put_u32(id);
                f.put_u16(idx);
                f.put_u16(n);
                while f.len() < size {
                    f.put_u8(0);
                }
                if !push_ctl(shared, prio_tx, f.freeze()) {
                    break;
                }
            }
            None
        }
        C_TRAIN if b.len() >= 9 => {
            let _ = probe_tx.send(ProbeEv::Train {
                id: be_u32(&b[1..5]),
                idx: u16::from_be_bytes([b[5], b[6]]),
                n: u16::from_be_bytes([b[7], b[8]]),
                len: wire_len,
                at: Instant::now(),
            });
            None
        }
        C_RESUME if b.len() >= 13 => Some(PathIn::Resume {
            epoch: be_u32(&b[1..5]),
            last: be_u64(&b[5..13]),
        }),
        C_RESUME_ACK if b.len() >= 13 => Some(PathIn::ResumeAck {
            epoch: be_u32(&b[1..5]),
            last: be_u64(&b[5..13]),
        }),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Control plane between MigStream and the path finder

/// Commands from the path finder.
pub enum MigCmd {
    /// A new path to the same peer, in control mode.
    AddPath(PathHandle),
    /// Close a path (never the one the session uses).
    DropPath(u32),
    /// Controller: move the session to this path.
    SwitchTo(u32),
    /// Controller: the session path is gone or silent; resume over this path.
    Resume(u32),
    /// A session-level control message (JSON) for the peer's path finder.
    Ctl(Vec<u8>),
    /// Session round-trip ping.
    SPing(u32),
}

/// Events for the path finder.
#[derive(Debug)]
pub enum MigEvent {
    /// A session-level control message (JSON) from the peer's path finder.
    Ctl(Vec<u8>),
    SPong(u32, Instant),
    /// Our sends now use this path.
    Switched {
        epoch: u32,
        path: u32,
    },
    /// The session moved to `path` after a resume.
    Resumed {
        path: u32,
    },
    /// The session path broke; a resume is awaited (controlled side) or
    /// needed (controller).
    Suspended,
    /// A path's reader ended.
    PathClosed(u32),
}

/// Counters the path finder reads without going through the session loop.
#[derive(Default)]
pub struct MigStats {
    /// Session bytes received, all paths.
    pub rx_bytes: AtomicU64,
    /// Session frames received, all paths.
    pub rx_frames: AtomicU64,
    last_rx: Mutex<Option<Instant>>,
    /// Id of the path session frames are currently read from.
    pub session_path: AtomicU64,
    /// The session path broke and a resume is pending.
    pub suspended: AtomicBool,
}

impl MigStats {
    /// Time since the last session frame, None before the first.
    pub fn since_last_rx(&self) -> Option<Duration> {
        self.last_rx.lock().ok()?.map(|t| t.elapsed())
    }
}

/// The path finder's end.
pub struct MigCtl {
    /// Commands to the session loop.
    pub cmd: mpsc::UnboundedSender<MigCmd>,
    /// Events from the session loop.
    pub ev: mpsc::UnboundedReceiver<MigEvent>,
    /// Counters shared with the session.
    pub stats: Arc<MigStats>,
    /// The path the session started on.
    pub first: ProbeHandle,
    /// Spawns the session's spare paths.
    pub auth: CtlAuth,
}

impl MigCtl {
    /// Sets the negotiated migration version ([`negotiate`]). From
    /// [`AUTH_VERSION`] on, control frames on every path of the session are
    /// authenticated. Call it right after wrapping, before any path carries
    /// a control frame (the peer sends none before the session's first
    /// session-level message). Returns whether frames are authenticated.
    ///
    /// 协商出版本后要立刻调用，早于任何路径发出控制帧。
    pub fn set_version(&self, v: u32) -> bool {
        let Some(a) = self.auth.0.as_ref() else {
            return false;
        };
        if v >= AUTH_VERSION {
            if a.key.is_none() {
                crate::log::warn!("qrd_mig: no control-frame key; control frames unauthenticated");
                return false;
            }
            a.on.store(true, Ordering::SeqCst);
        }
        a.on()
    }
}

// ---------------------------------------------------------------------------
// Replay buffer

/// Sealed session frames kept for a resume, oldest first.
///
/// 最近发过的加密帧，供断线续接时补发。
struct Ring {
    v: VecDeque<(u64, Instant, Bytes)>,
    bytes: usize,
}

impl Ring {
    fn new() -> Self {
        Self {
            v: VecDeque::new(),
            bytes: 0,
        }
    }

    /// Keeps a sent frame for replay. Unless `suspended`, old frames are dropped
    /// beyond `RING_BYTES` / `RING_AGE` (the newest is always kept).
    fn push(&mut self, seq: u64, b: Bytes, suspended: bool) {
        self.bytes += b.len();
        self.v.push_back((seq, Instant::now(), b));
        if suspended {
            return;
        }
        while let Some((_, t, f)) = self.v.front() {
            if self.v.len() > 1 && (self.bytes > RING_BYTES || t.elapsed() > RING_AGE) {
                self.bytes -= f.len();
                self.v.pop_front();
            } else {
                break;
            }
        }
    }

    /// Frames with a counter above `last`, or None if some were dropped.
    fn after(&self, last: u64) -> Option<Vec<Bytes>> {
        match self.v.front() {
            Some((first, _, _)) if *first > last + 1 => None,
            _ => Some(
                self.v
                    .iter()
                    .filter(|(s, _, _)| *s > last)
                    .map(|(_, _, b)| b.clone())
                    .collect(),
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// The stream

struct Suspend {
    since: Instant,
    /// Controller: RESUME sent over this path, waiting for the ACK.
    via: Option<(u32, u32)>,
}

/// Controlled side: a RESUME that came while the session path looked
/// healthy, accepted once it does not (or dropped after [`RESUME_TIMEOUT`]).
#[derive(Clone, Copy)]
struct PendingResume {
    via: u32,
    epoch: u32,
    last: u64,
    at: Instant,
}

/// Controlled side: a session path that delivered nothing for this long
/// looks dead (the controller resumes after 3 s of silence on its side).
const RESUME_QUIET: Duration = Duration::from_secs(2);
/// Controlled side: a [`QUIET_PING`] this recent says the controller does not
/// hear us, even when we hear it (a path broken in one direction).
const QUIET_PING_WITHIN: Duration = Duration::from_secs(5);
const RESUME_RECHECK: Duration = Duration::from_millis(200);

/// A session stream whose transport can change under it.
pub struct MigStream {
    enc: Encrypt,
    paths: Vec<PathHandle>,
    send_id: u32,
    /// Path whose session frames we read; None between a QSWO and the QSST.
    recv_id: Option<u32>,
    /// A path that delivered QSST and is waiting to become `recv_id`.
    held: Option<(u32, u32)>,
    /// The peer's QSWO arrived for this epoch (its old path is done).
    switched_out: Option<u32>,
    /// This end decides switches. When false (controlled side), a peer switch
    /// is mirrored for our sends once both markers are seen.
    controller: bool,
    epoch: u32,
    /// Controlled side: the last resume epoch accepted (duplicates ignored).
    resumed_epoch: u32,
    /// Controlled side: a RESUME held back while the session path is healthy.
    pending_resume: Option<PendingResume>,
    /// Controlled side: when the last [`QUIET_PING`] arrived.
    quiet_ping_at: Option<Instant>,
    recheck: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    ring: Ring,
    suspend: Option<Suspend>,
    ev: mpsc::UnboundedSender<MigEvent>,
    cmd: mpsc::UnboundedReceiver<MigCmd>,
    stats: Arc<MigStats>,
    send_timeout_ms: u64,
    local_addr: SocketAddr,
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    /// Spare-path housekeeping (KCP paths never report a close).
    gc: std::pin::Pin<Box<tokio::time::Sleep>>,
}

/// Watches what a [`MigStream`] receives while it is busy sending (doc 63 item 2). Each path has
/// a reader of its own, which goes on meanwhile.
pub struct Inbound {
    paths: Vec<Arc<PathShared>>,
    /// Knows the paths that were opened since; the peer may already have switched to one.
    session: Option<Arc<AuthState>>,
}

impl Inbound {
    fn all(&self) -> Vec<Arc<PathShared>> {
        let mut all = self.paths.clone();
        if let Some(opened) = self.session.as_ref().and_then(|s| s.paths.lock().ok()) {
            for p in opened.iter().filter_map(|p| p.upgrade()) {
                if !all.iter().any(|q| q.id == p.id) {
                    all.push(p);
                }
            }
        }
        all
    }

    /// When the last session frame came. "Now" if the readers cannot tell: they are full.
    pub fn last_frame(&self) -> Option<Instant> {
        let all = self.all();
        if all.iter().any(|p| p.reader_full.load(Ordering::Relaxed)) {
            return Some(Instant::now());
        }
        all.iter()
            .filter_map(|p| p.frame_rx.lock().map_or(None, |t| *t))
            .max()
    }

    /// As [`MigStream::partial_reads`].
    pub fn partial_reads(&self) -> u64 {
        self.paths
            .iter()
            .map(|p| p.partial_reads.load(Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    }
}

enum Ev {
    Path(u32, Option<PathIn>),
    Cmd(MigCmd),
    Timer,
    Recheck,
    Gc,
}

const GC_EVERY: Duration = Duration::from_secs(10);
/// A spare path that heard nothing for this long is closed.
const SPARE_IDLE: Duration = Duration::from_secs(30);

impl MigStream {
    /// Wraps a secured framed stream (the session's first path).
    pub fn wrap(fs: FramedStream, label: &str, controller: bool) -> ResultType<(Self, MigCtl)> {
        Self::try_wrap(fs, label, controller).map_err(|(_, e)| e)
    }

    /// [`Self::wrap`] that hands the stream back, untouched, when it cannot
    /// be wrapped.
    pub fn try_wrap(
        fs: FramedStream,
        label: &str,
        controller: bool,
    ) -> Result<(Self, MigCtl), (FramedStream, anyhow::Error)> {
        if fs.2.is_none() {
            return Err((fs, anyhow::anyhow!("path migration needs a secured stream")));
        }
        let local_addr = fs.local_addr();
        let send_timeout_ms = fs.3;
        let FramedStream(framed, addr, enc, t) = fs;
        let Some(enc) = enc else {
            unreachable!("checked above")
        };
        let auth = Arc::new(AuthState::new(enc.base_key(), controller));
        let (h, probe, _done) = spawn_framed(
            FramedStream(framed, addr, None, t),
            label,
            true,
            Some(auth.clone()),
        );
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let stats = Arc::new(MigStats::default());
        let id = h.id();
        stats.session_path.store(id as u64, Ordering::SeqCst);
        Ok((
            Self {
                enc,
                paths: vec![h],
                send_id: id,
                recv_id: Some(id),
                held: None,
                switched_out: None,
                controller,
                epoch: 0,
                resumed_epoch: 0,
                pending_resume: None,
                quiet_ping_at: None,
                recheck: None,
                ring: Ring::new(),
                suspend: None,
                ev: ev_tx,
                cmd: cmd_rx,
                stats: stats.clone(),
                send_timeout_ms,
                local_addr,
                timer: None,
                gc: Box::pin(tokio::time::sleep(GC_EVERY)),
            },
            MigCtl {
                cmd: cmd_tx,
                ev: ev_rx,
                stats,
                first: probe,
                auth: CtlAuth(Some(auth)),
            },
        ))
    }

    fn path(&self, id: u32) -> Option<&PathHandle> {
        self.paths.iter().find(|p| p.id() == id)
    }

    fn label_of(&self, id: u32) -> String {
        self.path(id)
            .map(|p| p.label().to_owned())
            .unwrap_or_default()
    }

    /// Local address of the path the session started on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The session encryption version in use.
    pub fn enc_version(&self) -> u32 {
        self.enc.version()
    }

    /// How long `send` may wait for queue space; 0 waits forever.
    pub fn set_send_timeout(&mut self, ms: u64) {
        self.send_timeout_ms = ms;
    }

    /// Label of the path the session currently sends on.
    pub fn path_label(&self) -> String {
        self.label_of(self.send_id)
    }

    /// Encodes, seals and queues `msg` on the session path.
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        self.send_raw(msg.write_to_bytes()?).await
    }

    /// Seals and queues `data` on the session path, waiting while that path's
    /// queue is over its limit (not while suspended: then frames only go to the
    /// replay buffer).
    pub async fn send_raw(&mut self, data: Vec<u8>) -> ResultType<()> {
        if self.suspend.is_none() {
            self.wait_capacity().await?;
        }
        self.seal_and_queue(&data)
    }

    /// Moves while a long frame is still arriving on any path.
    pub fn partial_reads(&self) -> u64 {
        self.inbound().partial_reads()
    }

    /// What arrives while a send has the stream.
    pub fn inbound(&self) -> Inbound {
        Inbound {
            paths: self.paths.iter().map(|p| p.shared.clone()).collect(),
            session: self.paths.iter().find_map(|p| p.shared.auth.clone()),
        }
    }

    /// Unencrypted bytes are not supported once the session can migrate.
    pub async fn send_bytes(&mut self, _bytes: Bytes) -> ResultType<()> {
        bail!("raw sends are not supported on a migrating stream")
    }

    /// Back-pressure: waits until the send path's queue is under `QUEUE_LIMIT`
    /// (or the path is gone), bounded by the send timeout when one is set.
    async fn wait_capacity(&mut self) -> ResultType<()> {
        crate::qrd_hurry::limited(self.send_timeout_ms, self.capacity()).await?;
        Ok(())
    }

    async fn capacity(&self) {
        loop {
            let Some(p) = self.path(self.send_id) else {
                // Gone: the frame goes to the replay buffer and the path's end
                // is handled by `next`.
                return;
            };
            let shared = p.shared.clone();
            let notified = shared.drained.notified();
            if shared.queued.load(Ordering::SeqCst) <= QUEUE_LIMIT
                || shared.closed.load(Ordering::SeqCst)
            {
                return;
            }
            notified.await;
        }
    }

    /// Waits until what `send` queued is written, at most `ms`. Dropping the stream stops the
    /// writer with whatever it still has queued, so the last message needs this.
    pub async fn flush(&mut self, ms: u64) {
        let Some(shared) = self.path(self.send_id).map(|p| p.shared.clone()) else {
            return;
        };
        let written = async {
            loop {
                let notified = shared.drained.notified();
                tokio::pin!(notified);
                // Registered before the check, or a write in between is missed.
                notified.as_mut().enable();
                if shared.queued.load(Ordering::SeqCst) == 0 || shared.closed.load(Ordering::SeqCst)
                {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_millis(ms), written)
            .await
            .ok();
    }

    /// Encrypts one session frame, keeps it for replay and queues it on the send
    /// path; while suspended it is only kept (up to `RING_BYTES_SUSPENDED`).
    ///
    /// 每帧只加密一次并留底；续接时补发的是同一份密文，计数不会重复使用。
    pub(crate) fn seal_and_queue(&mut self, data: &[u8]) -> ResultType<()> {
        let suspended = self.suspend.is_some();
        let ct = Bytes::from(self.enc.enc(data));
        // While a RESUME is held, the frames the controller may not have
        // read yet are kept too (it stopped reading this path when it sent
        // the RESUME), up to the suspended cap.
        let hold = self.pending_resume.is_some() && self.ring.bytes <= RING_BYTES_SUSPENDED;
        self.ring.push(self.enc.sent, ct.clone(), suspended || hold);
        if suspended {
            if self.ring.bytes > RING_BYTES_SUSPENDED {
                bail!("too much queued while resuming");
            }
            return Ok(());
        }
        match self.path(self.send_id) {
            Some(p) if p.push_data(ct) => Ok(()),
            _ => {
                // The writer is gone; the reader will report it. Keep the
                // frame in the replay buffer for a resume.
                Ok(())
            }
        }
    }

    /// Sends an in-session control message (`0, kind, payload`) as an
    /// encrypted session frame.
    fn send_session_ctl(&mut self, kind: u8, payload: &[u8]) {
        let mut v = Vec::with_capacity(payload.len() + 2);
        v.push(0);
        v.push(kind);
        v.extend_from_slice(payload);
        if let Err(e) = self.seal_and_queue(&v) {
            crate::log::debug!("qrd_mig: control message not sent: {}", e);
        }
    }

    /// [`Self::next`] with a timeout of `ms`; None on timeout or end of stream.
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, std::io::Error>> {
        tokio::time::timeout(Duration::from_millis(ms), self.next())
            .await
            .ok()
            .flatten()
    }

    /// The next session frame (decrypted). Cancel safe: all state changes
    /// happen synchronously after an event has been taken.
    ///
    /// 取下一个会话帧（已解密）。可以安全取消：状态只在取到事件之后同步修改。
    pub async fn next(&mut self) -> Option<Result<BytesMut, std::io::Error>> {
        loop {
            let ev = std::future::poll_fn(|cx| self.poll_event(cx)).await;
            match self.handle(ev) {
                Some(out) => return out,
                None => continue,
            }
        }
    }

    /// The next event: a command, a frame from one of the paths (a held path is
    /// not read), or a timer.
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Ev> {
        if let Poll::Ready(Some(c)) = self.cmd.poll_recv(cx) {
            return Poll::Ready(Ev::Cmd(c));
        }
        let held = self.held.map(|h| h.0);
        for p in self.paths.iter_mut() {
            if p.eof || Some(p.shared.id) == held {
                continue;
            }
            if let Poll::Ready(x) = p.rx.poll_recv(cx) {
                if x.is_none() {
                    p.eof = true;
                }
                return Poll::Ready(Ev::Path(p.shared.id, x));
            }
        }
        if let Some(t) = self.timer.as_mut() {
            if t.as_mut().poll(cx).is_ready() {
                self.timer = None;
                return Poll::Ready(Ev::Timer);
            }
        }
        if let Some(t) = self.recheck.as_mut() {
            if t.as_mut().poll(cx).is_ready() {
                self.recheck = None;
                return Poll::Ready(Ev::Recheck);
            }
        }
        if self.gc.as_mut().poll(cx).is_ready() {
            self.gc = Box::pin(tokio::time::sleep(GC_EVERY));
            return Poll::Ready(Ev::Gc);
        }
        Poll::Pending
    }

    fn arm_timer(&mut self, d: Duration) {
        self.timer = Some(Box::pin(tokio::time::sleep(d)));
    }

    fn io_err(s: &str) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        Some(Some(Err(std::io::Error::other(s.to_owned()))))
    }

    fn emit(&self, e: MigEvent) {
        let _ = self.ev.send(e);
    }

    /// Returns Some(result) to hand to the session, None to keep going.
    fn handle(&mut self, ev: Ev) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        match ev {
            Ev::Cmd(c) => {
                self.command(c);
                None
            }
            Ev::Gc => {
                if self.suspend.is_none() {
                    let keep = [Some(self.send_id), self.recv_id, self.held.map(|h| h.0)];
                    let before = self.paths.len();
                    self.paths.retain(|p| {
                        keep.contains(&Some(p.id()))
                            || p.shared
                                .last_rx
                                .lock()
                                .map_or(true, |t| t.elapsed() < SPARE_IDLE)
                    });
                    if self.paths.len() < before {
                        crate::log::debug!(
                            "qrd_mig: closed {} idle spare path(s)",
                            before - self.paths.len()
                        );
                    }
                }
                None
            }
            Ev::Timer => {
                if let Some(s) = &self.suspend {
                    if s.since.elapsed() >= RESUME_TIMEOUT {
                        crate::log::info!("qrd_mig: no resume within {:?}", RESUME_TIMEOUT);
                        return Self::io_err("connection lost (resume timed out)");
                    }
                    self.arm_timer(RESUME_TIMEOUT.saturating_sub(s.since.elapsed()));
                }
                None
            }
            Ev::Recheck => self.recheck_resume(),
            Ev::Path(id, None) => self.path_gone(id),
            Ev::Path(id, Some(PathIn::Frame(mut b))) => {
                if Some(id) != self.recv_id {
                    crate::log::warn!("qrd_mig: session frame on path {} out of turn", id);
                    return None;
                }
                if let Err(e) = self.enc.dec(&mut b) {
                    return Some(Some(Err(e)));
                }
                self.stats
                    .rx_bytes
                    .fetch_add(b.len() as u64, Ordering::Relaxed);
                self.stats.rx_frames.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut t) = self.stats.last_rx.lock() {
                    *t = Some(Instant::now());
                }
                if b.len() >= 2 && b[0] == 0 {
                    self.session_ctl(&b[1..]);
                    return None;
                }
                Some(Some(Ok(b)))
            }
            Ev::Path(id, Some(PathIn::SwitchOut(epoch))) => {
                if Some(id) != self.recv_id {
                    return None;
                }
                self.recv_id = None;
                self.switched_out = Some(epoch);
                self.advance_switch();
                None
            }
            Ev::Path(id, Some(PathIn::Start(epoch))) => {
                self.held = Some((id, epoch));
                self.advance_switch();
                None
            }
            Ev::Path(id, Some(PathIn::Resume { epoch, last })) => {
                if self.controller || epoch <= self.resumed_epoch {
                    return None;
                }
                if !self.resume_allowed() {
                    if self.pending_resume.map_or(true, |p| epoch > p.epoch) {
                        crate::log::info!(
                            "qrd_mig: resume over path {} (epoch {}) held: the session path looks healthy",
                            id,
                            epoch
                        );
                        self.pending_resume = Some(PendingResume {
                            via: id,
                            epoch,
                            last,
                            at: Instant::now(),
                        });
                        self.recheck = Some(Box::pin(tokio::time::sleep(RESUME_RECHECK)));
                    }
                    return None;
                }
                self.pending_resume = None;
                self.resumed_epoch = epoch;
                self.accept_resume(id, epoch, last)
            }
            Ev::Path(id, Some(PathIn::ResumeAck { epoch, last })) => {
                if !self.controller {
                    return None;
                }
                match self.suspend.as_ref().and_then(|s| s.via) {
                    Some((via, e)) if via == id && e == epoch => {}
                    _ => return None,
                }
                self.finish_resume(id, epoch, last)
            }
        }
    }

    /// Moves the read side once the peer's QSWO and QSST are both in; on the
    /// controlled side also mirrors the switch for our sends.
    ///
    /// 收齐对端的 `QSWO` 和 `QSST` 之后才换读路径；被控端同时把自己的发送也换过去。
    fn advance_switch(&mut self) {
        let (Some(out), Some((path, start))) = (self.switched_out, self.held) else {
            return;
        };
        if out != start {
            // A start for another epoch (a stale one): wait for the right one.
            if start < out {
                self.held = None;
            }
            return;
        }
        self.recv_id = Some(path);
        self.held = None;
        self.switched_out = None;
        if !self.controller && self.send_id != path && self.suspend.is_none() {
            self.switch_sends(path, out);
        }
        crate::log::info!(
            "qrd_mig: receiving on {} (path {}, epoch {})",
            self.label_of(path),
            path,
            out
        );
        self.stats.session_path.store(path as u64, Ordering::SeqCst);
    }

    /// Moves our session frames to path `to`: `QSWO` ends them on the old path,
    /// `QSST` starts them on the new one, under the new `epoch`.
    ///
    /// 旧路径以 `QSWO` 结束，新路径以 `QSST` 开始，两者用同一个新编号。
    fn switch_sends(&mut self, to: u32, epoch: u32) {
        let from = self.send_id;
        if let Some(p) = self.path(from) {
            p.push_mark(M_SWITCH_OUT, epoch);
        }
        if let Some(p) = self.path(to) {
            p.push_mark(M_START, epoch);
        }
        self.send_id = to;
        self.epoch = epoch;
        crate::log::info!(
            "qrd_mig: sending on {} (path {}, epoch {}), was {}",
            self.label_of(to),
            to,
            epoch,
            self.label_of(from)
        );
        self.emit(MigEvent::Switched { epoch, path: to });
    }

    /// Acts on a command from the path finder (add / drop a path, switch, ping, ...).
    /// Paths in use are never dropped.
    fn command(&mut self, c: MigCmd) {
        match c {
            MigCmd::AddPath(h) => {
                crate::log::debug!("qrd_mig: path {} ({}) added", h.id(), h.label());
                self.paths.push(h);
            }
            MigCmd::DropPath(id) => {
                if id != self.send_id
                    && Some(id) != self.recv_id
                    && self.held.map(|h| h.0) != Some(id)
                {
                    self.paths.retain(|p| p.id() != id);
                }
            }
            MigCmd::SwitchTo(id) => {
                if !self.controller
                    || self.suspend.is_some()
                    || self.recv_id.is_none()
                    || id == self.send_id
                {
                    return;
                }
                match self.path(id) {
                    Some(p) if p.shared.alive() => {}
                    _ => return,
                }
                let epoch = self.epoch + 1;
                self.switch_sends(id, epoch);
            }
            MigCmd::Resume(via) => {
                if !self.controller || self.suspend.as_ref().is_some_and(|s| s.via.is_some()) {
                    return;
                }
                if via == self.send_id {
                    // The peer reads it in session mode: RESUME would be
                    // taken for a session frame.
                    crate::log::debug!("qrd_mig: no resume over path {}, it is the send path", via);
                    return;
                }
                self.start_resume(via);
            }
            MigCmd::Ctl(v) => self.send_session_ctl(S_CTL, &v),
            MigCmd::SPing(n) => self.send_session_ctl(S_PING, &n.to_be_bytes()),
        }
    }

    /// Handles an in-session control message: path-finder data, ping (answered
    /// with a pong) or pong.
    fn session_ctl(&mut self, b: &[u8]) {
        match b[0] {
            S_CTL => self.emit(MigEvent::Ctl(b[1..].to_vec())),
            S_PING if b.len() >= 5 => {
                let n = be_u32(&b[1..5]);
                if !self.controller && n & QUIET_PING != 0 {
                    self.quiet_ping_at = Some(Instant::now());
                }
                self.send_session_ctl(S_PONG, &n.to_be_bytes());
            }
            S_PONG if b.len() >= 5 => self.emit(MigEvent::SPong(be_u32(&b[1..5]), Instant::now())),
            _ => {}
        }
    }

    /// Another live path to resume over, if any (newest first).
    fn standby(&self, except: &[u32]) -> Option<u32> {
        self.paths
            .iter()
            .filter(|p| !except.contains(&p.id()) && p.shared.alive())
            .max_by_key(|p| *p.shared.last_rx.lock().unwrap())
            .map(|p| p.id())
    }

    /// A path ended. A spare is just dropped; for the session path a resume is
    /// started over another live path, else the session ends (an `io_err`).
    ///
    /// 备用路径断了只是丢掉；会话路径断了，就经另一条活着的路径续接，没有则会话结束。
    fn path_gone(&mut self, id: u32) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        let label = self.label_of(id);
        self.emit(MigEvent::PathClosed(id));
        let in_use =
            id == self.send_id || Some(id) == self.recv_id || self.held.map(|h| h.0) == Some(id);
        self.paths.retain(|p| p.id() != id);
        if !in_use {
            crate::log::debug!("qrd_mig: spare path {} ({}) closed", id, label);
            return None;
        }
        if self.suspend.is_some() {
            if let Some((via, _)) = self.suspend.as_ref().and_then(|s| s.via) {
                if via == id {
                    return Self::io_err("connection lost (resume path closed)");
                }
            }
            return None;
        }
        // Not over our send path either (it carries our session frames, so
        // a RESUME there would reach a reader in session mode).
        let Some(other) = self.standby(&[id, self.send_id]) else {
            crate::log::info!(
                "qrd_mig: session path {} ({}) closed, no other path",
                id,
                label
            );
            return Self::io_err("Reset by the peer");
        };
        crate::log::info!(
            "qrd_mig: session path {} ({}) closed; resuming over path {} ({})",
            id,
            label,
            other,
            self.label_of(other)
        );
        self.suspend = Some(Suspend {
            since: Instant::now(),
            via: None,
        });
        self.stats.suspended.store(true, Ordering::SeqCst);
        self.arm_timer(RESUME_TIMEOUT);
        self.emit(MigEvent::Suspended);
        if self.controller {
            self.start_resume(other);
        }
        None
    }

    /// Controller: suspends the session and asks the peer to resume over `via`
    /// under a new epoch, stating how many session frames were received.
    ///
    /// 控制端发起续接，并告诉对方自己收到了第几帧。
    fn start_resume(&mut self, via: u32) {
        if self.path(via).is_none() {
            return;
        }
        let epoch = self.epoch + 1;
        self.epoch = epoch;
        // Stop reading the old session path: what we have decrypted is what
        // we report, everything after it is replayed over `via`.
        let old: Vec<u32> = [Some(self.send_id), self.recv_id]
            .iter()
            .flatten()
            .copied()
            .filter(|x| *x != via)
            .collect();
        self.paths.retain(|p| !old.contains(&p.id()));
        self.recv_id = None;
        self.held = None;
        self.switched_out = None;
        let since = self
            .suspend
            .as_ref()
            .map(|s| s.since)
            .unwrap_or_else(Instant::now);
        self.suspend = Some(Suspend {
            since,
            via: Some((via, epoch)),
        });
        self.stats.suspended.store(true, Ordering::SeqCst);
        if self.timer.is_none() {
            self.arm_timer(RESUME_TIMEOUT);
        }
        if let Some(p) = self.path(via) {
            p.push_prio(resume_frame(C_RESUME, epoch, self.enc.received));
        }
        crate::log::info!(
            "qrd_mig: resume requested over {} (path {}, epoch {}, received {})",
            self.label_of(via),
            via,
            epoch,
            self.enc.received
        );
    }

    /// Controlled side: whether a RESUME may be acted on now. Not while the
    /// session path is healthy: then it is held (a RESUME makes us drop the
    /// session path). Healthy means: not suspended, the path we read is open,
    /// it delivered a session frame within [`RESUME_QUIET`], and the
    /// controller has not told us lately that it hears nothing from us. That
    /// last signal matters for a path broken in one direction only: we still
    /// hear the controller, but it does not hear us and resumes.
    ///
    /// 会话路径看起来正常时，RESUME 先压着不处理：照做就会丢掉好好的路径，
    /// 这也挡住了伪造的 RESUME。但路径可能只坏了一个方向（我们听得到对方，对方听不到
    /// 我们），所以还要看对方最近是否报告过“什么都没收到”。
    fn resume_allowed(&self) -> bool {
        if self.suspend.is_some() {
            return true;
        }
        let recv_open = self
            .recv_id
            .and_then(|id| self.path(id))
            .is_some_and(|p| !p.eof && !p.shared.closed.load(Ordering::SeqCst));
        !recv_open
            || self
                .stats
                .since_last_rx()
                .map_or(true, |d| d >= RESUME_QUIET)
            || self
                .quiet_ping_at
                .is_some_and(|t| t.elapsed() < QUIET_PING_WITHIN)
    }

    /// Controlled side: acts on a held RESUME once the session path no
    /// longer looks healthy.
    fn recheck_resume(&mut self) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        let p = self.pending_resume?;
        if p.epoch <= self.resumed_epoch
            || p.at.elapsed() >= RESUME_TIMEOUT
            || self.path(p.via).map_or(true, |h| h.eof)
        {
            self.pending_resume = None;
            return None;
        }
        if !self.resume_allowed() {
            self.recheck = Some(Box::pin(tokio::time::sleep(RESUME_RECHECK)));
            return None;
        }
        self.pending_resume = None;
        self.resumed_epoch = p.epoch;
        self.accept_resume(p.via, p.epoch, p.last)
    }

    /// Controlled side: the controller resumes over `via`.
    fn accept_resume(
        &mut self,
        via: u32,
        epoch: u32,
        last: u64,
    ) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        let old: Vec<u32> = [Some(self.send_id), self.recv_id]
            .iter()
            .flatten()
            .copied()
            .filter(|x| *x != via)
            .collect();
        self.paths.retain(|p| !old.contains(&p.id()));
        self.epoch = epoch;
        if let Some(p) = self.path(via) {
            // Before the QSST of `replay`: behind it the controller would not take it for an answer.
            p.push_ctl_in_order(resume_frame(C_RESUME_ACK, epoch, self.enc.received));
        }
        crate::log::info!(
            "qrd_mig: resume over {} (path {}, epoch {}): peer received {}, we received {}",
            self.label_of(via),
            via,
            epoch,
            last,
            self.enc.received
        );
        self.replay(via, epoch, last)
    }

    /// Controller: the ACK is in; replay and continue over `via`.
    fn finish_resume(
        &mut self,
        via: u32,
        epoch: u32,
        last: u64,
    ) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        crate::log::info!(
            "qrd_mig: resume acknowledged over {} (path {}): peer received {}",
            self.label_of(via),
            via,
            last
        );
        self.replay(via, epoch, last)
    }

    /// Resends over `via` the session frames after `last` (the peer's count) and
    /// makes `via` the send path; the session ends if some were already dropped.
    ///
    /// 补发对方没收到的帧；其中有已经丢弃的就只能结束会话，绝不能跳号。
    fn replay(
        &mut self,
        via: u32,
        epoch: u32,
        last: u64,
    ) -> Option<Option<Result<BytesMut, std::io::Error>>> {
        let Some(frames) = self.ring.after(last) else {
            crate::log::info!("qrd_mig: cannot resume, frames after {} were dropped", last);
            return Self::io_err("connection lost (resume gap)");
        };
        let Some(p) = self.path(via) else {
            return Self::io_err("connection lost (resume path closed)");
        };
        p.push_mark(M_START, epoch);
        let n = frames.len();
        for f in frames {
            p.push_data(f);
        }
        self.send_id = via;
        self.recv_id = None;
        self.switched_out = Some(epoch);
        self.suspend = None;
        self.timer = None;
        self.stats.suspended.store(false, Ordering::SeqCst);
        crate::log::info!(
            "qrd_mig: resumed over {}, replayed {} frame(s)",
            self.label_of(via),
            n
        );
        self.emit(MigEvent::Resumed { path: via });
        // The peer's QSST may already be held.
        self.advance_switch();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sodiumoxide::crypto::secretbox;

    /// A connected pair of framed TCP streams on loopback.
    async fn pair() -> (crate::Stream, crate::Stream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (crate::Stream::from(c, addr), crate::Stream::from(s, addr))
    }

    fn secured(s: crate::Stream, key: &secretbox::Key) -> FramedStream {
        match s {
            crate::Stream::Tcp(mut fs) => {
                fs.set_key(key.clone());
                fs
            }
            _ => unreachable!(),
        }
    }

    fn msg(i: u32) -> Vec<u8> {
        // Any bytes that do not start with 0 count as a session message.
        let mut v = vec![0x0a];
        v.extend_from_slice(&i.to_be_bytes());
        v.extend(std::iter::repeat(7u8).take((i % 50) as usize * 100));
        v
    }

    async fn setup() -> (MigStream, MigCtl, MigStream, MigCtl) {
        let key = secretbox::gen_key();
        let (a, b) = pair().await;
        let (ca, cta) = MigStream::wrap(secured(a, &key), "A0", true).unwrap();
        let (cb, ctb) = MigStream::wrap(secured(b, &key), "B0", false).unwrap();
        (ca, cta, cb, ctb)
    }

    async fn add_path(cta: &MigCtl, ctb: &MigCtl, label: &str) -> (u32, ProbeHandle, ProbeHandle) {
        let (a, b) = pair().await;
        let (ha, pa, _) = spawn_path(a, label, false).unwrap();
        let (hb, pb, _) = spawn_path(b, label, false).unwrap();
        let id = ha.id();
        cta.cmd.send(MigCmd::AddPath(ha)).ok();
        ctb.cmd.send(MigCmd::AddPath(hb)).ok();
        (id, pa, pb)
    }

    /// Sends `n` messages each way while `mid` runs after `at` messages, and
    /// checks every message arrives once, in order.
    async fn exchange(
        mut a: MigStream,
        mut b: MigStream,
        n: u32,
        at: u32,
        mid: impl FnOnce() + Send + 'static,
    ) -> (MigStream, MigStream) {
        let mut mid = Some(mid);
        let recv_b = tokio::spawn(async move {
            for i in 0..n {
                let f = b.next().await.unwrap().unwrap();
                assert_eq!(f.to_vec(), msg(i), "controlled got message {}", i);
                b.send_raw(msg(i)).await.unwrap();
            }
            b
        });
        let mut got = 0;
        for i in 0..n {
            if i == at {
                if let Some(m) = mid.take() {
                    m();
                }
            }
            a.send_raw(msg(i)).await.unwrap();
            // Read replies as they come, without blocking the sends.
            while let Ok(Some(Ok(f))) =
                tokio::time::timeout(Duration::from_millis(1), a.next()).await
            {
                assert_eq!(f.to_vec(), msg(got), "controller got reply {}", got);
                got += 1;
            }
        }
        while got < n {
            let f = tokio::time::timeout(Duration::from_secs(5), a.next())
                .await
                .expect("reply in time")
                .unwrap()
                .unwrap();
            assert_eq!(f.to_vec(), msg(got), "controller got reply {}", got);
            got += 1;
        }
        let b = recv_b.await.unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn switch_keeps_order_and_counters() {
        let (a, cta, b, ctb) = setup().await;
        let (id, _pa, _pb) = add_path(&cta, &ctb, "LAN").await;
        let cmd = cta.cmd.clone();
        let (a, b) = exchange(a, b, 400, 150, move || {
            cmd.send(MigCmd::SwitchTo(id)).ok();
        })
        .await;
        assert_eq!(a.send_id, id);
        assert_eq!(a.recv_id, Some(id));
        assert_eq!(Some(b.send_id), b.recv_id);
        assert_eq!(a.path_label(), "LAN");
        assert_eq!(b.path_label(), "LAN");
    }

    /// Waits until a frame came after `t`, at most ten seconds.
    async fn seen_after(inbound: &Inbound, t: Option<Instant>) -> Instant {
        for _ in 0..500 {
            match inbound.last_frame() {
                Some(x) if Some(x) > t => return x,
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        panic!("the frame was not seen");
    }

    /// Doc 63 item 2: the sender is stuck, and still sees whether the peer talks.
    #[tokio::test]
    async fn qrd_inbound_is_seen_while_a_send_is_stuck() {
        let (mut a, _cta, mut b, _ctb) = setup().await;
        let inbound = b.inbound();
        assert!(inbound.last_frame().is_none());
        // Nobody reads at `a`: before long `b` waits for room.
        let big = vec![0x0au8; 1 << 20];
        let stuck = async {
            loop {
                b.send_raw(big.clone()).await.unwrap();
            }
        };
        tokio::pin!(stuck);
        let wait = |ms| Duration::from_millis(ms);
        assert!(tokio::time::timeout(wait(300), &mut stuck).await.is_err());
        a.send_raw(msg(1)).await.unwrap();
        // How soon the reader runs depends on what else this computer does.
        let first = tokio::select! {
            _ = &mut stuck => panic!("there was room"),
            t = seen_after(&inbound, None) => t,
        };
        assert!(tokio::time::timeout(wait(100), &mut stuck).await.is_err());
        assert_eq!(inbound.last_frame(), Some(first));
        // More than the session can be handed: then "nothing new" means nothing.
        for i in 0..80 {
            a.send_raw(msg(i)).await.unwrap();
        }
        // The reader waits for room, and that counts as hearing the peer now.
        tokio::select! {
            _ = &mut stuck => panic!("there was room"),
            _ = async {
                loop {
                    let t = Instant::now();
                    if inbound.last_frame().unwrap() >= t {
                        break;
                    }
                    tokio::time::sleep(wait(20)).await;
                }
            } => {}
            _ = tokio::time::sleep(wait(10_000)) => panic!("not taken for heard"),
        }
    }

    /// The peer talks on a path that the stuck session has not taken in yet.
    #[tokio::test]
    async fn qrd_inbound_sees_a_path_opened_meanwhile() {
        let (_a, cta, b, ctb) = setup().await;
        let inbound = b.inbound();
        let (x, y) = pair().await;
        let (ha, _pa, _) = cta.auth.spawn_path(x, "new").unwrap();
        let (_hb, _pb, _) = ctb.auth.spawn_path(y, "new").unwrap();
        ha.push_mark(M_START, 1);
        ha.push_data(Bytes::from(vec![0x0a; 64]));
        seen_after(&inbound, None).await;
    }

    #[tokio::test]
    async fn switch_and_back() {
        let (a, cta, b, ctb) = setup().await;
        let first = a.send_id;
        let (id, _pa, _pb) = add_path(&cta, &ctb, "LAN").await;
        let cmd = cta.cmd.clone();
        let (a, b) = exchange(a, b, 200, 50, move || {
            cmd.send(MigCmd::SwitchTo(id)).ok();
        })
        .await;
        let cmd = cta.cmd.clone();
        let (a, b) = exchange(a, b, 200, 20, move || {
            cmd.send(MigCmd::SwitchTo(first)).ok();
        })
        .await;
        assert_eq!(a.send_id, first);
        assert_eq!(b.path_label(), "B0");
    }

    #[tokio::test]
    async fn session_ping_and_ctl() {
        let (mut a, mut cta, mut b, mut ctb) = setup().await;
        cta.cmd.send(MigCmd::SPing(7)).ok();
        cta.cmd.send(MigCmd::Ctl(b"{\"t\":\"req\"}".to_vec())).ok();
        let h = tokio::spawn(async move {
            // The controlled side answers pings and passes control messages on
            // while it reads.
            let _ = tokio::time::timeout(Duration::from_millis(500), b.next()).await;
            b
        });
        let _ = tokio::time::timeout(Duration::from_millis(500), a.next()).await;
        let _b = h.await.unwrap();
        match ctb.ev.recv().await {
            Some(MigEvent::Ctl(v)) => assert_eq!(v, b"{\"t\":\"req\"}"),
            e => panic!("{:?}", e),
        }
        loop {
            match cta.ev.recv().await {
                Some(MigEvent::SPong(7, _)) => break,
                Some(_) => continue,
                None => panic!("no pong"),
            }
        }
    }

    #[tokio::test]
    async fn probe_ping_and_train() {
        let (a, b) = pair().await;
        let (_ha, mut pa, _) = spawn_path(a, "x", false).unwrap();
        let (_hb, _pb, _) = spawn_path(b, "x", false).unwrap();
        assert!(pa.ping(1, 42, 1000));
        match tokio::time::timeout(Duration::from_secs(2), pa.rx.recv()).await {
            Ok(Some(ProbeEv::Pong {
                seq: 1,
                sent_us: 42,
                ..
            })) => {}
            e => panic!("{:?}", e),
        }
        assert!(pa.train(9, 16, 1200));
        let mut n = 0;
        while n < 16 {
            match tokio::time::timeout(Duration::from_secs(2), pa.rx.recv()).await {
                Ok(Some(ProbeEv::Train {
                    id: 9, len: 1200, ..
                })) => n += 1,
                e => panic!("{:?}", e),
            }
        }
    }

    #[tokio::test]
    async fn resume_after_the_session_path_dies() {
        let (a, cta, b, ctb) = setup().await;
        let (id, pa, _pb) = add_path(&cta, &ctb, "Relay").await;
        // Keep the spare path "alive" (it has received nothing yet, but was
        // created just now, which counts).
        assert!(pa.alive());
        let first = a.send_id;
        let (mut a, mut b) = exchange(a, b, 100, 1000, || {}).await;
        // Kill the session path on the controller's side.
        a.paths.retain(|p| p.id() != first);
        let recv_b = tokio::spawn(async move {
            for i in 0..50 {
                let f = tokio::time::timeout(Duration::from_secs(5), b.next())
                    .await
                    .expect("frame in time")
                    .unwrap()
                    .unwrap();
                assert_eq!(f.to_vec(), msg(1000 + i));
                b.send_raw(msg(2000 + i)).await.unwrap();
            }
            b
        });
        // The controller resumes over the spare path.
        cta.cmd.send(MigCmd::Resume(id)).ok();
        for i in 0..50 {
            a.send_raw(msg(1000 + i)).await.unwrap();
        }
        for i in 0..50 {
            let f = tokio::time::timeout(Duration::from_secs(5), a.next())
                .await
                .expect("reply in time")
                .unwrap()
                .unwrap();
            assert_eq!(f.to_vec(), msg(2000 + i));
        }
        let b = recv_b.await.unwrap();
        assert_eq!(a.send_id, id);
        assert_eq!(b.send_id, b.recv_id.unwrap());
    }

    #[tokio::test]
    async fn the_last_message_arrives_after_a_flush() {
        let (mut a, _cta, mut b, _ctb) = setup().await;
        a.send_raw(msg(7)).await.unwrap();
        a.flush(1000).await;
        drop(a);
        let f = tokio::time::timeout(Duration::from_secs(5), b.next())
            .await
            .expect("frame in time")
            .unwrap()
            .unwrap();
        assert_eq!(f.to_vec(), msg(7));
    }

    /// Longest time that a task which wants to run every 10 ms did not: when a test is late, this
    /// tells a busy computer from an answer that never comes.
    #[derive(Clone, Default)]
    struct Pauses(Arc<AtomicU64>);

    impl Pauses {
        fn watch() -> Self {
            let p = Self::default();
            let longest = Arc::downgrade(&p.0);
            tokio::spawn(async move {
                let mut last = Instant::now();
                while let Some(l) = longest.upgrade() {
                    l.fetch_max(last.elapsed().as_millis() as u64, Ordering::SeqCst);
                    last = Instant::now();
                    drop(l);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            p
        }
    }

    /// The controlled side loses its end of the session path; the controller sees that and resumes
    /// over the spare path by itself. With `unread` the closing side has frames it did not read: then
    /// TCP resets the connection instead of ending it, and what is on the way is lost.
    async fn closed_by_the_peer(unread: bool) {
        let pauses = Pauses::watch();
        let (a, mut cta, b, mut ctb) = setup().await;
        let (id, _pa, _pb) = add_path(&cta, &ctb, "Relay").await;
        let first = a.send_id;
        let (mut a, mut b) = exchange(a, b, 60, 1000, || {}).await;
        if unread {
            // More than the reader task passes on before somebody takes it (64 frames).
            for i in 0..100 {
                a.send_raw(msg(400 + i)).await.unwrap();
            }
            a.flush(5000).await;
        }
        let start = if unread { 400 } else { 500 };
        let bfirst = b.send_id;
        b.paths.retain(|p| p.id() != bfirst);
        let recv_b = tokio::spawn(async move {
            for i in start..530 {
                let f = tokio::time::timeout(Duration::from_secs(10), b.next())
                    .await
                    .expect("frame in time")
                    .unwrap()
                    .unwrap();
                assert_eq!(f.to_vec(), msg(i));
                b.send_raw(msg(i + 1000)).await.unwrap();
            }
            b
        });
        for i in 500..530 {
            a.send_raw(msg(i)).await.unwrap();
        }
        for i in start..530 {
            let r = tokio::time::timeout(Duration::from_secs(5), a.next()).await;
            let Ok(f) = r else {
                let events = |c: &mut MigCtl| {
                    let next = || c.ev.try_recv().ok();
                    std::iter::from_fn(next).collect::<Vec<_>>()
                };
                let paths = a.paths.iter().map(|p| {
                    let s = &p.shared;
                    let closed = s.closed.load(Ordering::SeqCst);
                    let queued = s.queued.load(Ordering::SeqCst);
                    format!("{} closed {} queued {}", p.label(), closed, queued)
                });
                panic!(
                    "no reply {}: suspended {:?}, paths {:?}, events {:?}, of the peer {:?}, pause {:?} ms",
                    i,
                    a.suspend.as_ref().map(|s| (s.since.elapsed(), s.via)),
                    paths.collect::<Vec<_>>(),
                    events(&mut cta),
                    events(&mut ctb),
                    pauses.0
                );
            };
            assert_eq!(f.unwrap().unwrap().to_vec(), msg(i + 1000));
        }
        let _b = recv_b.await.unwrap();
        assert_ne!(a.send_id, first);
        assert_eq!(a.send_id, id);
    }

    #[tokio::test]
    async fn resume_by_itself_when_the_peer_closes_the_path() {
        closed_by_the_peer(false).await;
    }

    #[tokio::test]
    async fn resume_by_itself_when_the_peer_resets_the_path() {
        closed_by_the_peer(true).await;
    }

    /// As in the program, where the tasks of a path run on several threads. QRD_TEST_MIG_ROUNDS: more
    /// rounds, to look for something rare.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn resume_by_itself_again_and_again() {
        let rounds = std::env::var("QRD_TEST_MIG_ROUNDS").ok();
        let rounds = rounds.and_then(|n| n.parse().ok()).unwrap_or(6);
        for n in 0..rounds {
            closed_by_the_peer(n % 2 == 0).await;
        }
    }

    /// The answer to a RESUME must be written before the QSST, however the writer comes to look at its
    /// queues: here it looks at the session's queue first, as if both had come after its look at the
    /// other one.
    #[tokio::test]
    async fn resume_is_answered_before_the_session_starts() {
        let (_a, _cta, mut b, _ctb) = setup().await;
        let (x, _y) = pair().await;
        let (mut via, _p, _) = spawn_path(x, "Relay", false).unwrap();
        // The test is the writer.
        let (q_tx, mut q) = mpsc::unbounded_channel();
        let (prio_tx, mut prio) = mpsc::unbounded_channel();
        via.q = q_tx;
        via.prio = prio_tx;
        let id = via.id();
        b.paths.push(via);
        b.send_raw(msg(1)).await.unwrap();
        assert!(b.accept_resume(id, 1, 0).is_none());

        let mut order = Vec::new();
        while let Ok(item) = q.try_recv() {
            order.push(match item {
                QItem::Ctl(f) => f[0],
                QItem::Mark(tag, 1) if tag == M_START => b'S',
                QItem::Mark(..) => b'?',
                QItem::Data(_) => b'D',
            });
        }
        assert_eq!(order, [C_RESUME_ACK, b'S', b'D']);
        assert!(prio.try_recv().is_err());
    }

    #[tokio::test]
    async fn many_switches_under_load() {
        let (mut a, cta, mut b, ctb) = setup().await;
        let first = a.send_id;
        let (id, _pa, _pb) = add_path(&cta, &ctb, "LAN").await;
        for round in 0..6u32 {
            let to = if round % 2 == 0 { id } else { first };
            let cmd = cta.cmd.clone();
            let r = exchange(a, b, 120, 10 + round * 7, move || {
                cmd.send(MigCmd::SwitchTo(to)).ok();
            })
            .await;
            a = r.0;
            b = r.1;
            assert_eq!(a.send_id, to, "round {}", round);
        }
    }

    /// A raw framed end (no migration) for injecting frames.
    fn raw(s: crate::Stream) -> FramedStream {
        match s {
            crate::Stream::Tcp(fs) => fs,
            _ => unreachable!(),
        }
    }

    async fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        f()
    }

    #[tokio::test]
    async fn short_frames_on_a_session_path_are_dropped() {
        let (a, b) = pair().await;
        let (mut h, _p, _) = spawn_path(a, "s", true).unwrap();
        let mut peer = raw(b);
        // A ping and a RESUME sent out of turn on a session-mode path.
        let mut ping = BytesMut::new();
        ping.put_u8(C_PING);
        ping.put_u32(1);
        ping.put_u64(2);
        peer.send_bytes(ping.freeze()).await.unwrap();
        peer.send_bytes(resume_frame(C_RESUME, 1, 0)).await.unwrap();
        peer.send_bytes(Bytes::from_static(&[C_KEEP]))
            .await
            .unwrap();
        // Then something sealed-sized: that one is a session frame.
        peer.send_bytes(Bytes::from(vec![9u8; MIN_SEALED]))
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_secs(2), h.rx.recv()).await {
            Ok(Some(PathIn::Frame(f))) => assert_eq!(f.len(), MIN_SEALED),
            e => panic!("{:?}", e),
        }
        // No pong went back for the ping.
        assert!(peer.next_timeout(200).await.is_none());
    }

    #[tokio::test]
    async fn no_control_frames_on_our_send_path() {
        let (a, b) = pair().await;
        let (h, p, _) = spawn_path(a, "s", true).unwrap();
        let mut peer = raw(b);
        assert!(p.sending());
        assert!(!p.ping(1, 0, 13));
        assert!(!p.train(1, 8, 100));
        assert!(!p.keepalive());
        assert!(!h.push_prio(resume_frame(C_RESUME, 1, 0)));
        // After our QSWO the path is a control path again ...
        h.push_mark(M_SWITCH_OUT, 1);
        assert!(wait_until(|| !p.sending()).await);
        assert!(p.ping(5, 0, 13));
        // ... and after a QSST a session path.
        h.push_mark(M_START, 2);
        assert!(wait_until(|| p.sending()).await);
        assert!(!p.ping(6, 0, 13));
        let mut got = Vec::new();
        while let Some(Ok(f)) = peer.next_timeout(300).await {
            got.push(f.to_vec());
        }
        assert_eq!(got.len(), 3, "{:?}", got);
        assert_eq!(&got[0][..4], M_SWITCH_OUT);
        assert_eq!(got[1][0], C_PING);
        assert_eq!(&got[2][..4], M_START);
    }

    #[tokio::test]
    async fn new_path_gets_no_pings_while_the_switch_completes() {
        let (mut a, cta, mut b, ctb) = setup().await;
        let (id, pa, _pb) = add_path(&cta, &ctb, "LAN").await;
        cta.cmd.send(MigCmd::SwitchTo(id)).ok();
        // Process the command and push a frame behind the QSST, but do not
        // let the controlled side mirror yet.
        let _ = a.next_timeout(50).await;
        a.send_raw(msg(1)).await.unwrap();
        assert_eq!(a.send_id, id);
        assert!(wait_until(|| pa.sending()).await);
        // The path finder's keep-alive ping is refused, and a resume over the
        // send path is too.
        assert!(!pa.ping(u32::MAX, 0, 13));
        cta.cmd.send(MigCmd::Resume(id)).ok();
        let _ = a.next_timeout(50).await;
        assert!(a.suspend.is_none());
        // The session carries on.
        let f = tokio::time::timeout(Duration::from_secs(2), b.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(f.to_vec(), msg(1));
        let (a, b) = exchange(a, b, 50, 1000, || {}).await;
        assert_eq!(a.send_id, id);
        assert_eq!(b.send_id, id_of(&b, "LAN"));
    }

    fn id_of(m: &MigStream, label: &str) -> u32 {
        m.paths.iter().find(|p| p.label() == label).unwrap().id()
    }

    #[tokio::test]
    async fn train_requests_are_bounded() {
        let (a, b) = pair().await;
        let (_h, p, _) = spawn_path(a, "c", false).unwrap();
        let mut peer = raw(b);
        let mut req = BytesMut::new();
        req.put_u8(C_TRAIN_REQ);
        req.put_u32(1);
        req.put_u16(u16::MAX);
        req.put_u16(u16::MAX);
        let req = req.freeze();
        // Also flood pings, each answered by a pong.
        let mut ping = BytesMut::new();
        ping.put_u8(C_PING);
        ping.put_u32(1);
        ping.put_u64(2);
        let ping = ping.freeze();
        for _ in 0..2000 {
            peer.send_bytes(req.clone()).await.unwrap();
            peer.send_bytes(ping.clone()).await.unwrap();
        }
        // The peer reads nothing: what is queued here must stay bounded.
        for _ in 0..30 {
            assert!(p.shared.prio_queued.load(Ordering::SeqCst) <= PRIO_LIMIT);
            assert!(
                p.shared.train_queued.load(Ordering::SeqCst)
                    <= TRAIN_MAX_FRAMES as usize * TRAIN_MAX_SIZE as usize
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!p.closed());
    }

    #[tokio::test]
    async fn forged_start_on_a_spare_path_does_not_break_the_session() {
        let (a, _cta, b, ctb) = setup().await;
        let (x, y) = pair().await;
        let (hb, _pb, _) = spawn_path(x, "spare", false).unwrap();
        ctb.cmd.send(MigCmd::AddPath(hb)).ok();
        let mut attacker = raw(y);
        attacker.send_bytes(marker(M_START, 7)).await.unwrap();
        for _ in 0..100 {
            attacker
                .send_bytes(Bytes::from(vec![0x55u8; 64]))
                .await
                .unwrap();
        }
        attacker
            .send_bytes(resume_frame(C_RESUME, 99, 0))
            .await
            .unwrap();
        let (a, b) = exchange(a, b, 200, 1000, || {}).await;
        assert_eq!(Some(a.send_id), a.recv_id);
        assert_eq!(Some(b.send_id), b.recv_id);
        assert!(b.suspend.is_none());
    }

    #[test]
    fn markers_cannot_be_sealed_frames() {
        assert_eq!(marker(M_START, 3).len(), MARKER_LEN);
        assert!(MARKER_LEN < secretbox::MACBYTES);
        assert_eq!(
            parse_marker(&marker(M_SWITCH_OUT, 9), M_SWITCH_OUT),
            Some(9)
        );
        assert_eq!(parse_marker(&marker(M_SWITCH_OUT, 9), M_START), None);
    }

    // -- b39: authenticated control frames -----------------------------------

    async fn setup_v(v: u32) -> (MigStream, MigCtl, MigStream, MigCtl) {
        let (a, cta, b, ctb) = setup().await;
        assert_eq!(cta.set_version(v), v >= AUTH_VERSION);
        assert_eq!(ctb.set_version(v), v >= AUTH_VERSION);
        (a, cta, b, ctb)
    }

    async fn add_session_path(
        cta: &MigCtl,
        ctb: &MigCtl,
        label: &str,
    ) -> (u32, ProbeHandle, ProbeHandle) {
        let (a, b) = pair().await;
        let (ha, pa, _) = cta.auth.spawn_path(a, label).unwrap();
        let (hb, pb, _) = ctb.auth.spawn_path(b, label).unwrap();
        let id = ha.id();
        cta.cmd.send(MigCmd::AddPath(ha)).ok();
        ctb.cmd.send(MigCmd::AddPath(hb)).ok();
        (id, pa, pb)
    }

    /// Controller-side and controlled-side authentication for one session key.
    fn auth_states() -> (Arc<AuthState>, Arc<AuthState>) {
        let key = secretbox::gen_key();
        let c = Arc::new(AuthState::new(&key.0, true));
        let h = Arc::new(AuthState::new(&key.0, false));
        c.on.store(true, Ordering::SeqCst);
        h.on.store(true, Ordering::SeqCst);
        (c, h)
    }

    async fn auth_path(
        auth: &Arc<AuthState>,
        session: bool,
    ) -> (PathHandle, ProbeHandle, FramedStream) {
        let (a, b) = pair().await;
        let (h, p, _) = spawn_framed(raw(a), "p", session, Some(auth.clone()));
        (h, p, raw(b))
    }

    async fn nothing_in(h: &mut PathHandle) {
        let r = tokio::time::timeout(Duration::from_millis(200), h.rx.recv()).await;
        assert!(r.is_err(), "unexpected {:?}", r);
    }

    #[test]
    fn version_negotiation() {
        assert_eq!(VERSION, 2);
        assert_eq!(negotiate(0), 0);
        // A b32–b38 peer announces 1: the session runs as before.
        assert_eq!(negotiate(1), 1);
        assert_eq!(negotiate(2), 2);
        assert_eq!(negotiate(9), VERSION);
    }

    #[tokio::test]
    async fn authenticated_switch_and_resume() {
        let (a, cta, b, ctb) = setup_v(AUTH_VERSION).await;
        assert!(cta.auth.active() && ctb.auth.active());
        let first = a.send_id;
        let (id, _pa, _pb) = add_session_path(&cta, &ctb, "LAN").await;
        let cmd = cta.cmd.clone();
        let (mut a, b) = exchange(a, b, 300, 100, move || {
            cmd.send(MigCmd::SwitchTo(id)).ok();
        })
        .await;
        assert_eq!(a.send_id, id);
        assert_eq!(b.path_label(), "LAN");
        // The new session path dies; the controller resumes over the first
        // one (authenticated RESUME, RESUME_ACK and QSST).
        a.paths.retain(|p| p.id() != id);
        cta.cmd.send(MigCmd::Resume(first)).ok();
        let (a, b) = exchange(a, b, 100, 1000, || {}).await;
        assert_eq!(a.send_id, first);
        assert_eq!(b.path_label(), "B0");
    }

    #[tokio::test]
    async fn forged_frames_are_ignored_when_authenticated() {
        let (a, cta, b, ctb) = setup_v(AUTH_VERSION).await;
        // A spare path whose far end the attacker holds.
        let (x, y) = pair().await;
        let (hb, _pb, _) = ctb.auth.spawn_path(x, "spare").unwrap();
        ctb.cmd.send(MigCmd::AddPath(hb)).ok();
        let mut attacker = raw(y);
        // The epoch the next real switch will use, then garbage; a RESUME;
        // the same as 40-byte frames with a made-up trailer; a ping.
        attacker.send_bytes(marker(M_START, 1)).await.unwrap();
        for _ in 0..50 {
            attacker
                .send_bytes(Bytes::from(vec![0x55u8; 64]))
                .await
                .unwrap();
        }
        attacker
            .send_bytes(resume_frame(C_RESUME, 99, 0))
            .await
            .unwrap();
        let mut fake = BytesMut::from(&marker(M_START, 1)[..]);
        fake.put_bytes(7, CTL_TRAILER);
        attacker.send_bytes(fake.freeze()).await.unwrap();
        let mut fake = BytesMut::from(&resume_frame(C_RESUME, 99, 0)[..]);
        fake.put_bytes(7, CTL_TRAILER);
        attacker.send_bytes(fake.freeze()).await.unwrap();
        let mut ping = BytesMut::new();
        ping.put_u8(C_PING);
        ping.put_u32(1);
        ping.put_u64(2);
        attacker.send_bytes(ping.freeze()).await.unwrap();
        // A real switch to a real spare still works, in order.
        let (id, _pa, _pb2) = add_session_path(&cta, &ctb, "LAN").await;
        let cmd = cta.cmd.clone();
        let (a, b) = exchange(a, b, 200, 50, move || {
            cmd.send(MigCmd::SwitchTo(id)).ok();
        })
        .await;
        assert_eq!(a.send_id, id);
        assert_eq!(Some(a.send_id), a.recv_id);
        assert_eq!(b.path_label(), "LAN");
        assert_eq!(Some(b.send_id), b.recv_id);
        assert!(b.suspend.is_none());
        assert!(b.pending_resume.is_none());
        assert_eq!(b.resumed_epoch, 0);
        // Nothing was answered (no pong).
        assert!(attacker.next_timeout(200).await.is_none());
    }

    #[tokio::test]
    async fn switch_out_on_a_session_path_must_verify() {
        let (c, h) = auth_states();
        let (other, _) = auth_states();
        let (mut path, probe, mut peer) = auth_path(&h, true).await;
        // A version 1 QSWO: dropped.
        peer.send_bytes(marker(M_SWITCH_OUT, 1)).await.unwrap();
        nothing_in(&mut path).await;
        // Sealed with another session's key: taken for session data.
        peer.send_bytes(other.seal(&marker(M_SWITCH_OUT, 1), &[1; 8], 1))
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_secs(2), path.rx.recv()).await {
            Ok(Some(PathIn::Frame(f))) => assert_eq!(f.len(), MARKER_LEN + CTL_TRAILER),
            e => panic!("{:?}", e),
        }
        assert!(probe.in_session());
        // Reflected (the controlled side's own direction): session data too.
        peer.send_bytes(h.seal(&marker(M_SWITCH_OUT, 1), &[1; 8], 1))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), path.rx.recv()).await,
            Ok(Some(PathIn::Frame(_)))
        ));
        // A genuine one switches the path to control mode.
        let qswo = c.seal(&marker(M_SWITCH_OUT, 1), &[1; 8], 1);
        peer.send_bytes(qswo.clone()).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(2), path.rx.recv()).await {
            Ok(Some(PathIn::SwitchOut(1))) => {}
            e => panic!("{:?}", e),
        }
        assert!(!probe.in_session());
        // Replayed: ignored.
        peer.send_bytes(qswo).await.unwrap();
        nothing_in(&mut path).await;
    }

    #[tokio::test]
    async fn captured_frames_do_not_replay() {
        let (c, h) = auth_states();
        // The controller's end of a path, read raw: what goes on the wire.
        let (src, _sp, mut tap) = auth_path(&c, false).await;
        assert!(src.push_prio(resume_frame(C_RESUME, 5, 10)));
        assert!(src.push_mark(M_START, 6));
        let resume = tap.next_timeout(2000).await.unwrap().unwrap().freeze();
        let start = tap.next_timeout(2000).await.unwrap().unwrap().freeze();
        assert_eq!(resume.len(), 13 + CTL_TRAILER);
        assert_eq!(start.len(), MARKER_LEN + CTL_TRAILER);
        // Two paths on the controlled side of the same session.
        let (mut p1, probe1, mut f1) = auth_path(&h, false).await;
        let (mut p2, probe2, mut f2) = auth_path(&h, false).await;
        f1.send_bytes(resume.clone()).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(2), p1.rx.recv()).await {
            Ok(Some(PathIn::Resume { epoch: 5, last: 10 })) => {}
            e => panic!("{:?}", e),
        }
        // Again on the same path, and on another path: refused.
        f1.send_bytes(resume.clone()).await.unwrap();
        nothing_in(&mut p1).await;
        f2.send_bytes(resume.clone()).await.unwrap();
        f2.send_bytes(start.clone()).await.unwrap();
        nothing_in(&mut p2).await;
        assert!(!probe2.in_session());
        // Another epoch spliced in: the mac fails.
        let mut altered = BytesMut::from(&resume[..]);
        altered[4] ^= 1;
        f2.send_bytes(altered.freeze()).await.unwrap();
        nothing_in(&mut p2).await;
        // Reflected to the controller: refused.
        let (mut back, _bp, mut fb) = auth_path(&c, false).await;
        fb.send_bytes(resume.clone()).await.unwrap();
        nothing_in(&mut back).await;
        // The QSST in order on its own path: accepted.
        f1.send_bytes(start).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(2), p1.rx.recv()).await {
            Ok(Some(PathIn::Start(6))) => {}
            e => panic!("{:?}", e),
        }
        assert!(probe1.in_session());
    }

    #[tokio::test]
    async fn authenticated_ping_and_train() {
        let (c, h) = auth_states();
        let (a, b) = pair().await;
        let (_ha, mut pa, _) = spawn_framed(raw(a), "x", false, Some(c));
        let (_hb, _pb, _) = spawn_framed(raw(b), "x", false, Some(h));
        assert!(pa.ping(1, 42, 1000));
        match tokio::time::timeout(Duration::from_secs(2), pa.rx.recv()).await {
            Ok(Some(ProbeEv::Pong {
                seq: 1,
                sent_us: 42,
                ..
            })) => {}
            e => panic!("{:?}", e),
        }
        assert!(pa.keepalive());
        assert!(pa.train(9, 16, 1200));
        let mut n = 0;
        while n < 16 {
            match tokio::time::timeout(Duration::from_secs(2), pa.rx.recv()).await {
                // The wire size the train asked for.
                Ok(Some(ProbeEv::Train {
                    id: 9, len: 1200, ..
                })) => n += 1,
                e => panic!("{:?}", e),
            }
        }
    }

    #[tokio::test]
    async fn version_1_session_is_unchanged() {
        let (a, cta, b, ctb) = setup_v(1).await;
        assert!(!cta.auth.active() && !ctb.auth.active());
        // Plain b38 frames on a spare path of such a session are answered
        // the b38 way.
        let (x, y) = pair().await;
        let (_hx, _px, _) = ctb.auth.spawn_path(x, "spare").unwrap();
        let mut peer = raw(y);
        let mut ping = BytesMut::new();
        ping.put_u8(C_PING);
        ping.put_u32(3);
        ping.put_u64(4);
        peer.send_bytes(ping.freeze()).await.unwrap();
        let pong = peer.next_timeout(2000).await.unwrap().unwrap();
        assert_eq!(pong.len(), 13);
        assert_eq!(pong[0], C_PONG);
        // Switch and resume as before.
        let first = a.send_id;
        let (id, _pa, _pb) = add_session_path(&cta, &ctb, "LAN").await;
        let cmd = cta.cmd.clone();
        let (mut a, b) = exchange(a, b, 200, 60, move || {
            cmd.send(MigCmd::SwitchTo(id)).ok();
        })
        .await;
        assert_eq!(a.send_id, id);
        a.paths.retain(|p| p.id() != id);
        cta.cmd.send(MigCmd::Resume(first)).ok();
        let (a, b) = exchange(a, b, 80, 1000, || {}).await;
        assert_eq!(a.send_id, first);
        assert_eq!(b.path_label(), "B0");
    }

    /// A version 2 session plus a spare path on the controlled side whose
    /// far end the test drives as the controller would.
    async fn session_with_raw_spare() -> (
        MigStream,
        MigCtl,
        MigStream,
        MigCtl,
        u32,
        FramedStream,
        Arc<AuthState>,
    ) {
        let key = secretbox::gen_key();
        let (x, y) = pair().await;
        let (ca, cta) = MigStream::wrap(secured(x, &key), "A0", true).unwrap();
        let (cb, ctb) = MigStream::wrap(secured(y, &key), "B0", false).unwrap();
        assert!(cta.set_version(AUTH_VERSION) && ctb.set_version(AUTH_VERSION));
        let (x, y) = pair().await;
        let (hb, _pb, _) = ctb.auth.spawn_path(x, "spare").unwrap();
        let spare = hb.id();
        ctb.cmd.send(MigCmd::AddPath(hb)).ok();
        let c = Arc::new(AuthState::new(&key.0, true));
        c.on.store(true, Ordering::SeqCst);
        let (a, b) = exchange(ca, cb, 20, 1000, || {}).await;
        (a, cta, b, ctb, spare, raw(y), c)
    }

    #[tokio::test]
    async fn resume_waits_while_the_session_path_is_healthy() {
        let (mut a, _cta, mut b, _ctb, spare, mut ctl_end, c) = session_with_raw_spare().await;
        let bfirst = b.send_id;
        let resume = c.seal(&resume_frame(C_RESUME, 1, a.enc.received), &[3; 8], 1);
        ctl_end.send_bytes(resume).await.unwrap();
        // The session keeps flowing to the controlled side: held.
        for i in 0..12 {
            a.send_raw(msg(i)).await.unwrap();
            let f = b.next_timeout(1000).await.unwrap().unwrap();
            assert_eq!(f.to_vec(), msg(i));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(b.send_id, bfirst);
        assert!(b.pending_resume.is_some());
        assert_eq!(b.resumed_epoch, 0);
        // Then it goes quiet, and the held resume is acted on.
        let t = Instant::now();
        while b.send_id == bfirst && t.elapsed() < Duration::from_secs(4) {
            let _ = b.next_timeout(100).await;
        }
        assert_eq!(b.send_id, spare);
        assert!(b.pending_resume.is_none());
        assert_eq!(b.resumed_epoch, 1);
        // The acknowledgement comes back authenticated, then the QSST.
        let mut rx = RxAuth::default();
        let ack = ctl_end.next_timeout(2000).await.unwrap().unwrap();
        match c.verify(&mut rx, &ack) {
            Verified::Fresh(n) => {
                assert_eq!(ack[0], C_RESUME_ACK);
                assert_eq!(be_u32(&ack[1..5]), 1);
                assert_eq!(n, 13);
            }
            _ => panic!("ack does not verify"),
        }
        let start = ctl_end.next_timeout(2000).await.unwrap().unwrap();
        assert!(matches!(
            c.verify(&mut rx, &start),
            Verified::Fresh(MARKER_LEN)
        ));
        assert_eq!(&start[..4], M_START);
    }

    #[tokio::test]
    async fn resume_is_taken_at_once_after_a_quiet_ping() {
        let (mut a, cta, mut b, _ctb, spare, mut ctl_end, c) = session_with_raw_spare().await;
        // The controller hears nothing (one direction broken) and asks.
        cta.cmd.send(MigCmd::SPing(QUIET_PING | 1)).ok();
        let _ = a.next_timeout(50).await;
        let _ = b.next_timeout(200).await;
        assert!(b.quiet_ping_at.is_some());
        let resume = c.seal(&resume_frame(C_RESUME, 1, a.enc.received), &[4; 8], 1);
        ctl_end.send_bytes(resume).await.unwrap();
        let _ = b.next_timeout(300).await;
        assert!(b.pending_resume.is_none());
        assert_eq!(b.send_id, spare);
    }

    #[test]
    fn ring_reports_gaps() {
        let mut r = Ring::new();
        for s in 5..10u64 {
            r.push(s, Bytes::from(vec![0u8; 10]), false);
        }
        assert_eq!(r.after(7).unwrap().len(), 2);
        assert_eq!(r.after(4).unwrap().len(), 5);
        assert!(r.after(2).is_none());
        assert_eq!(r.after(9).unwrap().len(), 0);
    }
}
