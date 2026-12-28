//! QRDesk 1.0 b32: find a better path while the session runs, and
//! move the session to it (`hbb_common::qrd_mig` moves the frames).
//!
//! The session starts on whatever path came up first. Three seconds after
//! that, and again when the local network changes, when the session path gets
//! slow, or every ten minutes while it is not on a same-subnet path, the
//! controller asks the controlled side (inside the encrypted session) for
//! fresh private-address candidates, connects to them, and measures them:
//! loss and round trip with a ping burst, then the bottleneck bandwidth with
//! back-to-back trains. The session path itself is measured with session
//! pings and its received byte rate. If a candidate is clearly better -- or
//! a direct path is no worse than the relay -- the session switches, watches
//! the next 15 s, and switches back (remembering the loser for 24 h) if they
//! were worse. One spare path is kept warm for a resume when the session path
//! breaks. The winning kind of path is remembered per peer and network (7
//! days) so the next connection starts on it without measuring first.
//!
//! The controlled side only answers: it opens a short-lived candidate
//! listener per request and hands accepted connections to the session.
//!
//! A session pinned to the relay (`qrd-path-prefer=relay`, or a forced-relay
//! connection) is never moved off it: no rounds are run for it.
//!
//! 会话进行中寻找更好的路径，并把会话搬过去（搬帧在 `hbb_common::qrd_mig`）。
//!
//! 会话先在最先连通的路径上开始。3 秒后，以及本地网络变化、路径变慢、或不在同一子网时每十分钟，
//! 控制端经已加密的会话向被控端要候选地址，连上后测丢包、往返时间和瓶颈带宽。候选明显更好，或者
//! 直连不比中继差，就切换过去；接着观察 15 秒，变差了就切回，并把输掉的地址避让 24 小时。
//! 始终留一条备用路径保温，会话路径断了就从它续上。胜出的路径类型按“对端 + 网络”记 7 天，下次
//! 连接直接用。
//!
//! 被控端只应答：每次请求开一个短时的候选监听，把收到的连接交给会话。
//! 固定走中继的会话（`qrd-path-prefer=relay` 或强制中继）绝不搬离中继。

use crate::qrd_diag::{Diag, PathEvent, PathRow};
use hbb_common::{
    config::Config,
    log,
    qrd_mig::{self, MigCmd, MigCtl, MigEvent, ProbeEv, ProbeHandle},
    tokio::{
        self,
        time::{sleep, timeout},
    },
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Kill switch: `qrd-path-migrate = N` turns migration off on this side.
pub fn enabled() -> bool {
    Config::get_option("qrd-path-migrate") != "N"
}

/// The migration version this side announces (0 when turned off).
pub fn version() -> u32 {
    if enabled() {
        qrd_mig::VERSION
    } else {
        0
    }
}

const FIRST_ROUND_AFTER: Duration = Duration::from_secs(3);
/// `why` of the round after a local network change.
const WHY_NET_CHANGED: &str = "local network changed";
const ROUND_EVERY: Duration = Duration::from_secs(10 * 60);
const MIN_ROUND_GAP: Duration = Duration::from_secs(60);
const MIN_SWITCH_GAP: Duration = Duration::from_secs(120);
const OBSERVE_FOR: Duration = Duration::from_secs(15);
const AVOID_FOR: Duration = Duration::from_secs(24 * 3600);
/// A quiet session path is asked for a pong after this long ...
const SILENCE_PING: Duration = Duration::from_millis(1000);
/// ... and resumed over the spare when even that brings nothing back.
///
/// 会话路径安静这么久、连 pong 也没有，就从备用路径续上。
const SILENCE_RESUME: Duration = Duration::from_millis(3000);
/// How long a switch may take to complete in both directions.
const SWITCH_WAIT: Duration = Duration::from_secs(3);
/// Session pings sent by the silence check carry this bit (not measured; the
/// controlled side also reads it as "the controller hears nothing").
const QUIET_PING: u32 = qrd_mig::QUIET_PING;
const KEEPALIVE_EVERY: Duration = Duration::from_secs(3);
const OFFER_WAIT: Duration = Duration::from_secs(3);
const CONNECT_WAIT: Duration = Duration::from_millis(2500);
const PROBE_COUNT: u32 = 160;
const PROBE_SIZE: usize = 1000;
const PROBE_GAP: Duration = Duration::from_micros(2500);
const TRAIN_FRAMES: u16 = 64;
const TRAIN_SIZE: u16 = 1200;
const TRAINS: u32 = 3;
/// Most measurement traffic one session may spend.
const PROBE_BUDGET: u64 = 20 << 20;

/// Path classes, best first. They are compared with `<`, so the order matters.
///
/// 路径类别，越靠前越好；比较大小就是比较优劣，顺序不能改。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A private candidate on one of our own subnets.
    SameSubnet = 0,
    /// A private candidate reached through a router (another subnet, a VPN).
    Routed = 1,
    /// A path the session started on that is not relayed.
    Direct = 2,
    /// Through the relay server (or a WebSocket).
    Relay = 3,
}

/// Tells the session UI that the session now runs on another path (13 P1):
/// `(kind, path)`, kind `switched` (kept after the observation window) or
/// `resumed` (moved to the spare after the session path went quiet); path
/// `private`, `direct` or `relay`, the names the quality bar uses.
pub type PathNotify = Box<dyn Fn(&'static str, &'static str) + Send + Sync>;

impl Class {
    /// The quality bar's name for a path of this class.
    pub fn ui_name(&self) -> &'static str {
        match self {
            Class::SameSubnet | Class::Routed => "private",
            Class::Direct => "direct",
            Class::Relay => "relay",
        }
    }

    /// The class in the server's count, see `qrd_path_stat`.
    fn key(&self) -> &'static str {
        match self {
            Class::SameSubnet => "same_subnet",
            Class::Routed => "routed",
            Class::Direct => "direct",
            Class::Relay => "relay",
        }
    }

    /// The class as written in the log.
    fn name(&self) -> &'static str {
        match self {
            Class::SameSubnet => "same-subnet",
            Class::Routed => "routed private",
            Class::Direct => "direct",
            Class::Relay => "relay",
        }
    }
}

/// Class of the path a session started on, from its label alone (when its
/// address is not known). QRD (doc 29c C-5): a private candidate (`LAN`,
/// `LAN-UDP`) is at least Routed; it used to count as Direct, so a routed
/// spare (a VPN) looked like a better class than a same-subnet session.
pub fn class_of_label(label: &str) -> Class {
    if label.starts_with("Relay") || label == "WebSocket" {
        Class::Relay
    } else if label.starts_with("LAN") {
        Class::Routed
    } else {
        Class::Direct
    }
}

/// QRD (doc 29c C-5): class of the path a session started on, from its label
/// and the address it went to: a private address is same-subnet or routed like
/// a candidate (this covers the server's `is_local` LAN connection, labelled
/// `TCP`), a relay stays a relay, anything else is direct.
///
/// 会话起始路径的类别，由标签和对端地址得出：内网地址按是否同一子网区分（服务端 `is_local` 的
/// 局域网连接标签是 `TCP`，也在此列），中继始终是中继，其余为直连。
pub fn first_class(label: &str, addr: Option<SocketAddr>) -> Class {
    first_class_with(label, addr, crate::qrd_candidates::on_link)
}

/// [`first_class`] with the same-subnet check as a parameter (tests).
fn first_class_with(
    label: &str,
    addr: Option<SocketAddr>,
    on_link: impl Fn(std::net::IpAddr) -> bool,
) -> Class {
    if label.starts_with("Relay") || label == "WebSocket" {
        return Class::Relay;
    }
    match addr {
        Some(a) if crate::qrd_candidates::is_private_candidate(a.ip()) => {
            if on_link(a.ip()) {
                Class::SameSubnet
            } else {
                Class::Routed
            }
        }
        Some(_) => Class::Direct,
        None => class_of_label(label),
    }
}

/// Class of a private candidate address.
pub fn class_of_addr(addr: &SocketAddr) -> Class {
    if crate::qrd_candidates::on_link(addr.ip()) {
        Class::SameSubnet
    } else {
        Class::Routed
    }
}

// ---------------------------------------------------------------------------
// Measurements

/// Round-trip statistics of one ping burst.
#[derive(Clone, Debug, Default)]
pub struct Rtt {
    /// Pings sent.
    pub sent: u32,
    /// Distinct pongs received.
    pub got: u32,
    /// Fastest round trip, ms.
    pub min_ms: f32,
    /// Median round trip, ms.
    pub p50_ms: f32,
    /// 90th-percentile round trip, ms.
    pub p90_ms: f32,
}

impl Rtt {
    /// Fraction of pings lost (1.0 when nothing was sent).
    pub fn loss(&self) -> f32 {
        if self.sent == 0 {
            1.0
        } else {
            1.0 - self.got as f32 / self.sent as f32
        }
    }

    /// Summary of `sent` pings and the round trips (ms) of those answered:
    /// min / median / 90th percentile by nearest rank.
    fn from_samples(sent: u32, mut v: Vec<f32>) -> Self {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let pick = |q: f32| -> f32 {
            if v.is_empty() {
                0.0
            } else {
                v[((v.len() - 1) as f32 * q).round() as usize]
            }
        };
        Self {
            sent,
            got: v.len() as u32,
            min_ms: pick(0.0),
            p50_ms: pick(0.5),
            p90_ms: pick(0.9),
        }
    }

    /// One log line: loss and round-trip percentiles.
    fn show(&self) -> String {
        format!(
            "loss {:.1}% ({}/{}), rtt min {:.0} / p50 {:.0} / p90 {:.0} ms",
            self.loss() * 100.0,
            self.sent - self.got,
            self.sent,
            self.min_ms,
            self.p50_ms,
            self.p90_ms
        )
    }
}

fn now_us(base: Instant) -> u64 {
    base.elapsed().as_micros() as u64
}

/// Ping burst on a spare path (the peer's reader answers).
async fn probe_rtt(p: &mut ProbeHandle, count: u32, size: usize, gap: Duration) -> Rtt {
    while p.rx.try_recv().is_ok() {}
    let base = Instant::now();
    let mut samples = Vec::with_capacity(count as usize);
    let mut seen = std::collections::HashSet::new();
    let mut next_send = Instant::now();
    let mut sent = 0;
    let end_wait = |sent_all_at: Option<Instant>| sent_all_at.map(|t| t + Duration::from_secs(1));
    let mut sent_all_at = None;
    loop {
        if sent < count && Instant::now() >= next_send {
            if !p.ping(sent, now_us(base), size) {
                break;
            }
            sent += 1;
            next_send += gap;
            if sent == count {
                sent_all_at = Some(Instant::now());
            }
            continue;
        }
        let wake = if sent < count {
            next_send
        } else {
            match end_wait(sent_all_at) {
                Some(t) => t,
                None => break,
            }
        };
        if samples.len() as u32 >= count || (sent >= count && Instant::now() >= wake) {
            break;
        }
        let left = wake.saturating_duration_since(Instant::now());
        match timeout(left, p.rx.recv()).await {
            Ok(Some(ProbeEv::Pong { seq, sent_us, at })) => {
                if seq < count && seen.insert(seq) {
                    let rtt = at.duration_since(base).as_micros() as i64 - sent_us as i64;
                    samples.push(rtt.max(0) as f32 / 1000.0);
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {}
        }
    }
    Rtt::from_samples(sent, samples)
}

/// Bottleneck bandwidth (bit/s) from back-to-back trains the peer sends; the
/// median of `trains` dispersion estimates.
async fn probe_bandwidth(p: &mut ProbeHandle, trains: u32, n: u16, size: u16) -> Option<f64> {
    let mut est = Vec::new();
    for t in 0..trains {
        while p.rx.try_recv().is_ok() {}
        let id = 0x7000 + t;
        if !p.train(id, n, size) {
            return None;
        }
        let mut first: Option<Instant> = None;
        let mut last: Option<Instant> = None;
        let mut got = 0u32;
        let mut bytes = 0usize;
        let deadline = Instant::now() + Duration::from_secs(2);
        while got < n as u32 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match timeout(left, p.rx.recv()).await {
                Ok(Some(ProbeEv::Train { id: i, len, at, .. })) if i == id => {
                    if first.is_none() {
                        first = Some(at);
                    } else {
                        bytes += len;
                    }
                    last = Some(at);
                    got += 1;
                }
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(_) => break,
            }
        }
        if let (Some(f), Some(l)) = (first, last) {
            let secs = l.duration_since(f).as_secs_f64();
            if got >= (n as u32) / 2 && secs > 0.0 {
                est.push(bytes as f64 * 8.0 / secs);
            }
        }
        sleep(Duration::from_millis(50)).await;
    }
    if est.is_empty() {
        return None;
    }
    est.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Some(est[est.len() / 2])
}

fn mbps(bps: f64) -> String {
    format!("{:.1} Mbit/s", bps / 1e6)
}

// ---------------------------------------------------------------------------
// Decision

/// What the session path looks like now.
#[derive(Clone, Debug, Default)]
pub struct Current {
    pub class: Option<Class>,
    pub rtt: Rtt,
    /// Received bytes per second over the last measurement window.
    pub rate_bps: f64,
    /// Bandwidth measured for this path earlier (when it was a candidate).
    pub bw_bps: Option<f64>,
}

/// A measured candidate.
#[derive(Clone, Debug)]
pub struct Cand {
    pub class: Class,
    pub rtt: Rtt,
    /// Bottleneck bandwidth from the train probe, if it produced one.
    pub bw_bps: Option<f64>,
}

/// Why a path was taken or given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    BetterKind,
    ShorterRtt,
    MoreBandwidth,
    NoData,
    NoPongs,
    LongerRtt,
    MoreLoss,
}

impl Why {
    /// As written in the log.
    fn text(self) -> &'static str {
        match self {
            Why::BetterKind => "better kind of path, no slower",
            Why::ShorterRtt => "shorter round trip",
            Why::MoreBandwidth => "more bandwidth",
            Why::NoData => "no data for over 1.5 s",
            Why::NoPongs => "no session pings answered",
            Why::LongerRtt => "longer round trip",
            Why::MoreLoss => "more loss",
        }
    }

    /// Translation key in the diagnostics panel.
    fn key(self) -> &'static str {
        match self {
            Why::BetterKind => "qrd_why_better_kind",
            Why::ShorterRtt => "qrd_why_shorter_rtt",
            Why::MoreBandwidth => "qrd_why_more_bandwidth",
            Why::NoData => "qrd_why_no_data",
            Why::NoPongs => "qrd_why_no_pongs",
            Why::LongerRtt => "qrd_why_longer_rtt",
            Why::MoreLoss => "qrd_why_more_loss",
        }
    }
}

/// Why the candidate should take over, or None to stay.
///
/// 候选是否该接替当前路径，返回理由；`None` 表示不动。先过硬性门槛（丢包、p90 时延），再依次看：
/// 类别更好且不更慢；往返明显更短且带宽够现在用；带宽明显更大。
pub fn should_switch(cur: &Current, c: &Cand) -> Option<Why> {
    if c.rtt.got == 0 {
        return None;
    }
    // Hard limits.
    if c.rtt.loss() > 0.01
        || c.rtt.loss() > cur.rtt.loss() + 0.005 && cur.rtt.got > 0 && c.rtt.loss() > 0.0
    {
        return None;
    }
    if cur.rtt.got > 0 && c.rtt.p90_ms > cur.rtt.p90_ms + 30.0 {
        return None;
    }
    let cur_class = cur.class.unwrap_or(Class::Relay);
    // A better class that is not slower: take it (direct over relay on a tie).
    if c.class < cur_class && (cur.rtt.got == 0 || c.rtt.p50_ms <= cur.rtt.p50_ms + 10.0) {
        return Some(Why::BetterKind);
    }
    // Clearly shorter round trip and enough bandwidth for what flows now.
    if cur.rtt.got > 0 {
        let gain = (cur.rtt.p50_ms * 0.2).max(5.0);
        if c.rtt.p50_ms + gain <= cur.rtt.p50_ms {
            match c.bw_bps {
                Some(bw) if bw >= cur.rate_bps * 1.2 => return Some(Why::ShorterRtt),
                None if cur.rate_bps < 1e6 => return Some(Why::ShorterRtt),
                _ => {}
            }
        }
    }
    // Much more bandwidth than the session path was measured to have.
    if let (Some(bw), Some(cbw)) = (c.bw_bps, cur.bw_bps) {
        if bw >= cbw * 1.5 && c.rtt.p50_ms <= cur.rtt.p50_ms + 10.0 {
            return Some(Why::MoreBandwidth);
        }
    }
    None
}

/// Whether the 15 s after a switch were worse than before it.
///
/// 切换后的观察期是否比切换前更差，返回理由。判断偏保守：时延要同时超过比例和绝对值，才算变差。
pub fn worse_after(before: &Rtt, after: &Rtt, max_gap: Duration) -> Option<Why> {
    if max_gap >= Duration::from_millis(1500) {
        return Some(Why::NoData);
    }
    if after.got == 0 {
        return Some(Why::NoPongs);
    }
    if before.got > 0 && after.p50_ms > before.p50_ms * 1.5 && after.p50_ms > before.p50_ms + 20.0 {
        return Some(Why::LongerRtt);
    }
    if after.loss() > before.loss() + 0.02 && after.sent >= 10 {
        return Some(Why::MoreLoss);
    }
    None
}

// ---------------------------------------------------------------------------
// Memory (persisted): which kind of path won per peer and network, and the
// candidates that lost under load.

#[derive(Default, serde_derive::Serialize, serde_derive::Deserialize)]
struct MemFile {
    #[serde(default)]
    peers: HashMap<String, MemEntry>,
    #[serde(default)]
    avoid: HashMap<String, u64>,
}

#[derive(Clone, serde_derive::Serialize, serde_derive::Deserialize)]
struct MemEntry {
    fp: String,
    /// "private" or "relay".
    kind: String,
    label: String,
    at: u64,
}

const MEM_TTL_SECS: u64 = 7 * 86400;

lazy_static::lazy_static! {
    static ref MEM: Mutex<Option<MemFile>> = Mutex::new(None);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where the path memory lives (a per-process temp file under test).
fn mem_path() -> std::path::PathBuf {
    // Tests never touch the installed app's file.
    if cfg!(test) {
        return std::env::temp_dir().join(format!("qrd_pathmem_test_{}.json", std::process::id()));
    }
    Config::path("qrd_pathmem.json")
}

impl MemFile {
    /// Reads `path`; a missing or unreadable file is empty. Avoid entries in
    /// an older format (plain `peer|ip` keys) are dropped.
    ///
    /// 读取路径记忆；文件缺失或损坏当作空的，不报错。旧格式的避让条目（明文“对端|IP”）丢弃。
    fn load_from(path: &std::path::Path) -> Self {
        let mut m = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<MemFile>(&b).ok())
            .unwrap_or_default();
        m.avoid.retain(|k, _| is_avoid_tag(k));
        m
    }

    /// Writes `path` atomically (temp file + rename), readable by the owner
    /// only on Unix.
    ///
    /// 先写临时文件再改名，保证不留半个文件；Unix 上仅本用户可读。临时文件名带进程号，两个进程同时
    /// 保存不会互相写坏。
    fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        let data = serde_json::to_vec(self)?;
        // QRD (doc 29c C-14): per process, so two processes saving at once
        // do not write into one temp file.
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        let res = (|| -> std::io::Result<()> {
            std::fs::write(&tmp, data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::rename(&tmp, path)
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    /// The kind of path that won for `peer` on network `fp`, unless older
    /// than [`MEM_TTL_SECS`], and its age.
    fn recall(&self, peer: &str, fp: &str, now: u64) -> Option<(String, Duration)> {
        let e = self.peers.get(peer)?;
        if e.fp != fp || now.saturating_sub(e.at) > MEM_TTL_SECS {
            return None;
        }
        Some((
            e.kind.clone(),
            Duration::from_secs(now.saturating_sub(e.at)),
        ))
    }

    /// Remembers the winning path for `peer` (dropping expired entries first).
    fn record(&mut self, peer: &str, label: &str, kind: &str, fp: String, now: u64) {
        self.peers
            .retain(|_, e| now.saturating_sub(e.at) <= MEM_TTL_SECS);
        self.peers.insert(
            peer.to_owned(),
            MemEntry {
                fp,
                kind: kind.to_owned(),
                label: label.to_owned(),
                at: now,
            },
        );
    }

    fn is_avoided(&self, key: &str, now: u64) -> bool {
        self.avoid
            .get(key)
            .is_some_and(|t| now.saturating_sub(*t) < AVOID_FOR.as_secs())
    }

    fn add_avoid(&mut self, key: &str, now: u64) {
        self.avoid
            .retain(|_, t| now.saturating_sub(*t) < AVOID_FOR.as_secs());
        self.avoid.insert(key.to_owned(), now);
    }
}

/// Runs `f` on the path memory, loading it from disk on first use.
fn with_mem<R>(f: impl FnOnce(&mut MemFile) -> R) -> R {
    let mut g = MEM.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        *g = Some(MemFile::load_from(&mem_path()));
    }
    f(g.as_mut().unwrap())
}

/// Writes the path memory; errors are logged and otherwise ignored.
fn save_mem() {
    let g = MEM.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = g.as_ref() {
        if let Err(e) = m.save_to(&mem_path()) {
            log::debug!("path: memory not saved: {}", e);
        }
    }
}

/// Fingerprint of the local networks (subnets, not addresses), hashed.
///
/// 本机网络的指纹：只取子网，不取具体地址，再做散列；用来判断“还在同一个网络”。
pub fn net_fingerprint() -> String {
    let mut v: Vec<String> = crate::qrd_ifaces::get()
        .iter()
        .flat_map(|i| i.ipv4.iter())
        .filter(|n| !n.addr.is_loopback() && !n.addr.is_link_local())
        .map(|n| {
            let mask = if n.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - n.prefix_len.min(32) as u32)
            };
            format!(
                "{}/{}",
                std::net::Ipv4Addr::from(u32::from(n.addr) & mask),
                n.prefix_len
            )
        })
        .collect();
    v.sort();
    v.dedup();
    let h = hbb_common::sodiumoxide::crypto::hash::sha256::hash(v.join(",").as_bytes());
    h.0[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

/// The kind of path ("private" / "relay") that won for `peer` on this
/// network within the last 7 days, and how long ago.
pub fn remembered(peer: &str) -> Option<(String, Duration)> {
    let fp = net_fingerprint();
    let now = unix_now();
    with_mem(|m| m.recall(peer, &fp, now))
}

/// Remember the kind of path the session ended up on.
pub fn remember(peer: &str, label: &str, class: Class) {
    let kind = if class == Class::Relay {
        "relay"
    } else {
        "private"
    };
    let fp = net_fingerprint();
    let now = unix_now();
    with_mem(|m| m.record(peer, label, kind, fp, now));
    save_mem();
}

/// Key of a candidate address in the avoid list: a salted hash of the peer
/// and the address (like `qrd_candidates::avoid_tag`), so the file names
/// neither.
///
/// 避让名单的键：对端与候选地址的加盐散列，文件里既看不出对端也看不出地址。
fn avoid_key(peer: &str, addr: &SocketAddr) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"qrd-pathmem-avoid\0");
    if !cfg!(test) {
        h.update(hbb_common::get_uuid());
    }
    h.update(peer.as_bytes());
    h.update(b"|");
    h.update(addr.ip().to_string().as_bytes());
    hex::encode(&h.finalize()[..8])
}

fn is_avoid_tag(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `key` lost a switch within [`AVOID_FOR`].
fn avoided(key: &str) -> bool {
    let now = unix_now();
    with_mem(|m| m.is_avoided(key, now))
}

/// Puts `key` on the avoid list for [`AVOID_FOR`], dropping expired entries.
fn avoid(key: &str) {
    let now = unix_now();
    with_mem(|m| m.add_avoid(key, now));
    save_mem();
}

// ---------------------------------------------------------------------------
// Controller

/// MigCtl without the first path's probe (that moves to `Finder::cur_probe`).
struct Ctl {
    cmd: hbb_common::tokio::sync::mpsc::UnboundedSender<MigCmd>,
    ev: hbb_common::tokio::sync::mpsc::UnboundedReceiver<MigEvent>,
    stats: std::sync::Arc<qrd_mig::MigStats>,
    /// Spawns spare paths with the session's control-frame authentication.
    auth: qrd_mig::CtlAuth,
}

/// What this session learnt about reaching the peer directly (doc 60 step 0). It ends up
/// in one line of the local log (`path summary:`, read by `tools/pathstats.py`): no address, no
/// name of the peer. A server that counts paths gets the one word of [`Self::why_relayed`].
///
/// 本次会话在寻找直连时了解到的情况（文档 60 第 0 步）。结束时在本机日志写一行 `path summary:`，
/// 供 `tools/pathstats.py` 汇总，不含地址和对端名称。会统计路径的服务器只得到
/// [`Self::why_relayed`] 的那一个词。
#[derive(Default)]
struct Findings {
    /// How NATs assign ports, ours and the peer's.
    nat: (crate::qrd_nat::Mapping, crate::qrd_nat::Mapping),
    /// A global IPv6 address, ours and the peer's.
    v6: (bool, bool),
    /// A port opened on the router, ours and the peer's.
    mapped: (bool, bool),
    /// Both behind the same public IPv4 address.
    same_ip: bool,
    /// Whether the above was ever filled in.
    asked: bool,
    /// What became of each attempt, and how often.
    tries: std::collections::BTreeMap<String, u32>,
}

/// Ends the entry of an attempt that worked.
const CONNECTED: &str = " connected";
/// None of the peer's private addresses answered.
const PRIVATE: &str = "private: no answer";

impl Findings {
    /// The two ends told each other their addresses: what decides whether a punch can work.
    fn exchanged(
        &mut self,
        me: &crate::qrd_repunch::Local,
        peer: &crate::qrd_repunch::Remote,
        same_ip: bool,
    ) {
        self.asked = true;
        self.nat = (me.nat, peer.nat);
        self.v6 = (me.v6.is_some(), peer.v6.is_some());
        self.mapped = (me.v4_mapped.is_some(), peer.v4_mapped.is_some());
        self.same_ip = same_ip;
    }

    /// Counts one more attempt with this outcome.
    fn tried(&mut self, what: impl Into<String>) {
        *self.tries.entry(what.into()).or_default() += 1;
    }

    /// Why the session was still on the relay at its end, in the words of `qrd_path_stat`.
    fn why_relayed(&self, pinned: bool) -> &'static str {
        use crate::qrd_nat::Mapping::Varies;
        let connected = self.tries.keys().any(|k| k.ends_with(CONNECTED));
        // Attempts that never got as far as a packet; and those inside the own network, where no
        // router assigns ports.
        // 没走到发包那一步的尝试；以及只在内网里的尝试，那里没有路由器分配端口。
        let none = |k: &str| k.starts_with("no offer") || k.starts_with("no public");
        let tried = self.tries.keys().any(|k| !none(k));
        let punched = self.tries.keys().any(|k| !none(k) && k.as_str() != PRIVATE);
        if pinned {
            "pinned"
        } else if connected {
            "other"
        } else if punched && (self.nat.0 == Varies || self.nat.1 == Varies) {
            "nat"
        } else if tried {
            "no_answer"
        } else {
            "not_tried"
        }
    }

    /// `key=value` fields; the attempts last, in quotes.
    fn show(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" };
        let mut out = String::new();
        if self.asked {
            let (router, behind) = crate::qrd_port_map::known();
            out = format!(
                "nat={}/{} v6={}/{} mapped={}/{} same_ip={} router={} ",
                self.nat.0.name(),
                self.nat.1.name(),
                yn(self.v6.0),
                yn(self.v6.1),
                yn(self.mapped.0),
                yn(self.mapped.1),
                yn(self.same_ip),
                match (router, behind) {
                    ("", _) => "unknown".to_owned(),
                    (r, Some(true)) => format!("{r}-behind-nat"),
                    (r, _) => r.to_owned(),
                }
            );
        }
        let tries: Vec<_> = self
            .tries
            .iter()
            .map(|(k, n)| format!("{} x{}", k.replace('"', "'"), n))
            .collect();
        format!("{}tries=\"{}\"", out, tries.join("; "))
    }
}

struct Spare {
    probe: ProbeHandle,
    class: Class,
    addr: Option<SocketAddr>,
    label: String,
    bw_bps: Option<f64>,
    /// Median round trip, ms, and when it was measured.
    rtt: Option<(f32, Instant)>,
}

/// Controller side: everything known about this session's paths. Owned by the one
/// task that `spawn_controller` starts, so nothing here needs a lock.
///
/// 控制端：本会话各条路径的全部状态。只由 `spawn_controller` 启动的那个任务持有，不需要加锁。
struct Finder {
    ctl: Ctl,
    /// Probe handle of the path the session is on.
    cur_probe: ProbeHandle,
    peer: String,
    spares: Vec<Spare>,
    /// Session path id -> what we know about it.
    current_class: HashMap<u32, (Class, String, Option<SocketAddr>, Option<f64>)>,
    sping_seq: u32,
    pongs: HashMap<u32, Instant>,
    sping_sent: HashMap<u32, Instant>,
    last_round: Option<Instant>,
    last_switch: Option<Instant>,
    probe_bytes: u64,
    offers: Vec<Value>,
    closed: bool,
    baseline: Option<Rtt>,
    last_resume: Option<Instant>,
    last_quiet_ping: Option<Instant>,
    /// The session stays where it is: on the relay (`qrd-path-prefer=relay`, forced relay), or,
    /// connected by address, on a path that no relay setting applies to.
    pin_relay: bool,
    /// The path our session frames go out on (from `Switched` / `Resumed`).
    sending_on: Option<u32>,
    /// See [`SWITCH_WAIT`] and [`OBSERVE_FOR`] (shorter in tests).
    switch_wait: Duration,
    observe_for: Duration,
    /// See [`PathNotify`].
    notify: Option<PathNotify>,
    /// The session's diagnostics (doc 38 A.4), what they were last told and when.
    /// The number is the connection it belongs to: a reconnected session has a new finder.
    diag: Option<(std::sync::Arc<Diag>, u32)>,
    cur_rtt: Option<(f32, Instant)>,
    last_publish: Option<Instant>,
    /// Address the session started on, for the diagnostics only.
    first: (u32, Option<SocketAddr>),
    findings: Findings,
    /// See [`spawn_controller`].
    count: bool,
    /// When, on which kind of path and under which label the session began; set by
    /// [`Self::run`], used by the summary line.
    began: Option<(Instant, Class, String)>,
}

/// The summary line is written here and not after [`Finder::watch`]: a session has a
/// runtime of its own, which is dropped as soon as the session ends, and this task with it.
///
/// 汇总行写在这里，而不是 [`Finder::watch`] 之后：每个会话有自己的运行时，会话一结束就连同本任务一起
/// 释放，`watch` 后面的代码轮不到执行。
impl Drop for Finder {
    fn drop(&mut self) {
        let Some((t0, start, first_label)) = self.began.take() else {
            return;
        };
        let end = self.current_class.get(&self.session_path());
        log::info!(
            "path summary: start=\"{}:{}\" end=\"{}:{}\" secs={} pinned={} {}",
            start.name(),
            first_label,
            end.map(|e| e.0.name()).unwrap_or("?"),
            end.map(|e| e.1.as_str()).unwrap_or("?"),
            t0.elapsed().as_secs(),
            if self.pin_relay && end.is_some_and(|e| e.0 == Class::Relay) {
                "yes"
            } else {
                "no"
            },
            self.findings.show()
        );
        if !self.count {
            return;
        }
        let why = self.findings.why_relayed(self.pin_relay);
        let secs = t0.elapsed().as_secs();
        if let Some(s) =
            end.and_then(|e| crate::qrd_path_stat::Stat::new(start.key(), e.0.key(), secs, why))
        {
            crate::qrd_path_stat::report(s);
        }
    }
}

impl Finder {
    fn new(
        ctl: MigCtl,
        peer: String,
        first_label: &str,
        first_addr: Option<SocketAddr>,
        pin_relay: bool,
    ) -> Self {
        let MigCtl {
            cmd,
            ev,
            stats,
            first: first_probe,
            auth,
        } = ctl;
        let first = first_probe.id();
        let mut current_class = HashMap::new();
        current_class.insert(
            first,
            (
                first_class(first_label, first_addr),
                first_label.to_owned(),
                // Not the address: a switch back to the first path that goes
                // badly must not mark it avoided (as before C-5).
                None,
                None,
            ),
        );
        Finder {
            ctl: Ctl {
                cmd,
                ev,
                stats,
                auth,
            },
            cur_probe: first_probe,
            peer,
            spares: Vec::new(),
            current_class,
            sping_seq: 0,
            pongs: HashMap::new(),
            sping_sent: HashMap::new(),
            last_round: None,
            last_switch: None,
            probe_bytes: 0,
            offers: Vec::new(),
            closed: false,
            baseline: None,
            last_resume: None,
            last_quiet_ping: None,
            pin_relay,
            sending_on: Some(first),
            switch_wait: SWITCH_WAIT,
            observe_for: OBSERVE_FOR,
            notify: None,
            diag: None,
            cur_rtt: None,
            last_publish: None,
            first: (first, first_addr),
            findings: Findings::default(),
            count: false,
            began: None,
        }
    }

    /// Tells the diagnostics the paths as they are now.
    fn publish(&mut self) {
        let Some((d, _)) = self.diag.as_ref().filter(|(d, round)| d.round() == *round) else {
            return;
        };
        self.last_publish = Some(Instant::now());
        let sp = self.session_path();
        let (class, label, addr, bw_bps) = self.current_class.get(&sp).cloned().unwrap_or((
            Class::Relay,
            String::new(),
            None,
            None,
        ));
        let first_addr = |id: u32| self.first.1.filter(|_| id == self.first.0);
        d.set_paths(
            PathRow {
                class: class.ui_name(),
                label,
                addr: addr.or_else(|| first_addr(sp)),
                rtt: self.cur_rtt,
                bw_bps,
            },
            self.spares
                .iter()
                .filter(|s| s.probe.id() != sp)
                .map(|s| PathRow {
                    class: s.class.ui_name(),
                    label: s.label.clone(),
                    addr: s.addr.or_else(|| first_addr(s.probe.id())),
                    rtt: s.rtt,
                    bw_bps: s.bw_bps,
                })
                .collect(),
        );
    }

    /// Adds a line to the diagnostics of this connection round and updates the paths shown.
    fn record(
        &mut self,
        kind: &'static str,
        from: String,
        to: String,
        why: Option<Why>,
        rtt: Option<&Rtt>,
        bw_bps: Option<f64>,
    ) {
        if let Some((d, _)) = self.diag.as_ref().filter(|(d, round)| d.round() == *round) {
            d.path_event(PathEvent {
                at: Instant::now(),
                kind,
                from,
                to,
                why: why.map(Why::key).unwrap_or_default(),
                p50_ms: rtt.filter(|r| r.got > 0).map(|r| r.p50_ms),
                bw_bps,
            });
        }
        self.publish();
    }

    /// Label of session path `id`.
    fn label_of(&self, id: u32) -> String {
        self.current_class
            .get(&id)
            .map(|x| x.1.clone())
            .unwrap_or_default()
    }

    fn tell(&self, kind: &'static str, class: Class) {
        if let Some(n) = &self.notify {
            n(kind, class.ui_name());
        }
    }

    /// Where spare `id` is in `spares` now (it may have gone while we waited).
    fn spare_idx(&self, id: u32) -> Option<usize> {
        self.spares.iter().position(|s| s.probe.id() == id)
    }

    /// Id of the path session frames currently arrive on.
    fn session_path(&self) -> u32 {
        self.ctl
            .stats
            .session_path
            .load(std::sync::atomic::Ordering::SeqCst) as u32
    }

    /// Class of the session path; unknown paths count as relay.
    fn cur_class(&self) -> Class {
        self.current_class
            .get(&self.session_path())
            .map(|x| x.0)
            .unwrap_or(Class::Relay)
    }

    /// Records offers and session pongs, forgets closed spares, and adopts the
    /// spare a resume moved the session to.
    ///
    /// 处理迁移层的事件：记下候选应答和会话 pong，忘掉已关闭的备用路径；若已从某条备用续上会话，就把
    /// 它认作当前路径。
    fn on_event(&mut self, e: MigEvent) {
        match e {
            MigEvent::Ctl(v) => {
                if let Ok(j) = serde_json::from_slice::<Value>(&v) {
                    if j["t"] == "offer" {
                        push_offer(&mut self.offers, j);
                    }
                }
            }
            MigEvent::SPong(n, at) => {
                // Only pongs for pings still being measured.
                if n & QUIET_PING == 0 && self.sping_sent.contains_key(&n) {
                    self.pongs.insert(n, at);
                }
            }
            MigEvent::PathClosed(id) => {
                self.spares.retain(|s| s.probe.id() != id);
            }
            MigEvent::Resumed { path } => {
                self.sending_on = Some(path);
                // The spare we resumed over is the session path now.
                if let Some(i) = self.spares.iter().position(|s| s.probe.id() == path) {
                    let s = self.spares.remove(i);
                    let from = self.label_of(self.cur_probe.id());
                    self.cur_rtt = s.rtt;
                    self.current_class
                        .insert(path, (s.class, s.label.clone(), s.addr, s.bw_bps));
                    self.cur_probe = s.probe;
                    log::info!("path: resumed on {} {}", s.class.name(), s.label);
                    self.tell("resumed", s.class);
                    self.record("resumed", from, s.label, None, None, s.bw_bps);
                }
            }
            MigEvent::Switched { path, .. } => self.sending_on = Some(path),
            MigEvent::Suspended => {
                let from = self.label_of(self.session_path());
                self.record("suspended", from, String::new(), None, None, None);
            }
        }
    }

    /// Waits up to `d` while handling events; false when the session ended.
    /// Spares may have gone or been adopted meanwhile: callers look them up
    /// again by path id.
    ///
    /// 等待最多 `d`，期间照常处理事件；会话结束时返回 false。等待过后备用路径可能已消失或已成为当前
    /// 路径，调用者要按路径号重新查找，不能沿用下标。
    async fn idle(&mut self, d: Duration) -> bool {
        let end = Instant::now() + d;
        loop {
            if self
                .last_publish
                .map_or(true, |t| t.elapsed() >= Duration::from_secs(1))
            {
                self.publish();
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return !self.closed;
            }
            match timeout(left, self.ctl.ev.recv()).await {
                Ok(Some(e)) => self.on_event(e),
                Ok(None) => {
                    self.closed = true;
                    return false;
                }
                Err(_) => return !self.closed,
            }
        }
    }

    /// Session round trip: `n` pings `gap` apart.
    async fn session_rtt(&mut self, n: u32, gap: Duration) -> (Rtt, Duration) {
        let mut sent = Vec::new();
        let mut max_gap = Duration::ZERO;
        for _ in 0..n {
            self.sping_seq = self.sping_seq.wrapping_add(1) & !QUIET_PING;
            let s = self.sping_seq;
            self.sping_sent.insert(s, Instant::now());
            if self.ctl.cmd.send(MigCmd::SPing(s)).is_err() {
                self.closed = true;
                break;
            }
            sent.push(s);
            if !self.idle(gap).await {
                break;
            }
            if let Some(g) = self.ctl.stats.since_last_rx() {
                max_gap = max_gap.max(g);
            }
        }
        self.idle(Duration::from_millis(800)).await;
        let samples: Vec<f32> = sent
            .iter()
            .filter_map(|s| {
                let at = self.pongs.remove(s)?;
                let t0 = self.sping_sent.remove(s)?;
                Some(at.duration_since(t0).as_secs_f32() * 1000.0)
            })
            .collect();
        for s in &sent {
            self.sping_sent.remove(s);
        }
        // Late pongs are not kept around.
        self.pongs.clear();
        let rtt = Rtt::from_samples(sent.len() as u32, samples);
        if rtt.got > 0 {
            self.cur_rtt = Some((rtt.p50_ms, Instant::now()));
        }
        (rtt, max_gap)
    }

    /// Session receive rate in bit/s since `t0`, when the counter stood at
    /// `bytes0`.
    fn rate_since(&self, bytes0: u64, t0: Instant) -> f64 {
        let b = self
            .ctl
            .stats
            .rx_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_sub(bytes0);
        let s = t0.elapsed().as_secs_f64();
        if s > 0.0 {
            b as f64 * 8.0 / s
        } else {
            0.0
        }
    }

    /// Whether this look also punches a new direct path (13 P4): when the
    /// session is on the relay, or the local network changed (a new IPv6
    /// address or NAT mapping may now work).
    ///
    /// 这一轮是否顺便重新打洞找直连：会话在中继上，或本地网络变了（可能有了新的 IPv6 地址或 NAT 映射）。
    fn want_punch(&self, why: &str) -> bool {
        crate::qrd_repunch::enabled()
            && (self.cur_class() == Class::Relay || why == WHY_NET_CHANGED)
    }

    /// Asks the peer for its candidates (and, when re-punching is wanted, its punch
    /// endpoints), connects to the first that answers — private ones before punched
    /// ones — and adds it as a spare path. Returns the spare's probe id.
    ///
    /// 向对端要候选地址（需要时连同打洞端点），连上最先应答的一个，作为备用路径加入，返回它的路径号。
    /// 先试内网候选，再试打洞。对端给的地址仍要过滤：只收内网段、去掉避让中的、限制个数；密钥长度不对
    /// 就一个都不用。
    async fn new_spare(&mut self, why: &str) -> Option<u32> {
        self.offers.clear();
        let punching = self.want_punch(why);
        let mut local = if punching {
            crate::qrd_repunch::gather(true, true).await
        } else {
            crate::qrd_repunch::Local::default()
        };
        let mut req = json!({"t": "req", "why": why});
        if !local.is_empty() {
            req["p"] = local.to_json();
        }
        let _ = self
            .ctl
            .cmd
            .send(MigCmd::Ctl(serde_json::to_vec(&req).unwrap_or_default()));
        let end = Instant::now() + OFFER_WAIT;
        while self.offers.is_empty() && Instant::now() < end {
            if !self.idle(Duration::from_millis(50)).await {
                return None;
            }
        }
        let Some(offer) = self.offers.pop() else {
            self.findings.tried("no offer from the peer");
            return None;
        };
        let secret = hex::decode(offer["secret"].as_str().unwrap_or_default()).unwrap_or_default();
        let mut addrs: Vec<SocketAddr> = offer["addrs"]
            .as_array()
            .map(|v| {
                v.iter()
                    .filter_map(|a| a.as_str()?.parse().ok())
                    .filter(|a: &SocketAddr| crate::qrd_candidates::is_private_candidate(a.ip()))
                    .filter(|a| !avoided(&avoid_key(&self.peer, a)))
                    .take(crate::qrd_candidates::MAX_CANDIDATES)
                    .collect()
            })
            .unwrap_or_default();
        if secret.len() != crate::qrd_candidates::SECRET_LEN {
            addrs.clear();
        }
        // The peer's punch endpoints (only if it understood ours).
        let p = &offer["p"];
        let punch_secret = hex::decode(p["s"].as_str().unwrap_or_default()).unwrap_or_default();
        let mut remote = crate::qrd_repunch::Remote::from_json(p);
        if punching {
            let ip = |a: Option<SocketAddr>| a.map(|a| a.ip());
            let mine = ip(local.v4.as_ref().map(|x| x.1));
            let same_ip = mine.is_some() && mine == ip(remote.v4);
            self.findings.exchanged(&local, &remote, same_ip);
            if local.is_empty() {
                self.findings.tried("no public address of our own");
            } else if remote.is_empty() {
                self.findings.tried("no public address from the peer");
            }
        }
        remote.v4 = remote.v4.filter(|a| !avoided(&avoid_key(&self.peer, a)));
        remote.v4_mapped = remote
            .v4_mapped
            .filter(|a| !avoided(&avoid_key(&self.peer, a)));
        remote.v6 = remote.v6.filter(|a| !avoided(&avoid_key(&self.peer, a)));
        let punches = if punch_secret.len() == crate::qrd_candidates::SECRET_LEN {
            crate::qrd_repunch::pairs(&local, remote)
        } else {
            Vec::new()
        };
        if addrs.is_empty() && punches.is_empty() {
            log::info!("path: no usable candidates offered");
            return None;
        }
        let mut got = None;
        // Private candidates first: a private path beats a punched one, and
        // the peer keeps punching meanwhile (`qrd_repunch::ACCEPT_WAIT`).
        if !addrs.is_empty() {
            addrs.sort_by_key(class_of_addr);
            let futs: Vec<_> = addrs
                .iter()
                .map(|a| {
                    let (a, s) = (*a, secret.clone());
                    Box::pin(async move {
                        crate::qrd_candidates::connect_best(a, s)
                            .await
                            .map(|c| (c, a, class_of_addr(&a)))
                    })
                })
                .collect();
            match timeout(CONNECT_WAIT, hbb_common::futures::future::select_ok(futs)).await {
                Ok(Ok((x, _))) => got = Some(x),
                _ => {
                    self.findings.tried(PRIVATE);
                    log::info!(
                        "path: none of {:?} answered",
                        addrs
                            .iter()
                            .map(|a| crate::qrd_candidates::mask_ip(a.ip()))
                            .collect::<Vec<_>>()
                    )
                }
            }
        }
        if got.is_none() && !punches.is_empty() {
            let failed = Mutex::new(Vec::new());
            let futs: Vec<_> = punches
                .into_iter()
                .map(|pair| {
                    let (s, failed) = (punch_secret.clone(), &failed);
                    Box::pin(async move {
                        crate::qrd_repunch::connect(pair, s, remote.auth)
                            .await
                            .map(|(c, a)| (c, a, Class::Direct))
                            .map_err(|e| failed.lock().unwrap().push(e.to_string()))
                    })
                })
                .collect();
            match timeout(
                crate::qrd_repunch::PUNCH_WAIT + Duration::from_secs(2),
                hbb_common::futures::future::select_ok(futs),
            )
            .await
            {
                Ok(Ok((x, _))) => got = Some(x),
                _ => log::info!("path: re-punching found no direct path"),
            }
            for e in failed.into_inner().unwrap_or_default() {
                self.findings.tried(e);
            }
        }
        let ((stream, kcp, label), addr, class) = got?;
        self.findings.tried(format!("{label}{CONNECTED}"));
        let (h, probe, done) = self.ctl.auth.spawn_path(stream, label).ok()?;
        // The router's port stays open as long as the path that may be using it.
        let guard = local.guard.take().filter(|_| class == Class::Direct);
        tokio::spawn(async move {
            let _keep = (kcp, guard);
            let _ = done.await;
        });
        let _ = self.ctl.cmd.send(MigCmd::AddPath(h));
        log::info!(
            "path: spare {} {} path to {} (path {})",
            class.name(),
            label,
            crate::qrd_candidates::mask_ip(addr.ip()),
            probe.id()
        );
        let id = probe.id();
        self.spares.push(Spare {
            probe,
            class,
            addr: Some(addr),
            label: label.to_owned(),
            bw_bps: None,
            rtt: None,
        });
        Some(id)
    }

    /// One look for a better path.
    ///
    /// 找一次更好的路径：备好一条备用路径，先测当前路径，再测备用，由 `should_switch` 决定。固定走中继
    /// 或测量流量用完时不找。每次等待之后都按路径号重新查找备用。
    async fn round(&mut self, why: &str) {
        self.last_round = Some(Instant::now());
        if self.pin_relay {
            log::debug!("path: not looking for another path ({})", why);
            return;
        }
        if self.probe_bytes > PROBE_BUDGET {
            log::info!("path: measurement budget used up, not looking ({})", why);
            return;
        }
        log::info!("path: looking for a better path ({})", why);
        // Drop spares that died; a fresh candidate listener is cheap.
        self.spares.retain(|s| !s.probe.closed());
        // Spares are tracked by path id: `idle` (inside every wait below)
        // drops closed ones and adopts the one a resume moved to.
        let id = match self
            .spares
            .iter()
            .find(|s| s.probe.alive() && s.addr.is_some())
        {
            Some(s) => Some(s.probe.id()),
            None => self.new_spare(why).await,
        };
        let Some(id) = id else {
            return;
        };
        // The session path: round trip and what flows over it.
        let bytes0 = self
            .ctl
            .stats
            .rx_bytes
            .load(std::sync::atomic::Ordering::Relaxed);
        let t0 = Instant::now();
        let (cur_rtt, _) = self.session_rtt(10, Duration::from_millis(100)).await;
        let rate = self.rate_since(bytes0, t0);
        // The candidate.
        let Some(idx) = self.spare_idx(id) else {
            log::info!("path: spare path {} went away while measuring", id);
            return;
        };
        let (rtt, bw) = {
            let s = &mut self.spares[idx];
            let rtt = probe_rtt(&mut s.probe, PROBE_COUNT, PROBE_SIZE, PROBE_GAP).await;
            let bw = if rtt.loss() <= 0.01 && rtt.got > 0 {
                probe_bandwidth(&mut s.probe, TRAINS, TRAIN_FRAMES, TRAIN_SIZE).await
            } else {
                None
            };
            s.bw_bps = bw.or(s.bw_bps);
            if rtt.got > 0 {
                s.rtt = Some((rtt.p50_ms, Instant::now()));
            }
            (rtt, bw)
        };
        self.probe_bytes += PROBE_COUNT as u64 * PROBE_SIZE as u64 * 2
            + (TRAINS * TRAIN_FRAMES as u32 * TRAIN_SIZE as u32) as u64;
        let sp = self.session_path();
        let cur_known = self.current_class.get(&sp).cloned();
        let cur = Current {
            class: Some(self.cur_class()),
            rtt: cur_rtt.clone(),
            rate_bps: rate,
            bw_bps: cur_known.as_ref().and_then(|x| x.3),
        };
        let Some(idx) = self.spare_idx(id) else {
            return;
        };
        let s = &self.spares[idx];
        let cand = Cand {
            class: s.class,
            rtt: rtt.clone(),
            bw_bps: bw,
        };
        let verdict = should_switch(&cur, &cand);
        log::info!(
            "path: session {} {} ({}, {} now) vs spare {} {} ({}, {}): {}",
            cur.class.map(|c| c.name()).unwrap_or("?"),
            cur_known.as_ref().map(|x| x.1.as_str()).unwrap_or(""),
            cur_rtt.show(),
            mbps(rate),
            s.class.name(),
            s.label,
            rtt.show(),
            bw.map(mbps)
                .unwrap_or_else(|| "bandwidth unknown".to_owned()),
            match verdict {
                Some(w) => format!("switching ({})", w.text()),
                None => "staying".to_owned(),
            }
        );
        // QRD (doc 29c C-11): a round in which the session path answered no
        // ping says nothing about its round trip; an all-zero baseline made
        // the health check fire on any median over 30 ms.
        if cur_rtt.got > 0 {
            self.baseline = Some(cur_rtt.clone());
        }
        let Some(why) = verdict else {
            let (from, to) = (self.label_of(sp), self.spares[idx].label.clone());
            self.record("stayed", from, to, None, Some(&rtt), bw);
            return;
        };
        if let Some(t) = self.last_switch {
            if t.elapsed() < MIN_SWITCH_GAP {
                log::info!(
                    "path: switched {} s ago, not again yet",
                    t.elapsed().as_secs()
                );
                return;
            }
        }
        self.switch_to(id, cur_rtt, why).await;
    }

    /// Waits up to `switch_wait` for both directions to move to `to`;
    /// whether our sends moved (the peer's half may still be on its way).
    /// None when the session ended.
    ///
    /// 最多等 `switch_wait`，等两个方向都搬到 `to`。只要我方的发送已搬过去就算成功：会话帧已经走在新
    /// 路径上，对端那一半只是晚到。会话结束时返回 `None`。
    async fn wait_switch(&mut self, to: u32) -> Option<bool> {
        let end = Instant::now() + self.switch_wait;
        let done = |f: &Self| f.session_path() == to && f.sending_on == Some(to);
        while !done(self) && Instant::now() < end {
            if !self.idle(Duration::from_millis(20)).await {
                return None;
            }
        }
        if done(self) {
            return Some(true);
        }
        if self.sending_on == Some(to) {
            // Our QSST is out, so the path carries our session frames: it is
            // the session path now, whether or not the peer's QSWO is late.
            log::info!(
                "path: switch to path {} still completing on the peer's side; following it",
                to
            );
            return Some(true);
        }
        log::info!("path: switch to path {} did not complete", to);
        Some(false)
    }

    /// Moves the session to spare `to`, keeps the old path as the spare, and
    /// watches [`OBSERVE_FOR`]; switches back (and avoids the address) if it is
    /// [`worse_after`] than `before`, else remembers the win.
    ///
    /// 把会话搬到备用路径 `to`，旧路径留作备用，再观察 [`OBSERVE_FOR`]。比 `before` 差就切回并避让该
    /// 地址，否则记住这次胜出。观察期间任一条都可能消失，所以切回前要重新确认两条都还在。
    async fn switch_to(&mut self, to: u32, before: Rtt, why: Why) {
        let Some(idx) = self.spare_idx(to) else {
            return;
        };
        let (class, label, addr, bw) = {
            let s = &self.spares[idx];
            (s.class, s.label.clone(), s.addr, s.bw_bps)
        };
        let _ = self.ctl.cmd.send(MigCmd::SwitchTo(to));
        match self.wait_switch(to).await {
            Some(true) => {}
            _ => return,
        }
        // The spare may have closed (or a resume adopted it) meanwhile.
        let Some(idx) = self.spare_idx(to) else {
            log::info!("path: path {} went away during the switch", to);
            return;
        };
        self.last_switch = Some(Instant::now());
        self.current_class
            .insert(to, (class, label.clone(), addr, bw));
        let spare = self.spares.remove(idx);
        let old_probe = std::mem::replace(&mut self.cur_probe, spare.probe);
        let old_rtt = std::mem::replace(&mut self.cur_rtt, spare.rtt);
        // The old session path becomes the spare (warm for a resume or a
        // switch back).
        let old = old_probe.id();
        let (c, l, a, b) = self.current_class.get(&old).cloned().unwrap_or((
            Class::Relay,
            String::new(),
            None,
            None,
        ));
        self.spares.insert(
            0,
            Spare {
                probe: old_probe,
                class: c,
                addr: a,
                label: l.clone(),
                bw_bps: b,
                rtt: old_rtt,
            },
        );
        self.record(
            "switched",
            l.clone(),
            label.clone(),
            Some(why),
            Some(&before),
            bw,
        );
        log::info!(
            "path: now on {} {}, watching for {:?}",
            class.name(),
            label,
            OBSERVE_FOR
        );
        let (after, gap) = self
            .session_rtt(
                ((self.observe_for.as_millis() / 500) as u32).max(1),
                Duration::from_millis(500),
            )
            .await;
        if let Some(why) = worse_after(&before, &after, gap) {
            log::info!(
                "path: {} {} worse after the switch ({}: before {}, after {}); switching back",
                class.name(),
                label,
                why.text(),
                before.show(),
                after.show()
            );
            if let Some(a) = addr {
                avoid(&avoid_key(&self.peer, &a));
            }
            if self.spare_idx(old).is_some() && self.cur_probe.id() == to {
                let _ = self.ctl.cmd.send(MigCmd::SwitchTo(old));
                if self.wait_switch(old).await != Some(true) {
                    return;
                }
                // The old path is current again; the loser is dropped. Both
                // are looked up again: either may have gone meanwhile.
                if let Some(i) = self.spare_idx(old) {
                    if self.cur_probe.id() == to {
                        let back = self.spares.remove(i);
                        self.cur_rtt = back.rtt;
                        let loser = std::mem::replace(&mut self.cur_probe, back.probe);
                        let _ = self.ctl.cmd.send(MigCmd::DropPath(loser.id()));
                        self.record("reverted", label, l, Some(why), Some(&after), None);
                    }
                }
            }
            return;
        }
        log::info!("path: kept {} {} ({})", class.name(), label, after.show());
        self.tell("switched", class);
        remember(&self.peer, &label, class);
    }

    /// Keep the spare warm, resume when the session goes quiet.
    ///
    /// 给备用路径保温（只留一条），并在会话路径安静过久时从备用续上。空闲的会话本来就可能没有数据，
    /// 所以先要一个 pong，连它也没有回来才续。
    fn upkeep(&mut self, last_keepalive: &mut Instant) {
        if last_keepalive.elapsed() >= KEEPALIVE_EVERY {
            *last_keepalive = Instant::now();
            for s in &self.spares {
                s.probe.ping(u32::MAX, 0, 13);
            }
            // Only one spare is kept.
            while self.spares.len() > 1 {
                let s = self.spares.pop().unwrap();
                let _ = self.ctl.cmd.send(MigCmd::DropPath(s.probe.id()));
            }
        }
        let suspended = self
            .ctl
            .stats
            .suspended
            .load(std::sync::atomic::Ordering::SeqCst);
        let recently = self
            .last_resume
            .is_some_and(|t| t.elapsed() < Duration::from_secs(10));
        if !suspended && !recently {
            if let Some(gap) = self.ctl.stats.since_last_rx() {
                // An idle session (a file transfer between files, a still
                // screen) may simply have nothing to say: ask for a pong
                // first, and resume only when that goes unanswered too.
                if gap >= SILENCE_PING
                    && self
                        .last_quiet_ping
                        .map_or(true, |t| t.elapsed() >= Duration::from_secs(1))
                {
                    self.last_quiet_ping = Some(Instant::now());
                    self.sping_seq = self.sping_seq.wrapping_add(1) & !QUIET_PING;
                    let _ = self
                        .ctl
                        .cmd
                        .send(MigCmd::SPing(self.sping_seq | QUIET_PING));
                }
                if gap >= SILENCE_RESUME {
                    if let Some(s) = self
                        .spares
                        .iter()
                        .find(|s| s.probe.alive() && !s.probe.sending())
                    {
                        log::info!(
                            "path: nothing on the session path for {:?}; resuming over {} {}",
                            gap,
                            s.class.name(),
                            s.label
                        );
                        let _ = self.ctl.cmd.send(MigCmd::Resume(s.probe.id()));
                        self.last_resume = Some(Instant::now());
                    }
                }
            }
        }
    }
}

/// Controller: runs for the life of the session. `pin_relay`: the session
/// must stay on the relay (`qrd-path-prefer=relay` or a forced-relay
/// connection), so no better path is looked for.
///
/// `count`: our own server may count the session's path (not that of a device on another server).
///
/// 控制端：随会话一起运行到结束。`pin_relay` 为真时会话必须留在中继上，不找更好的路径。`count`：
/// 可以计入自己服务器的路径统计；别的服务器上的设备不计。
pub fn spawn_controller(
    ctl: MigCtl,
    peer: String,
    first_label: String,
    first_addr: Option<SocketAddr>,
    pin_relay: bool,
    notify: Option<PathNotify>,
    diag: std::sync::Arc<Diag>,
    count: bool,
) {
    let mut f = Finder::new(ctl, peer, &first_label, first_addr, pin_relay);
    f.notify = notify;
    f.count = count;
    f.diag = Some((diag.clone(), diag.round()));
    tokio::spawn(f.run(first_label));
}

impl Finder {
    /// Runs [`Self::watch`]; dropping `self` writes the session's summary line.
    async fn run(mut self, first_label: String) {
        self.began = Some((Instant::now(), self.cur_class(), first_label.clone()));
        self.watch(&first_label).await;
    }

    /// The controller's loop for the life of the session: a first round after
    /// the first frame, then a round on a network change, periodically (unless
    /// already on the same subnet) or when the session round trip doubles.
    /// At the end the winning path is remembered (not for relay-pinned sessions).
    async fn watch(&mut self, first_label: &str) {
        let f = self;
        if f.pin_relay {
            log::info!(
                "path: migration on (session on {}, {})",
                first_label,
                if f.cur_class() == Class::Relay {
                    "pinned to the relay"
                } else {
                    "not on the relay; no other path is looked for"
                }
            );
        } else {
            log::info!("path: migration on (session on {})", first_label);
        }
        if !f.idle(FIRST_ROUND_AFTER).await {
            return;
        }
        f.round("after the first frame").await;
        let mut net = net_fingerprint();
        let mut net_changed: Option<Instant> = None;
        let mut last_keepalive = Instant::now();
        let mut last_health = Instant::now();
        let mut health: Vec<f32> = Vec::new();
        loop {
            if !f.idle(Duration::from_millis(500)).await {
                break;
            }
            f.upkeep(&mut last_keepalive);
            let n = net_fingerprint();
            if n != net {
                net = n;
                net_changed = Some(Instant::now());
            }
            let since_round = f.last_round.map(|t| t.elapsed()).unwrap_or(ROUND_EVERY);
            if net_changed.is_some_and(|t| t.elapsed() >= Duration::from_secs(2))
                && since_round >= Duration::from_secs(5)
            {
                net_changed = None;
                f.round(WHY_NET_CHANGED).await;
                continue;
            }
            if since_round >= ROUND_EVERY && f.cur_class() != Class::SameSubnet {
                f.round("periodic").await;
                continue;
            }
            // Light health check: one session ping every 5 s; a doubled round
            // trip against the last baseline triggers a look (once a minute).
            if last_health.elapsed() >= Duration::from_secs(5) {
                last_health = Instant::now();
                let (r, _) = f.session_rtt(1, Duration::from_millis(10)).await;
                if r.got == 1 {
                    health.push(r.p50_ms);
                    if health.len() > 6 {
                        health.remove(0);
                    }
                }
                if let Some(b) = f.baseline.clone().filter(|b| b.got > 0) {
                    let mut h = health.clone();
                    h.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    if h.len() >= 4 && since_round >= MIN_ROUND_GAP {
                        let med = h[h.len() / 2];
                        if med > b.p50_ms * 2.0 && med > b.p50_ms + 30.0 {
                            health.clear();
                            f.round("session path slower").await;
                        }
                    }
                }
            }
        }
        // A pinned session says nothing about which path would win.
        let sp = f.session_path();
        if let Some((class, label, _, _)) = f.current_class.get(&sp) {
            if !f.pin_relay {
                remember(&f.peer, label, *class);
            }
        }
        log::debug!("path: finder for {} ended", f.peer);
    }
}

// ---------------------------------------------------------------------------
// Controlled side

/// Controlled side: answers path requests for the life of the session. They come
/// from an authenticated session but are still limited to 3 a minute; a new
/// connection joins only after presenting this offer's secret, under the
/// session's own control-frame authentication.
///
/// 被控端：会话期间应答控制端的找路请求。请求来自已验证身份的会话，仍限每分钟 3 次；新连接要出示
/// 本次的密钥，并沿用会话的控制帧认证，才会加入会话。
///
/// Doc 89f 8b: Android answers too. It already said it could move the session (`qrd_path_v`)
/// without answering; to go back, put `android` back into these two `cfg`s.
/// 文档 89f 8b：安卓也应答。它原来宣告能迁移（`qrd_path_v`）却不应答；要退回，把 `android` 放回
/// 这两处 `cfg`。
#[cfg(not(target_os = "ios"))]
pub fn spawn_controlled(mut ctl: MigCtl) {
    tokio::spawn(async move {
        let mut recent: Vec<Instant> = Vec::new();
        while let Some(e) = ctl.ev.recv().await {
            let MigEvent::Ctl(v) = e else {
                continue;
            };
            let Ok(j) = serde_json::from_slice::<Value>(&v) else {
                continue;
            };
            if j["t"] != "req" {
                continue;
            }
            recent.retain(|t| t.elapsed() < Duration::from_secs(60));
            if recent.len() >= 3 {
                log::info!("path: request ignored (more than 3 a minute)");
                continue;
            }
            recent.push(Instant::now());
            // 13 P4: the controller's punch endpoints; ours for the same families.
            let remote = if crate::qrd_repunch::enabled() {
                crate::qrd_repunch::Remote::from_json(&j["p"])
            } else {
                crate::qrd_repunch::Remote::default()
            };
            let gather = async {
                if remote.is_empty() {
                    crate::qrd_repunch::Local::default()
                } else {
                    let v4 = remote.v4.is_some() || remote.v4_mapped.is_some();
                    crate::qrd_repunch::gather(v4, remote.v6.is_some()).await
                }
            };
            let cmd = ctl.cmd.clone();
            let auth = ctl.auth.clone();
            let offer = crate::qrd_candidates::offer_with(10_000, move |s, addr| {
                let (cmd, auth) = (cmd.clone(), auth.clone());
                async move {
                    match auth.spawn_path(s, "candidate") {
                        Ok((h, _probe, done)) => {
                            log::info!(
                                "path: spare path from {} (path {})",
                                crate::qrd_candidates::mask_ip(addr.ip()),
                                h.id()
                            );
                            if cmd.send(MigCmd::AddPath(h)).is_ok() {
                                // Hold the KCP endpoint (in our caller) until
                                // the path ends.
                                let _ = done.await;
                            }
                        }
                        Err(e) => log::warn!(
                            "path: spare path from {} failed: {}",
                            crate::qrd_candidates::mask_ip(addr.ip()),
                            e
                        ),
                    }
                }
            });
            let (offer, mut local) = hbb_common::futures::join!(offer, gather);
            let punch = if local.is_empty() {
                None
            } else {
                let secret = crate::qrd_repunch::new_secret();
                let mut p = local.to_json();
                p["s"] = json!(hex::encode(&secret));
                let mut guard = local.guard.take();
                for pair in crate::qrd_repunch::pairs(&local, remote) {
                    let label = pair.2;
                    // The router's port stays open while its path may be used.
                    let guard = if pair.0.local_addr().is_ok_and(|a| a.is_ipv4()) {
                        guard.take()
                    } else {
                        None
                    };
                    let (cmd, auth, secret) = (ctl.cmd.clone(), ctl.auth.clone(), secret.clone());
                    tokio::spawn(async move {
                        let _guard = guard;
                        match crate::qrd_repunch::accept(pair, secret, remote.auth).await {
                            Ok((s, kcp)) => match auth.spawn_path(s, label) {
                                Ok((h, _probe, done)) => {
                                    log::info!("path: spare {} path (path {})", label, h.id());
                                    if cmd.send(MigCmd::AddPath(h)).is_ok() {
                                        let _ = done.await;
                                    }
                                    drop(kcp);
                                }
                                Err(e) => log::warn!("path: spare {} path failed: {}", label, e),
                            },
                            Err(e) => log::debug!("path: {}", e),
                        }
                    });
                }
                Some(p)
            };
            let mut reply = match offer {
                Some(o) => json!({
                    "t": "offer",
                    "addrs": o
                        .candidates
                        .iter()
                        .map(|c| hbb_common::AddrMangle::decode(c).to_string())
                        .collect::<Vec<_>>(),
                    "secret": hex::encode(&o.secret),
                    "kcp": crate::qrd_candidates::kcp_enabled(),
                }),
                None => json!({"t": "offer", "addrs": [], "secret": ""}),
            };
            if let Some(p) = punch {
                reply["p"] = p;
            }
            let _ = ctl
                .cmd
                .send(MigCmd::Ctl(serde_json::to_vec(&reply).unwrap_or_default()));
        }
    });
}

/// iOS builds do not answer path requests (they are never controlled).
/// iOS 不应答找路请求（从不被控）。
#[cfg(target_os = "ios")]
pub fn spawn_controlled(_ctl: MigCtl) {}

/// C-06 (doc 39): offers the peer sends between rounds are kept, but only the
/// newest few (`new_spare` uses the last one); an authenticated peer sending
/// offers in a loop must not grow this without bound.
const MAX_OFFERS: usize = 4;

/// Adds `j`, dropping the oldest offers beyond `MAX_OFFERS`.
fn push_offer(offers: &mut Vec<Value>, j: Value) {
    if offers.len() >= MAX_OFFERS {
        offers.drain(..=offers.len() - MAX_OFFERS);
    }
    offers.push(j);
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_newest_offers_are_kept() {
        let mut v = Vec::new();
        for n in 0..1000 {
            super::push_offer(&mut v, serde_json::json!({"t": "offer", "n": n}));
            assert!(v.len() <= super::MAX_OFFERS);
        }
        assert_eq!(v.len(), super::MAX_OFFERS);
        assert_eq!(v.last().unwrap()["n"], 999);
        assert_eq!(v[0]["n"], 996);
    }

    #[test]
    fn ui_names_match_the_quality_bar() {
        // `qrd_path_changed` -> Dart `qrdStreamTypeFor` / `qrdPathOf`.
        assert_eq!(Class::SameSubnet.ui_name(), "private");
        assert_eq!(Class::Routed.ui_name(), "private");
        assert_eq!(Class::Direct.ui_name(), "direct");
        assert_eq!(Class::Relay.ui_name(), "relay");
    }

    use super::*;

    #[test]
    fn qrd_the_reason_for_staying_on_the_relay() {
        let why = |tries: &[&str], varies: bool| {
            let mut f = Findings::default();
            for t in tries {
                f.tried(*t);
            }
            if varies {
                f.nat.1 = crate::qrd_nat::Mapping::Varies;
            }
            assert_eq!(f.why_relayed(true), "pinned");
            f.why_relayed(false)
        };
        assert_eq!(why(&[], false), "not_tried");
        assert_eq!(why(&["no offer from the peer"], false), "not_tried");
        assert_eq!(why(&["no public address of our own"], false), "not_tried");
        assert_eq!(why(&["private: no answer"], false), "no_answer");
        assert_eq!(
            why(&["no offer from the peer", "UDP nothing back"], false),
            "no_answer"
        );
        assert_eq!(why(&["UDP nothing back"], true), "nat");
        // Not the router's doing if nobody asked it for a port.
        assert_eq!(why(&[], true), "not_tried");
        assert_eq!(why(&["no offer from the peer"], true), "not_tried");
        assert_eq!(why(&["private: no answer"], true), "no_answer");
        // It got through, and the relay was the better one all the same.
        assert_eq!(why(&["UDP nothing back", "UDP connected"], true), "other");
    }

    /// The line `tools/pathstats.py` reads.
    #[test]
    fn findings_line() {
        let mut f = Findings::default();
        assert_eq!(f.show(), "tries=\"\"");
        f.tried("UDP nothing back");
        f.tried("UDP nothing back");
        f.tried("private: no \"answer\"");
        assert_eq!(
            f.show(),
            "tries=\"UDP nothing back x2; private: no 'answer' x1\""
        );
        f.asked = true;
        f.nat.1 = crate::qrd_nat::Mapping::Varies;
        assert!(f
            .show()
            .starts_with("nat=unknown/varies v6=no/no mapped=no/no same_ip=no router="));
    }

    fn rtt(p50: f32, p90: f32, loss: f32) -> Rtt {
        let sent = 100;
        Rtt {
            sent,
            got: sent - (loss * sent as f32).round() as u32,
            min_ms: p50 * 0.8,
            p50_ms: p50,
            p90_ms: p90,
        }
    }

    #[test]
    fn direct_beats_relay_on_a_tie() {
        // Measured LAN pair: relay 6 ms (end to end 8), LAN 8 ms.
        let cur = Current {
            class: Some(Class::Relay),
            rtt: rtt(8.0, 9.0, 0.0),
            rate_bps: 8e6,
            bw_bps: None,
        };
        let c = Cand {
            class: Class::SameSubnet,
            rtt: rtt(3.0, 4.0, 0.0),
            bw_bps: Some(600e6),
        };
        assert!(should_switch(&cur, &c).is_some());
        let c = Cand {
            class: Class::Routed,
            rtt: rtt(16.0, 20.0, 0.0),
            bw_bps: None,
        };
        assert!(should_switch(&cur, &c).is_some(), "routed, 8 ms slower");
    }

    #[test]
    fn lossy_or_much_slower_candidates_stay_out() {
        let cur = Current {
            class: Some(Class::Relay),
            rtt: rtt(8.0, 9.0, 0.0),
            rate_bps: 8e6,
            bw_bps: None,
        };
        let lossy = Cand {
            class: Class::SameSubnet,
            rtt: rtt(3.0, 4.0, 0.03),
            bw_bps: None,
        };
        assert!(should_switch(&cur, &lossy).is_none());
        let slow = Cand {
            class: Class::Routed,
            rtt: rtt(30.0, 60.0, 0.0),
            bw_bps: None,
        };
        assert!(should_switch(&cur, &slow).is_none());
    }

    #[test]
    fn same_class_needs_a_clear_gain() {
        let cur = Current {
            class: Some(Class::Routed),
            rtt: rtt(20.0, 25.0, 0.0),
            rate_bps: 20e6,
            bw_bps: Some(30e6),
        };
        let a_bit = Cand {
            class: Class::Routed,
            rtt: rtt(18.0, 22.0, 0.0),
            bw_bps: Some(40e6),
        };
        assert!(should_switch(&cur, &a_bit).is_none());
        let shorter = Cand {
            class: Class::Routed,
            rtt: rtt(10.0, 12.0, 0.0),
            bw_bps: Some(40e6),
        };
        assert_eq!(should_switch(&cur, &shorter), Some(Why::ShorterRtt));
        let narrow = Cand {
            class: Class::Routed,
            rtt: rtt(10.0, 12.0, 0.0),
            bw_bps: Some(10e6),
        };
        assert!(
            should_switch(&cur, &narrow).is_none(),
            "too little bandwidth"
        );
        let wide = Cand {
            class: Class::Routed,
            rtt: rtt(22.0, 26.0, 0.0),
            bw_bps: Some(50e6),
        };
        assert_eq!(should_switch(&cur, &wide), Some(Why::MoreBandwidth));
    }

    #[test]
    fn rollback_rules() {
        let before = rtt(8.0, 10.0, 0.0);
        assert!(worse_after(&before, &rtt(9.0, 12.0, 0.0), Duration::from_millis(300)).is_none());
        assert_eq!(
            worse_after(&before, &rtt(40.0, 60.0, 0.0), Duration::ZERO),
            Some(Why::LongerRtt)
        );
        assert_eq!(
            worse_after(&before, &rtt(8.0, 10.0, 0.1), Duration::ZERO),
            Some(Why::MoreLoss)
        );
        assert!(worse_after(&before, &rtt(8.0, 10.0, 0.0), Duration::from_secs(2)).is_some());
    }

    #[test]
    fn classes_order() {
        assert!(Class::SameSubnet < Class::Routed);
        assert!(Class::Direct < Class::Relay);
        assert_eq!(class_of_label("Relay-UDP"), Class::Relay);
        assert_eq!(class_of_label("TCP"), Class::Direct);
        // QRD (doc 29c C-5): private candidates are never "direct".
        assert_eq!(class_of_label("LAN"), Class::Routed);
        assert_eq!(class_of_label("LAN-UDP"), Class::Routed);
        assert_eq!(class_of_label("WebSocket"), Class::Relay);
    }

    /// QRD (doc 29c C-5): the first path's class comes from its address.
    #[test]
    fn first_class_by_address() {
        let a = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        // "On link" = 192.168.1.0/24 here, never the machine's real interfaces.
        let link = |ip: std::net::IpAddr| match ip {
            std::net::IpAddr::V4(v4) => v4.octets()[..3] == [192, 168, 1],
            _ => false,
        };
        let cases: &[(&str, Option<SocketAddr>, Class)] = &[
            // The server's is_local LAN connection, same subnet.
            ("TCP", a("192.168.1.20:21118"), Class::SameSubnet),
            ("LAN", a("192.168.1.20:40000"), Class::SameSubnet),
            ("LAN-UDP", a("192.168.1.20:40000"), Class::SameSubnet),
            // Private, another subnet.
            ("TCP", a("10.8.0.5:21118"), Class::Routed),
            ("LAN", a("172.16.3.4:40000"), Class::Routed),
            // CGNAT overlay (Tailscale, ZeroTier).
            ("LAN-UDP", a("100.101.102.103:40000"), Class::Routed),
            // Public: a punched path.
            ("TCP", a("203.0.113.7:21118"), Class::Direct),
            ("UDP", a("203.0.113.7:21118"), Class::Direct),
            ("IPv6", a("[2001:db8::1]:21118"), Class::Direct),
            // The relay is the relay, whatever address it has.
            ("Relay", a("192.168.1.2:21117"), Class::Relay),
            ("Relay-UDP", None, Class::Relay),
            ("WebSocket", a("10.0.0.1:443"), Class::Relay),
            // No address: the label decides.
            ("TCP", None, Class::Direct),
            ("LAN", None, Class::Routed),
        ];
        for (label, addr, want) in cases {
            assert_eq!(
                first_class_with(label, *addr, link),
                *want,
                "{label} {addr:?}"
            );
        }
    }

    /// QRD (doc 29c C-5): a same-subnet session is not moved to a routed
    /// path (a VPN) that is only 1 ms quicker; as "direct" it was.
    #[test]
    fn same_subnet_session_stays_off_a_routed_spare() {
        let cand = Cand {
            class: Class::Routed,
            rtt: rtt(4.0, 6.0, 0.0),
            bw_bps: None,
        };
        let mut cur = Current {
            class: Some(Class::SameSubnet),
            rtt: rtt(5.0, 7.0, 0.0),
            rate_bps: 0.0,
            bw_bps: None,
        };
        assert_eq!(should_switch(&cur, &cand), None);
        cur.class = Some(Class::Direct);
        assert!(should_switch(&cur, &cand).is_some());
    }

    // -- Finder state machine ------------------------------------------------

    use hbb_common::tokio::sync::mpsc;
    use std::sync::{atomic::Ordering, Arc};

    /// Keeps both ends of the test paths open.
    #[derive(Default)]
    struct Keep(
        Vec<(qrd_mig::PathHandle, ProbeHandle)>,
        Vec<qrd_mig::PathHandle>,
    );

    async fn path_pair(label: &str, session: bool, keep: &mut Keep) -> ProbeHandle {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        let (h, p, _) =
            qrd_mig::spawn_path(hbb_common::Stream::from(c, addr), label, session).unwrap();
        let (hp, pp, _) =
            qrd_mig::spawn_path(hbb_common::Stream::from(s, addr), label, session).unwrap();
        keep.1.push(h);
        keep.0.push((hp, pp));
        p
    }

    struct Harness {
        f: Finder,
        cmd: mpsc::UnboundedReceiver<MigCmd>,
        ev: mpsc::UnboundedSender<MigEvent>,
        stats: Arc<qrd_mig::MigStats>,
        keep: Keep,
    }

    impl Harness {
        async fn new() -> Self {
            let mut keep = Keep::default();
            let first = path_pair("Relay-UDP", true, &mut keep).await;
            let (cmd_tx, cmd) = mpsc::unbounded_channel();
            let (ev, ev_rx) = mpsc::unbounded_channel();
            let stats = Arc::new(qrd_mig::MigStats::default());
            stats
                .session_path
                .store(first.id() as u64, Ordering::SeqCst);
            let ctl = MigCtl {
                cmd: cmd_tx,
                ev: ev_rx,
                stats: stats.clone(),
                first,
                auth: Default::default(),
            };
            let mut f = Finder::new(ctl, "test-peer".to_owned(), "Relay-UDP", None, false);
            f.switch_wait = Duration::from_millis(200);
            f.observe_for = Duration::from_millis(500);
            Harness {
                f,
                cmd,
                ev,
                stats,
                keep,
            }
        }

        async fn add_spare(&mut self) -> u32 {
            let probe = path_pair("LAN", false, &mut self.keep).await;
            let id = probe.id();
            self.f.spares.push(Spare {
                probe,
                class: Class::SameSubnet,
                addr: Some("10.0.0.9:4000".parse().unwrap()),
                label: "LAN".to_owned(),
                bw_bps: None,
                rtt: None,
            });
            id
        }

        /// Commands sent so far, session pings left out.
        fn cmds(&mut self) -> Vec<String> {
            let mut v = Vec::new();
            while let Ok(c) = self.cmd.try_recv() {
                match c {
                    MigCmd::SPing(_) => {}
                    MigCmd::SwitchTo(id) => v.push(format!("switch {}", id)),
                    MigCmd::DropPath(id) => v.push(format!("drop {}", id)),
                    MigCmd::Resume(id) => v.push(format!("resume {}", id)),
                    MigCmd::Ctl(_) => v.push("ctl".to_owned()),
                    MigCmd::AddPath(_) => v.push("add".to_owned()),
                }
            }
            v
        }
    }

    #[tokio::test]
    async fn qrd_paths_are_told_to_the_diagnostics() {
        let mut h = Harness::new().await;
        let d = std::sync::Arc::new(Diag::default());
        h.f.diag = Some((d.clone(), d.round()));
        let s = h.add_spare().await;
        h.f.publish();
        let v = d.json(&Default::default());
        assert_eq!(
            (&v["path"]["class"], &v["path"]["label"]),
            (&json!("relay"), &json!("Relay-UDP"))
        );
        assert_eq!(v["spares"][0]["addr"], "10.0.0.9:4000");
        h.f.on_event(MigEvent::Suspended);
        h.f.on_event(MigEvent::Resumed { path: s });
        let v = d.json(&Default::default());
        assert_eq!(
            (&v["log"][0]["kind"], &v["log"][1]["kind"]),
            (&json!("resumed"), &json!("suspended"))
        );
        assert_eq!(
            (&v["log"][0]["from"], &v["log"][0]["to"]),
            (&json!("Relay-UDP"), &json!("LAN"))
        );
    }

    #[tokio::test]
    async fn spare_closing_while_measuring_abandons_the_round() {
        let mut h = Harness::new().await;
        let s = h.add_spare().await;
        h.ev.send(MigEvent::PathClosed(s)).unwrap();
        h.f.round("test").await;
        assert!(h.f.spares.is_empty());
        assert!(h.cmds().is_empty());
    }

    #[tokio::test]
    async fn spare_resumed_while_measuring_abandons_the_round() {
        let mut h = Harness::new().await;
        let s = h.add_spare().await;
        h.ev.send(MigEvent::Resumed { path: s }).unwrap();
        h.f.round("test").await;
        assert_eq!(h.f.cur_probe.id(), s);
        assert_eq!(h.f.sending_on, Some(s));
        assert!(h.f.spares.is_empty());
        assert!(h.cmds().is_empty());
    }

    /// QRD (doc 29c C-11): a round in which the session path answers no
    /// ping leaves the baseline as it was.
    #[tokio::test]
    async fn round_without_session_pongs_keeps_the_baseline() {
        let mut h = Harness::new().await;
        let s = h.add_spare().await;
        // Same class as the session path, so no switch is tried.
        h.f.spares[0].class = Class::Relay;
        h.f.baseline = Some(rtt(12.0, 15.0, 0.0));
        // Nobody answers the session pings sent through `h.cmd`.
        h.f.round("test").await;
        let b = h.f.baseline.clone().unwrap();
        assert_eq!(b.p50_ms, 12.0);
        assert_eq!(b.got, 100);
        assert_eq!(h.f.spare_idx(s), Some(0));
        assert!(!h.cmds().iter().any(|c| c.starts_with("switch")));
    }

    #[tokio::test]
    async fn switch_that_never_happens_changes_nothing() {
        let mut h = Harness::new().await;
        let first = h.f.cur_probe.id();
        let s = h.add_spare().await;
        h.f.switch_to(s, rtt(8.0, 9.0, 0.0), Why::BetterKind).await;
        assert_eq!(h.f.cur_probe.id(), first);
        assert_eq!(h.f.spare_idx(s), Some(0));
        assert!(h.f.last_switch.is_none());
        assert_eq!(h.cmds(), vec![format!("switch {}", s)]);
    }

    #[tokio::test]
    async fn half_finished_switch_is_followed_and_failed_rollback_is_consistent() {
        let mut h = Harness::new().await;
        let first = h.f.cur_probe.id();
        let s = h.add_spare().await;
        // Our sends moved (the peer's QSWO is late); the rollback that
        // follows (no session pongs) never completes.
        h.ev.send(MigEvent::Switched { epoch: 1, path: s }).unwrap();
        h.f.switch_to(s, rtt(8.0, 9.0, 0.0), Why::BetterKind).await;
        assert_eq!(h.f.cur_probe.id(), s, "the half-finished switch is adopted");
        assert_eq!(h.f.spare_idx(first), Some(0), "the old path is the spare");
        assert_eq!(
            h.cmds(),
            vec![format!("switch {}", s), format!("switch {}", first)]
        );
        // The upkeep resume never picks the path we send on.
        assert!(!h.f.spares.iter().any(|x| x.probe.id() == s));
    }

    #[tokio::test]
    async fn old_path_closing_during_the_watch_skips_the_rollback() {
        let mut h = Harness::new().await;
        let first = h.f.cur_probe.id();
        let s = h.add_spare().await;
        h.ev.send(MigEvent::Switched { epoch: 1, path: s }).unwrap();
        let ev = h.ev.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(450)).await;
            let _ = ev.send(MigEvent::PathClosed(first));
        });
        h.f.switch_to(s, rtt(8.0, 9.0, 0.0), Why::BetterKind).await;
        assert_eq!(h.f.cur_probe.id(), s);
        assert!(h.f.spares.is_empty());
        assert_eq!(h.cmds(), vec![format!("switch {}", s)]);
    }

    #[tokio::test]
    async fn rollback_completes() {
        let mut h = Harness::new().await;
        h.f.switch_wait = Duration::from_secs(2);
        let first = h.f.cur_probe.id();
        let s = h.add_spare().await;
        let (stats, ev) = (h.stats.clone(), h.ev.clone());
        tokio::spawn(async move {
            // Both directions move at once ...
            let _ = ev.send(MigEvent::Switched { epoch: 1, path: s });
            stats.session_path.store(s as u64, Ordering::SeqCst);
            // ... and back again once the watch (0.5 s + 0.8 s) found it worse.
            sleep(Duration::from_millis(2000)).await;
            let _ = ev.send(MigEvent::Switched {
                epoch: 2,
                path: first,
            });
            stats.session_path.store(first as u64, Ordering::SeqCst);
        });
        h.f.switch_to(s, rtt(8.0, 9.0, 0.0), Why::BetterKind).await;
        assert_eq!(h.f.cur_probe.id(), first);
        assert!(h.f.spares.is_empty());
        assert_eq!(
            h.cmds(),
            vec![
                format!("switch {}", s),
                format!("switch {}", first),
                format!("drop {}", s)
            ]
        );
    }

    #[tokio::test]
    async fn no_round_when_the_budget_is_used_up_or_pinned_to_the_relay() {
        let mut h = Harness::new().await;
        h.add_spare().await;
        h.f.probe_bytes = PROBE_BUDGET + 1;
        h.f.round("test").await;
        assert!(h.cmds().is_empty());
        h.f.probe_bytes = 0;
        h.f.pin_relay = true;
        h.f.round("test").await;
        assert!(h.cmds().is_empty());
        assert_eq!(h.f.spares.len(), 1);
    }

    #[tokio::test]
    async fn only_pongs_for_pings_in_flight_are_kept() {
        let mut h = Harness::new().await;
        h.f.on_event(MigEvent::SPong(5, Instant::now()));
        assert!(h.f.pongs.is_empty());
        let (r, _) = h.f.session_rtt(2, Duration::from_millis(10)).await;
        assert_eq!(r.sent, 2);
        assert!(h.f.pongs.is_empty() && h.f.sping_sent.is_empty());
    }

    // -- Path memory -----------------------------------------------------------

    #[test]
    fn memory_is_per_network_and_expires() {
        let mut m = MemFile::default();
        let now = 1_000_000_000;
        m.record("peer1", "LAN", "private", "fp-a".to_owned(), now);
        assert_eq!(
            m.recall("peer1", "fp-a", now + 60),
            Some(("private".to_owned(), Duration::from_secs(60)))
        );
        assert!(
            m.recall("peer1", "fp-b", now + 60).is_none(),
            "other network"
        );
        assert!(m.recall("peer2", "fp-a", now).is_none());
        assert!(m.recall("peer1", "fp-a", now + MEM_TTL_SECS + 1).is_none());
        // Recording again drops expired entries.
        m.record(
            "peer2",
            "Relay",
            "relay",
            "fp-a".to_owned(),
            now + MEM_TTL_SECS + 1,
        );
        assert!(!m.peers.contains_key("peer1"));
        let k = avoid_key("peer1", &"10.0.0.9:1".parse().unwrap());
        m.add_avoid(&k, now);
        assert!(m.is_avoided(&k, now + 10));
        assert!(!m.is_avoided(&k, now + AVOID_FOR.as_secs()));
    }

    #[test]
    fn avoid_keys_are_hashed() {
        let a = avoid_key("123456789", &"10.0.0.9:1".parse().unwrap());
        let b = avoid_key("123456789", &"10.0.0.9:2".parse().unwrap());
        let c = avoid_key("123456789", &"10.0.0.8:1".parse().unwrap());
        assert!(is_avoid_tag(&a));
        assert_eq!(a, b, "the port does not matter");
        assert_ne!(a, c);
        assert!(!a.contains("123456789") && !a.contains("10.0.0"));
    }

    #[test]
    fn memory_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("qrd_pathmem_rt_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("qrd_pathmem.json");
        let mut m = MemFile::default();
        m.record("peer1", "LAN", "private", "fp-a".to_owned(), 100);
        let k = avoid_key("peer1", &"10.0.0.9:1".parse().unwrap());
        m.add_avoid(&k, 100);
        // An entry in the old plain format is dropped when read back.
        m.avoid.insert("peer1|10.0.0.9".to_owned(), 100);
        m.save_to(&p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let r = MemFile::load_from(&p);
        assert_eq!(
            r.recall("peer1", "fp-a", 100).map(|x| x.0),
            Some("private".to_owned())
        );
        assert!(r.is_avoided(&k, 100));
        assert_eq!(r.avoid.len(), 1);
        assert!(MemFile::load_from(&dir.join("missing.json"))
            .peers
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rtt_and_bandwidth_probes_over_loopback() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        let (_ha, mut pa, _) =
            qrd_mig::spawn_path(hbb_common::Stream::from(c, addr), "t", false).unwrap();
        let (_hb, _pb, _) =
            qrd_mig::spawn_path(hbb_common::Stream::from(s, addr), "t", false).unwrap();
        let r = probe_rtt(&mut pa, 40, 1000, Duration::from_millis(1)).await;
        assert_eq!(r.got, 40, "{:?}", r);
        assert!(r.p50_ms < 50.0);
        let bw = probe_bandwidth(&mut pa, 3, 64, 1200).await;
        assert!(bw.unwrap_or(0.0) > 10e6, "{:?}", bw);
    }
}
