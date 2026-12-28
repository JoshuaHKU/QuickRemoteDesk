//! Session diagnostics of the controller (doc 38 A): where the time of a frame goes, the
//! input round trip and the paths. Collected per session and read by the panel as JSON.
//!
//! 控制端的会话诊断：一帧的时间花在哪里、输入往返时间和各条路径。按会话收集，由面板以 JSON 读
//! 取，只用于显示。
//!
//! 面板打开期间才让鼠标移动事件请求回应（停止查询 3 秒后关闭）。被控端没有报告或报告过旧时，对
//! 应的值为空，绝不用旧值冒充当前值。供复制到机器外的文本使用掩码后的地址，不含完整 IP。

use hbb_common::message_proto::{MouseEvent, QrdCapture, QrdEncodeMs, QrdInputEcho};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

/// The panel polls once a second; mouse events only ask for an echo while it does.
const OPEN_FOR: Duration = Duration::from_secs(3);
/// Time between two input round trips measured.
const ECHO_EVERY: Duration = Duration::from_millis(500);
/// An echo later than this counts as lost.
const ECHO_TIMEOUT: Duration = Duration::from_secs(2);
/// A measured round trip is shown for this long; after that it is too old to say anything.
const ECHO_SHOWN: Duration = Duration::from_secs(10);
/// Without a report for this long the host encodes nothing: the picture stands still.
const HOST_STALE: Duration = Duration::from_secs(3);
/// Path changes kept for the panel.
const LOG_LEN: usize = 32;

/// Matches echoes to the mouse events that asked for them; one at a time.
///
/// 把回应与请求它的鼠标事件配对，一次只等一个。
#[derive(Default)]
struct EchoProbe {
    seq: u32,
    pending: Option<(u32, Instant)>,
    last_sent: Option<Instant>,
    /// Round trip, the host's part of it, and when it came.
    result: Option<(Duration, QrdInputEcho, Instant)>,
    /// The last one asked for never came: input hangs on the host.
    lost: bool,
}

impl EchoProbe {
    /// The number for a mouse move sent now, if one is due.
    fn next(&mut self, now: Instant) -> Option<u32> {
        let since = |t: Instant| now.saturating_duration_since(t);
        if self.last_sent.is_some_and(|t| since(t) < ECHO_EVERY)
            || self.pending.is_some_and(|(_, t)| since(t) < ECHO_TIMEOUT)
        {
            return None;
        }
        self.lost |= self.pending.is_some();
        self.seq = self.seq.wrapping_add(1).max(1);
        self.pending = Some((self.seq, now));
        self.last_sent = Some(now);
        Some(self.seq)
    }

    fn reply(&mut self, e: QrdInputEcho, now: Instant) {
        let Some((seq, sent)) = self.pending else {
            return;
        };
        let rtt = now.saturating_duration_since(sent);
        if seq == e.seq && rtt < ECHO_TIMEOUT {
            self.pending = None;
            self.result = Some((rtt, e, now));
            self.lost = false;
        }
    }

    /// What to show now; an old value says nothing about the present.
    fn json(&self, now: Instant) -> Option<Value> {
        let since = |t: Instant| now.saturating_duration_since(t);
        let last = self.last_sent.filter(|t| since(*t) < ECHO_SHOWN)?;
        if self.lost || (self.pending.is_some() && since(last) >= ECHO_TIMEOUT) {
            return Some(json!({"lost": true}));
        }
        let (rtt, e, _) = self.result.as_ref().filter(|r| since(r.2) < ECHO_SHOWN)?;
        Some(json!({
            "rtt_us": rtt.as_micros() as u64,
            "queue_us": e.queue_us,
            "inject_us": e.inject_us,
            "handed_over": e.handed_over,
        }))
    }
}

#[derive(Default)]
struct Frames {
    polled: Option<Instant>,
    host: HashMap<usize, (QrdEncodeMs, Instant)>,
    recv_us: HashMap<usize, (f32, Instant)>,
    last_video: Option<Instant>,
    echo: EchoProbe,
}

/// A path as the panel lists it.
#[derive(Clone, Default)]
pub struct PathRow {
    /// `private`, `direct` or `relay`, as in the quality bar.
    pub class: &'static str,
    pub label: String,
    pub addr: Option<SocketAddr>,
    /// Median round trip, and when it was measured.
    pub rtt: Option<(f32, Instant)>,
    pub bw_bps: Option<f64>,
}

/// One line of "Path changes in this session".
pub struct PathEvent {
    pub at: Instant,
    /// `switched`, `reverted`, `suspended`, `resumed` or `stayed`.
    pub kind: &'static str,
    pub from: String,
    pub to: String,
    /// Key of the reason, "" when there is none.
    pub why: &'static str,
    pub p50_ms: Option<f32>,
    pub bw_bps: Option<f64>,
}

#[derive(Default)]
struct Paths {
    cur: Option<PathRow>,
    spares: Vec<PathRow>,
    log: VecDeque<PathEvent>,
    round: u32,
}

#[derive(Default)]
pub struct Diag {
    frames: Mutex<Frames>,
    paths: Mutex<Paths>,
}

/// The paths of the session that changed last, for the diagnostic package (doc 72 §4): when, and
/// what. In memory only.
///
/// 最近有变化的会话的路径，供诊断包使用（文档 72 §4）：时间和内容。只在内存里。
static LAST: Mutex<Option<(std::time::SystemTime, Value)>> = Mutex::new(None);

/// Times are as of `at`.
pub fn last_connection() -> Option<Value> {
    let last = LAST.lock().unwrap();
    let (at, paths) = last.as_ref()?;
    let at = hbb_common::chrono::DateTime::<hbb_common::chrono::Utc>::from(*at);
    Some(json!({"at": at.format("%Y-%m-%d %H:%M:%S UTC").to_string(), "paths": paths}))
}

impl Diag {
    /// A new connection of the same session; the record of path changes stays.
    pub fn new_round(&self) {
        let polled = self.frames.lock().unwrap().polled;
        *self.frames.lock().unwrap() = Frames {
            polled,
            ..Default::default()
        };
        let mut p = self.paths.lock().unwrap();
        p.cur = None;
        p.spares.clear();
        p.round += 1;
    }

    /// The connection now; a path finder that outlives its own must not write any more.
    ///
    /// 当前是第几次连接。比自己的连接活得久的路径查找任务据此停止写入。
    pub fn round(&self) -> u32 {
        self.paths.lock().unwrap().round
    }

    pub fn video_received(&self) {
        self.frames.lock().unwrap().last_video = Some(Instant::now());
    }

    /// Time a frame waited for the decoder.
    pub fn decode_started(&self, display: usize, received: Instant) {
        let us = received.elapsed().as_micros() as f32;
        let mut f = self.frames.lock().unwrap();
        let v = f.recv_us.entry(display).or_insert((us, received));
        *v = (v.0 * 0.875 + us * 0.125, Instant::now());
    }

    pub fn host_report(&self, e: QrdEncodeMs) {
        let mut f = self.frames.lock().unwrap();
        f.host.insert(e.display as usize, (e, Instant::now()));
    }

    /// Called right before a mouse event goes out.
    ///
    /// 在鼠标事件即将发出时调用；只给移动事件加编号，并且只在面板打开期间。
    pub fn tag_mouse(&self, e: &mut MouseEvent) {
        let now = Instant::now();
        let mut f = self.frames.lock().unwrap();
        // Moves only (type 0).
        if e.mask & 7 == 0 && f.polled.is_some_and(|t| t.elapsed() < OPEN_FOR) {
            if let Some(seq) = f.echo.next(now) {
                e.qrd_seq = seq;
            }
        }
    }

    pub fn input_echo(&self, e: QrdInputEcho) {
        let mut f = self.frames.lock().unwrap();
        f.echo.reply(e, Instant::now());
    }

    pub fn set_paths(&self, cur: PathRow, spares: Vec<PathRow>) {
        let mut p = self.paths.lock().unwrap();
        p.cur = Some(cur);
        p.spares = spares;
        p.remember();
    }

    pub fn path_event(&self, e: PathEvent) {
        let mut p = self.paths.lock().unwrap();
        if p.log.len() == LOG_LEN {
            p.log.pop_front();
        }
        p.log.push_back(e);
        p.remember();
    }

    /// What the panel shows; asking keeps the input probe on. Absent values are null.
    pub fn json(&self, decode_us: &HashMap<usize, u32>) -> Value {
        let now = Instant::now();
        let ago = |t: Instant| now.saturating_duration_since(t).as_millis() as u64;
        let mut f = self.frames.lock().unwrap();
        f.polled = Some(now);
        let fresh = |t: Instant| now.saturating_duration_since(t) <= HOST_STALE;
        // The display that takes longest, like the data bar, of those still being sent.
        let host = f
            .host
            .values()
            .max_by_key(|(e, at)| {
                let sum = e.avg_us as u64 + e.conv_us as u64 + e.cap_wait_us as u64;
                // With none being sent, the one that was last.
                if fresh(*at) {
                    (true, None, sum)
                } else {
                    (false, Some(*at), 0)
                }
            })
            .map(|(e, at)| host_json(e, now.saturating_duration_since(*at) > HOST_STALE));
        let echo = f.echo.json(now);
        let shown = || f.recv_us.iter().filter(|(_, v)| fresh(v.1));
        let recv_us = shown().map(|(_, v)| v.0).reduce(f32::max);
        let decode_us = shown().filter_map(|(d, _)| decode_us.get(d)).max();
        let frame_age_ms = f.last_video.map(ago);
        drop(f);
        let paths = self.paths.lock().unwrap().json(now);
        json!({
            "host": host,
            "recv_us": recv_us.map(|v| v as u32),
            "decode_us": decode_us,
            "echo": echo,
            "frame_age_ms": frame_age_ms,
            "path": paths["path"],
            "spares": paths["spares"],
            "log": paths["log"],
        })
    }
}

impl Paths {
    fn json(&self, now: Instant) -> Value {
        let ago = |t: Instant| now.saturating_duration_since(t).as_millis() as u64;
        let row = |r: &PathRow| {
            json!({
                "class": r.class,
                "label": r.label,
                "addr": r.addr.map(|a| a.to_string()),
                "masked": r.addr.filter(|_| r.class != "relay").map(|a| mask(a.ip())),
                "rtt_ms": r.rtt.map(|x| x.0),
                "age_ms": r.rtt.map(|x| ago(x.1)),
                "bw_bps": r.bw_bps,
            })
        };
        json!({
            "path": self.cur.as_ref().map(&row),
            "spares": self.spares.iter().map(&row).collect::<Vec<_>>(),
            // Newest first.
            "log": self.log.iter().rev().map(|e| json!({
                "age_ms": ago(e.at),
                "kind": e.kind,
                "from": e.from,
                "to": e.to,
                "why": e.why,
                "rtt_ms": e.p50_ms,
                "bw_bps": e.bw_bps,
            })).collect::<Vec<_>>(),
        })
    }

    fn remember(&self) {
        let value = self.json(Instant::now());
        *LAST.lock().unwrap() = Some((std::time::SystemTime::now(), value));
    }
}

/// The host's part of the numbers; `stale` when its last report is too old.
fn host_json(e: &QrdEncodeMs, stale: bool) -> Value {
    // Hosts before doc 38 only tell the sum.
    if e.enc_us == 0 {
        return json!({"old": true, "avg_us": e.avg_us});
    }
    let capture = e.capture.enum_value_or_default();
    let still = stale || e.new_frames == 0;
    let has_wait = matches!(
        capture,
        QrdCapture::QRD_CAP_SCK
            | QrdCapture::QRD_CAP_DXGI
            | QrdCapture::QRD_CAP_MUTTER
            | QrdCapture::QRD_CAP_PORTAL
    );
    json!({
        "old": false,
        "still": still,
        "cap_wait_us": (has_wait && !still).then_some(e.cap_wait_us),
        "cap_wait_max_us": (has_wait && !still).then_some(e.cap_wait_max_us),
        "conv_us": (!still).then_some(e.conv_us),
        "enc_us": e.enc_us,
        "queue_us": e.queue_us,
        "capture": match capture {
            QrdCapture::QRD_CAP_UNKNOWN => "",
            QrdCapture::QRD_CAP_SCK => "ScreenCaptureKit",
            QrdCapture::QRD_CAP_QUARTZ => "Quartz",
            QrdCapture::QRD_CAP_DXGI => "DXGI",
            QrdCapture::QRD_CAP_GDI => "GDI",
            QrdCapture::QRD_CAP_MUTTER => "Mutter",
            QrdCapture::QRD_CAP_PORTAL => "Portal",
            QrdCapture::QRD_CAP_X11 => "X11",
            QrdCapture::QRD_CAP_DRM => "DRM",
        },
        "hw": match e.encoder { 1 => Some(false), 2 => Some(true), _ => None },
    })
}

/// An address for a text that leaves the machine: the first two parts (IPv4) or /48 (IPv6).
///
/// 给会离开本机的文本用的地址：IPv4 只留前两段，IPv6 只留 /48。
fn mask(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.x.x", o[0], o[1])
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => mask(v4.into()),
            None => {
                let g = v6.segments();
                format!("{:x}:{:x}:{:x}::x", g[0], g[1], g[2])
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn echo(seq: u32) -> QrdInputEcho {
        QrdInputEcho {
            seq,
            queue_us: 7,
            ..Default::default()
        }
    }

    #[test]
    fn qrd_echo_is_matched() {
        let t = Instant::now();
        let mut p = EchoProbe::default();
        assert_eq!(p.next(t), Some(1));
        // One at a time.
        assert_eq!(p.next(t + ms(600)), None);
        p.reply(echo(9), t + ms(700));
        assert!(p.result.is_none());
        p.reply(echo(1), t + ms(40));
        assert_eq!(p.result.as_ref().unwrap().0, ms(40));
        // A second answer to the same event changes nothing.
        p.reply(echo(1), t + ms(90));
        assert_eq!(p.result.as_ref().unwrap().0, ms(40));
        assert_eq!(p.next(t + ms(499)), None);
        assert_eq!(p.next(t + ms(500)), Some(2));
        // Lost: given up after two seconds, and a late answer does not count.
        assert_eq!(p.next(t + ms(2499)), None);
        p.reply(echo(2), t + ms(2600));
        assert_eq!(p.result.as_ref().unwrap().0, ms(40));
        assert_eq!(p.next(t + ms(2600)), Some(3));
    }

    #[test]
    fn qrd_echo_that_never_comes_is_told() {
        let t = Instant::now();
        let mut p = EchoProbe::default();
        assert_eq!(p.json(t), None);
        p.next(t);
        assert_eq!(p.json(t + ms(100)), None);
        p.reply(echo(1), t + ms(10));
        assert_eq!(p.json(t + ms(100)).unwrap()["rtt_us"], 10_000);
        p.next(t + ms(1000));
        assert_eq!(p.json(t + ms(1500)).unwrap()["rtt_us"], 10_000);
        assert_eq!(p.json(t + ms(3000)).unwrap()["lost"], true);
        // Still lost while the next one is under way, until it is answered.
        p.next(t + ms(3100));
        assert_eq!(p.json(t + ms(3200)).unwrap()["lost"], true);
        p.reply(echo(3), t + ms(3300));
        assert_eq!(p.json(t + ms(3300)).unwrap()["rtt_us"], 200_000);
        // The mouse has not moved for long.
        assert_eq!(p.json(t + ms(14_000)), None);
    }

    #[test]
    fn qrd_display_no_longer_shown_does_not_count() {
        let d = Diag::default();
        let report = |display, enc_us| QrdEncodeMs {
            display,
            enc_us,
            avg_us: enc_us,
            new_frames: 1,
            ..Default::default()
        };
        d.host_report(report(0, 30_000));
        d.host_report(report(1, 4_000));
        d.decode_started(0, Instant::now());
        d.decode_started(1, Instant::now());
        let decode = HashMap::from([(0, 9_000), (1, 2_000)]);
        let v = d.json(&decode);
        assert_eq!(
            (&v["host"]["enc_us"], &v["decode_us"]),
            (&json!(30_000), &json!(9_000))
        );
        {
            let mut f = d.frames.lock().unwrap();
            let old = Instant::now() - HOST_STALE - ms(1);
            f.host.get_mut(&0).unwrap().1 = old;
            f.recv_us.get_mut(&0).unwrap().1 = old;
        }
        let v = d.json(&decode);
        assert_eq!(
            (&v["host"]["enc_us"], &v["decode_us"]),
            (&json!(4_000), &json!(2_000))
        );
    }

    #[test]
    fn qrd_mouse_is_tagged_only_while_the_panel_is_open() {
        let d = Diag::default();
        let mut e = MouseEvent::new();
        d.tag_mouse(&mut e);
        assert_eq!(e.qrd_seq, 0);
        d.json(&Default::default());
        let mut click = MouseEvent {
            mask: 1 << 3 | 1,
            ..Default::default()
        };
        d.tag_mouse(&mut click);
        assert_eq!(click.qrd_seq, 0);
        d.tag_mouse(&mut e);
        assert_eq!(e.qrd_seq, 1);
    }

    #[test]
    fn qrd_host_report_json() {
        let old = QrdEncodeMs {
            avg_us: 5000,
            ..Default::default()
        };
        assert_eq!(host_json(&old, false), json!({"old": true, "avg_us": 5000}));
        let mut e = QrdEncodeMs {
            enc_us: 4000,
            conv_us: 900,
            cap_wait_us: 1200,
            new_frames: 3,
            capture: QrdCapture::QRD_CAP_MUTTER.into(),
            encoder: 2,
            ..Default::default()
        };
        let v = host_json(&e, false);
        assert_eq!((&v["cap_wait_us"], &v["hw"]), (&json!(1200), &json!(true)));
        // Not known for this capture, and nothing to tell while the picture stands still.
        e.capture = QrdCapture::QRD_CAP_X11.into();
        let v = host_json(&e, false);
        assert_eq!(
            (&v["cap_wait_us"], &v["conv_us"]),
            (&Value::Null, &json!(900))
        );
        e.new_frames = 0;
        let v = host_json(&e, false);
        assert_eq!((&v["still"], &v["conv_us"]), (&json!(true), &Value::Null));
    }

    #[test]
    fn qrd_path_log_is_bounded_and_masked() {
        let d = Diag::default();
        for i in 0..40 {
            d.path_event(PathEvent {
                at: Instant::now(),
                kind: "stayed",
                from: i.to_string(),
                to: String::new(),
                why: "",
                p50_ms: None,
                bw_bps: None,
            });
        }
        let row = |class, addr: &str| PathRow {
            class,
            addr: addr.parse().ok(),
            ..Default::default()
        };
        d.set_paths(
            row("relay", "203.0.113.7:21117"),
            vec![
                row("direct", "198.51.100.7:4000"),
                row("direct", "[2001:db8:1:2::3]:4000"),
            ],
        );
        let v = d.json(&Default::default());
        assert_eq!(v["log"].as_array().unwrap().len(), LOG_LEN);
        assert_eq!(v["log"][0]["from"], "39");
        assert_eq!(v["path"]["masked"], Value::Null);
        assert_eq!(v["spares"][0]["masked"], "198.51.x.x");
        assert_eq!(v["spares"][1]["masked"], "2001:db8:1::x");
        d.new_round();
        let v = d.json(&Default::default());
        assert!(v["path"].is_null() && v["log"][0]["from"] == "39");
    }

    /// The server keeps a copy of message.proto that need not be the same; what both
    /// define must not clash.
    #[test]
    fn qrd_proto_copies_agree() {
        fn fields(text: &str) -> HashMap<(String, String), String> {
            let mut out = HashMap::new();
            let mut scope: Vec<String> = Vec::new();
            let plain: Vec<&str> = text
                .lines()
                .map(|l| l.split("//").next().unwrap_or_default())
                .collect();
            for part in plain.join(" ").split_inclusive(['{', '}', ';']) {
                let l = part.split_whitespace().collect::<Vec<_>>().join(" ");
                if let Some(h) = l.strip_suffix('{') {
                    scope.push(h.trim().to_owned());
                } else if l.ends_with('}') {
                    scope.pop();
                } else if let Some((decl, num)) = l.trim_end_matches(';').split_once('=') {
                    let num = num.split('[').next().unwrap_or_default().trim().to_owned();
                    out.insert((scope.join("."), num), decl.trim().to_owned());
                }
            }
            out
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |p: &str| std::fs::read_to_string(root.join(p));
        let client = fields(&read("libs/hbb_common/protos/message.proto").unwrap());
        assert!(client.len() > 500, "{}", client.len());
        // Not there when only the client's source is checked out.
        let Ok(server) = read("../server/libs/hbb_common/protos/message.proto") else {
            return;
        };
        for (k, v) in fields(&server) {
            if let Some(c) = client.get(&k) {
                assert_eq!(c, &v, "{k:?}");
            }
        }
    }
}
