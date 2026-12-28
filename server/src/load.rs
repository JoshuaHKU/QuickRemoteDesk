//! What this machine and this process are using right now, for the console (doc 66 §2).
//!
//! Read from `/proc` and the cgroup every ten seconds into memory; nothing is kept beyond the
//! last sample. Elsewhere than on Linux everything is unknown, which the page shows as a dash.
//!
//! 本机和本进程此刻的占用，给管理台看（设计 66 §2）。每 10 秒从 `/proc` 和 cgroup 读一次，只留最近
//! 一次。不是 Linux 时全部未知，页面显示为短横。

use hbb_common::{log, tokio};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::read_to_string;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(10);
/// A value over its line this long marks the card.
const HIGH_FOR: Duration = Duration::from_secs(60);
const MEM_HIGH_PCT: u64 = 85;
const FD_HIGH_PCT: u64 = 80;

/// Counters only ever going up; two readings give a share.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ticks {
    all: u64,
    idle: u64,
    own: u64,
}

/// One reading. `None` is "not known here".
#[derive(Clone, Debug, Default, PartialEq)]
struct Sample {
    /// Per cent of all cores: everything, and this process.
    cpu: Option<f64>,
    own_cpu: Option<f64>,
    cores: Option<usize>,
    load: Option<[f64; 3]>,
    mem_used: Option<u64>,
    mem_total: Option<u64>,
    /// Resident memory of this process.
    rss: Option<u64>,
    /// What counts against the service's memory limit, and that limit.
    unit_mem: Option<u64>,
    unit_max: Option<u64>,
    fds: Option<u64>,
    fds_max: Option<u64>,
    /// Established TCP connections of each port that is listened on.
    ports: BTreeMap<u16, u64>,
}

#[derive(Default)]
struct State {
    ticks: Option<Ticks>,
    last: Option<(Instant, Sample)>,
    mem_high: Option<Instant>,
    fd_high: Option<Instant>,
}

lazy_static::lazy_static! {
    static ref STATE: Mutex<State> = Default::default();
}

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Reads a sample every ten seconds, whether anybody looks or not.
pub fn spawn() {
    tokio::spawn(async {
        let mut every = tokio::time::interval(EVERY);
        // After a pause the two readings of a CPU share must still be ten seconds apart.
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(e) = tokio::task::spawn_blocking(sample).await {
                log::error!("load: sampling failed: {e}");
            }
        }
    });
}

fn sample() {
    let (s, ticks) = read();
    state().take(s, ticks, Instant::now());
}

impl State {
    fn take(&mut self, mut s: Sample, ticks: Option<Ticks>, now: Instant) {
        if let (Some(a), Some(b)) = (self.ticks, ticks) {
            (s.cpu, s.own_cpu) = shares(a, b);
        }
        self.ticks = ticks;
        let high = |used: Option<u64>, max: Option<u64>, pct: u64| match (used, max) {
            (Some(u), Some(m)) => u as u128 * 100 > m as u128 * pct as u128,
            _ => false,
        };
        let keep = |since: &mut Option<Instant>, high: bool| {
            *since = high.then(|| since.unwrap_or(now));
        };
        keep(
            &mut self.mem_high,
            high(s.unit_mem, s.unit_max, MEM_HIGH_PCT),
        );
        keep(&mut self.fd_high, high(s.fds, s.fds_max, FD_HIGH_PCT));
        self.last = Some((now, s));
    }

    /// What has been over its line for a minute.
    fn warn(&self, now: Instant) -> Vec<&'static str> {
        self.high(now, HIGH_FOR)
    }

    fn high(&self, now: Instant, at_least: Duration) -> Vec<&'static str> {
        [("mem", self.mem_high), ("fd", self.fd_high)]
            .into_iter()
            .filter(|(_, since)| since.map_or(false, |t| now.duration_since(t) >= at_least))
            .map(|(k, _)| k)
            .collect()
    }
}

/// What has been over its line at least this long (alarm 2029).
pub fn high_for(at_least: Duration) -> Vec<&'static str> {
    state().high(Instant::now(), at_least)
}

/// The last sample as the console gets it. `names` says what the ports are for.
pub fn json(names: &[(u16, &'static str)]) -> Value {
    let st = state();
    let now = Instant::now();
    let (age, s) = match &st.last {
        Some((at, s)) => (Some(now.duration_since(*at).as_secs()), s.clone()),
        None => (None, Sample::default()),
    };
    let ports: Vec<Value> = names
        .iter()
        .filter_map(|(p, name)| Some(json!({"port": p, "name": name, "conns": s.ports.get(p)?})))
        .collect();
    json!({
        "age_secs": age,
        "cpu": s.cpu, "own_cpu": s.own_cpu, "cores": s.cores, "load": s.load,
        "mem_used": s.mem_used, "mem_total": s.mem_total, "rss": s.rss,
        "unit_mem": s.unit_mem, "unit_max": s.unit_max,
        "fds": s.fds, "fds_max": s.fds_max,
        "ports": ports,
        "warn": st.warn(now),
    })
}

/// The ports of this installation, all derived from the signalling port `p`. The relay's are
/// its defaults; they are only shown when something listens there.
pub fn port_names(p: u16) -> Vec<(u16, &'static str)> {
    let at = |d: i32| u16::try_from(p as i32 + d).unwrap_or(0);
    let mut v = vec![
        (p, "signal"),
        (at(-1), "nat"),
        (at(2), "ws"),
        (at(-2), "http"),
        (crate::api::tls_port(p as i32), "https"),
    ];
    if crate::switches::web() {
        v.extend(crate::switches::web_port().map(|w| (w, "web")));
    }
    v.extend([(at(1), "relay"), (at(3), "relay_ws")]);
    let mut seen = HashSet::new();
    v.retain(|(p, _)| *p != 0 && seen.insert(*p));
    v
}

// -------------------------------------------------------------------- reading

fn read() -> (Sample, Option<Ticks>) {
    let text = |p: &str| read_to_string(p).unwrap_or_default();
    let (mem_total, mem_used) = meminfo(&text("/proc/meminfo"));
    let (unit_mem, unit_max) = cgroup(Path::new("/sys/fs/cgroup"), &text("/proc/self/cgroup"));
    let mut ports = BTreeMap::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        tcp(&text(f), &mut ports);
    }
    let stat = text("/proc/stat");
    let ticks = cpu_total(&stat).zip(cpu_own(&text("/proc/self/stat")));
    let s = Sample {
        cpu: None,
        own_cpu: None,
        cores: cores(&stat),
        load: loadavg(&text("/proc/loadavg")),
        mem_used,
        mem_total,
        rss: kb_line(&text("/proc/self/status"), "VmRSS:"),
        unit_mem,
        unit_max,
        // The directory itself is open while it is read.
        fds: std::fs::read_dir("/proc/self/fd")
            .ok()
            .map(|d| (d.count() as u64).saturating_sub(1)),
        fds_max: fd_limit(&text("/proc/self/limits")),
        ports,
    };
    (s, ticks.map(|((all, idle), own)| Ticks { all, idle, own }))
}

/// Per cent of all cores between two readings: everything, and this process.
fn shares(a: Ticks, b: Ticks) -> (Option<f64>, Option<f64>) {
    let all = b.all.saturating_sub(a.all);
    if all == 0 {
        return (None, None);
    }
    let pct = |n: u64| Some((n.min(all) as f64 * 1000.0 / all as f64).round() / 10.0);
    // The idle counter may go back a little (proc(5)).
    let idle = b.idle.saturating_sub(a.idle).min(all);
    (pct(all - idle), pct(b.own.saturating_sub(a.own)))
}

/// `(all, idle)` of the first line of `/proc/stat`; waiting for a disk is idle.
fn cpu_total(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().next()?.strip_prefix("cpu ")?;
    // The two after "steal" are guests, already counted in the first two.
    let n: Vec<u64> = line
        .split_whitespace()
        .take(8)
        .map_while(|x| x.parse().ok())
        .collect();
    (n.len() >= 5).then(|| (n.iter().sum(), n[3] + n[4]))
}

/// The number of cores in `/proc/stat`.
fn cores(stat: &str) -> Option<usize> {
    let n = stat
        .lines()
        .filter(|l| l.starts_with("cpu") && !l.starts_with("cpu "))
        .count();
    (n > 0).then_some(n)
}

/// User and system time from `/proc/self/stat`. The name before them may hold anything.
fn cpu_own(stat: &str) -> Option<u64> {
    let mut rest = stat.rsplit_once(')')?.1.split_whitespace().skip(11);
    let user: u64 = rest.next()?.parse().ok()?;
    Some(user + rest.next()?.parse::<u64>().ok()?)
}

fn loadavg(s: &str) -> Option<[f64; 3]> {
    let mut n = s.split_whitespace().map_while(|x| x.parse().ok());
    Some([n.next()?, n.next()?, n.next()?])
}

/// A `Name:   123 kB` line in bytes.
fn kb_line(s: &str, name: &str) -> Option<u64> {
    let line = s.lines().find_map(|l| l.strip_prefix(name))?;
    let kb: u64 = line.split_whitespace().next()?.parse().ok()?;
    kb.checked_mul(1024)
}

/// Total memory and what is in use, caches not counted.
fn meminfo(s: &str) -> (Option<u64>, Option<u64>) {
    let total = kb_line(s, "MemTotal:");
    let free = kb_line(s, "MemAvailable:");
    (total, total.zip(free).map(|(t, f)| t.saturating_sub(f)))
}

/// The soft limit in `/proc/self/limits`; `None` for "unlimited".
fn fd_limit(s: &str) -> Option<u64> {
    let line = s.lines().find_map(|l| l.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

/// Memory of this service's cgroup (v2) and the lowest limit on the way up. File cache that can
/// simply be dropped does not count: with it a service that writes logs is always near its limit.
///
/// 本服务 cgroup（v2）的内存，以及逐级向上最低的上限。随时可以丢弃的文件缓存不算在内，否则写日志的
/// 服务总像是快到上限。
fn cgroup(root: &Path, own: &str) -> (Option<u64>, Option<u64>) {
    let Some(rel) = own.lines().find_map(|l| l.strip_prefix("0::/")) else {
        return (None, None);
    };
    let dir = root.join(rel);
    let num =
        |d: &Path, f: &str| -> Option<u64> { read_to_string(d.join(f)).ok()?.trim().parse().ok() };
    let cache = read_to_string(dir.join("memory.stat"))
        .ok()
        .and_then(|s| {
            let n = s.lines().find_map(|l| l.strip_prefix("inactive_file "))?;
            n.trim().parse::<u64>().ok()
        })
        .unwrap_or(0);
    let used = num(&dir, "memory.current").map(|n| n.saturating_sub(cache));
    let max = dir
        .ancestors()
        .take_while(|d| d.starts_with(root))
        .filter_map(|d| num(d, "memory.max"))
        .min();
    (used, max)
}

/// Adds one table of `/proc/net` to `ports`: those listened on, with their connections.
fn tcp(table: &str, ports: &mut BTreeMap<u16, u64>) {
    let mut up: BTreeMap<u16, u64> = BTreeMap::new();
    for l in table.lines().skip(1) {
        let mut f = l.split_whitespace();
        let (Some(local), Some(state)) = (f.nth(1), f.nth(1)) else {
            continue;
        };
        let port = local.rsplit_once(':').map(|(_, p)| p);
        let Some(port) = port.and_then(|p| u16::from_str_radix(p, 16).ok()) else {
            continue;
        };
        match state {
            "0A" => {
                ports.entry(port).or_default();
            }
            "01" => *up.entry(port).or_default() += 1,
            _ => {}
        }
    }
    for (p, n) in up {
        *ports.entry(p).or_default() += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_shares() {
        let stat = "cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1 1 1 1 1\ncpu1 1 1 1 1 1\nintr 5\n";
        assert_eq!(cpu_total(stat), Some((1000, 800)));
        assert_eq!(cores(stat), Some(2));
        assert_eq!((cpu_total(""), cores("")), (None, None));
        // A name with spaces and brackets in it.
        let own = "42 (a b) c) S 1 2 3 4 5 6 7 8 9 10 30 12 0 0 20 0 9 0 1 2 3";
        assert_eq!(cpu_own(own), Some(42));
        assert_eq!(cpu_own("42 (x) S 1"), None);
        let t = |all, idle, own| Ticks { all, idle, own };
        let (a, b) = (t(1000, 800, 10), t(2000, 1550, 135));
        assert_eq!(shares(a, b), (Some(25.0), Some(12.5)));
        // Nothing passed, and counters that went back.
        assert_eq!(shares(b, b), (None, None));
        assert_eq!(shares(t(0, 9, 9), t(10, 0, 0)), (Some(100.0), Some(0.0)));
    }

    #[test]
    fn memory_load_and_limits() {
        let m = "MemTotal:       2000 kB\nMemFree:  10 kB\nMemAvailable:   1500 kB\n";
        assert_eq!(meminfo(m), (Some(2000 * 1024), Some(500 * 1024)));
        assert_eq!(meminfo("MemTotal: x\n"), (None, None));
        assert_eq!(kb_line("Name: x\nVmRSS:\t  12 kB\n", "VmRSS:"), Some(12288));
        assert_eq!(loadavg("0.10 0.20 3.00 1/99 7"), Some([0.1, 0.2, 3.0]));
        assert_eq!(loadavg("0.10"), None);
        let l = "Limit   Soft Limit  Hard Limit  Units\nMax open files    1024   4096   files\n";
        assert_eq!(fd_limit(l), Some(1024));
        assert_eq!(fd_limit("Max open files unlimited"), None);
    }

    #[test]
    fn connections_by_port() {
        let head = "  sl  local_address rem_address   st tx_queue\n";
        let v4 = format!(
            "{head}   0: 00000000:A09C 00000000:0000 0A 0\n   1: 0100007F:A09C 0100007F:1111 01 0\n   2: 0100007F:A09C 0100007F:1112 06 0\n   3: 0100007F:2222 0100007F:A09C 01 0\n   junk\n"
        );
        let v6 = format!("{head}   0: {0}:A09C {0}:1113 01 0\n", "0".repeat(32));
        let mut p = BTreeMap::new();
        tcp(&v4, &mut p);
        tcp(&v6, &mut p);
        tcp("", &mut p);
        assert_eq!(p.get(&0xA09C), Some(&2));
        // An outgoing connection's own port: there, but no port of ours has its number.
        assert_eq!(p.get(&0x2222), Some(&1));
    }

    #[test]
    fn the_lowest_limit_counts_and_cache_does_not() {
        let root = std::env::temp_dir().join(format!("qrd-cg-{}", std::process::id()));
        let unit = root.join("system.slice/x.service");
        std::fs::create_dir_all(&unit).unwrap();
        let put = |p: &Path, s: &str| std::fs::write(p, s).unwrap();
        put(&unit.join("memory.current"), "1000\n");
        put(&unit.join("memory.stat"), "anon 5\ninactive_file 400\n");
        put(&unit.join("memory.max"), "max\n");
        let own = "0::/system.slice/x.service\n";
        assert_eq!(cgroup(&root, own), (Some(600), None));
        put(&root.join("system.slice/memory.max"), "5000\n");
        assert_eq!(cgroup(&root, own), (Some(600), Some(5000)));
        put(&unit.join("memory.max"), "2000\n");
        assert_eq!(cgroup(&root, own), (Some(600), Some(2000)));
        assert_eq!(cgroup(&root, "3:memory:/x\n"), (None, None));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn marked_after_a_minute() {
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let s = |mem, fds| Sample {
            unit_mem: Some(mem),
            unit_max: Some(100),
            fds: Some(fds),
            fds_max: Some(100),
            ..Default::default()
        };
        let mut st = State::default();
        st.take(s(86, 80), None, at(0));
        st.take(s(90, 80), None, at(50));
        assert!(st.warn(at(59)).is_empty());
        assert_eq!(st.warn(at(60)), ["mem"]);
        // Back at the line: over at once.
        st.take(s(85, 81), None, at(70));
        assert!(st.warn(at(70)).is_empty());
        assert_eq!(st.warn(at(130)), ["fd"]);
        // Unknown is not high.
        st.take(Sample::default(), None, at(140));
        assert!(st.warn(at(999)).is_empty());
    }

    #[test]
    fn unknown_elsewhere() {
        sample();
        let v = json(&port_names(21116));
        assert!(v["warn"].as_array().unwrap().is_empty());
        if cfg!(target_os = "linux") {
            assert!(v["mem_total"].as_u64().unwrap() > 0 && v["fds"].as_u64().unwrap() > 0);
        } else {
            assert!(v["cpu"].is_null() && v["mem_total"].is_null() && v["fds"].is_null());
        }
    }

    #[test]
    fn ports_from_the_base() {
        let v = port_names(21116);
        assert_eq!(v[0], (21116, "signal"));
        assert!(v.contains(&(21117, "relay")) && v.contains(&(21114, "http")));
        assert!(!port_names(1).iter().any(|(p, _)| *p == 0));
    }
}
