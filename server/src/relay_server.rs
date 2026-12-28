//! The relay: joins two TCP or WebSocket legs that name the same session uuid
//! and copies bytes between them.
//!
//! The relay never holds a session key: what it forwards is encrypted between
//! the two devices. A leg has to give the server's public key as licence key,
//! but that key is no secret, so until two legs are paired every peer counts as
//! unauthenticated and is limited (see `conngate.rs`): connections per source,
//! frame size and waiting time. Bandwidth per session and in total, the
//! blacklist and the blocklist are enforced here; KCP legs come in through
//! `relay_udp.rs` and are paired by the same code.
//!
//! 中继：把报出同一会话 uuid 的两段连接（TCP 或 WebSocket）接在一起，来回转发数据。
//! 中继没有会话密钥，转发的内容在两台设备之间已经加密。连接要给出服务器公钥作为
//! 密钥，但公钥不是秘密，所以配对之前一律按未验证身份对待，限制连接数、帧长和等待
//! 时间（见 `conngate.rs`）。带宽限制和黑名单也在这里执行；KCP 连接从 `relay_udp.rs`
//! 进来，走同一套配对代码。

use crate::relay_leg::{
    recv, Cut, KcpLeg, Socket, StreamTrait, TcpLeg, Unanswered, GONE_AFTER, PAUSE_MAX,
};
use async_speed_limit::Limiter;
use hbb_common::{
    allow_err,
    anyhow::anyhow,
    bytes::BytesMut,
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::RwLock,
        time::{Duration, Instant},
    },
    ResultType,
};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    future::poll_fn,
    io::prelude::*,
    io::Error,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Mutex,
    },
};

type Usage = (usize, usize, usize, usize);

/// A connection's place in its gate; `None` for loopback, which has none.
type Permit = Option<crate::conngate::Permit>;

/// A leg waiting for its partner, tagged so that only its own wait removes it.
/// The place in the gate goes with the stream: whoever holds the leg, the table
/// or the relay that took it, gives the place back by dropping both.
///
/// 等待配对的一段连接，带编号，只有它自己的等待才能移除它。连接名额与流放在一起：谁持有这段
/// 连接（等待表，或取走它的转发任务），谁丢弃它时就归还名额，所以恰好归还一次。
struct Waiting {
    seq: u64,
    // Dropped in this order: the connection is closed before its place is free.
    stream: Box<dyn StreamTrait>,
    permit: Permit,
}

/// One leg's turn in `PEERS`; ends with its task, however that ends.
///
/// 一段连接在 `PEERS` 里的等待；所在任务无论怎样结束（到时、被取消），都随之移除。
struct Wait {
    uuid: String,
    seq: u64,
}

impl Drop for Wait {
    fn drop(&mut self) {
        let mut m = peers();
        // Remove only our own wait: the partner may have taken it, and another
        // leg may wait under the uuid now.
        let own = m.get(&self.uuid).map(|w| w.seq) == Some(self.seq);
        let gone = if own { m.remove(&self.uuid) } else { None };
        drop(m);
        drop(gone);
    }
}

/// The traffic of the sessions. Never held across an `await`.
fn usage() -> std::sync::RwLockReadGuard<'static, HashMap<String, Usage>> {
    USAGE.read().unwrap_or_else(|e| e.into_inner())
}

fn usage_mut() -> std::sync::RwLockWriteGuard<'static, HashMap<String, Usage>> {
    USAGE.write().unwrap_or_else(|e| e.into_inner())
}

/// The table of waiting legs. Never held across an `await`.
fn peers() -> std::sync::MutexGuard<'static, HashMap<String, Waiting>> {
    PEERS.lock().unwrap_or_else(|e| e.into_inner())
}

lazy_static::lazy_static! {
    static ref PEERS: std::sync::Mutex<HashMap<String, Waiting>> = Default::default();
    /// Doc 29 (29b A2): concurrent relay legs and new ones per source.
    static ref GATE: crate::conngate::ConnGate = crate::conngate::ConnGate::from_env(
        "relay",
        "QRD_RELAY_MAX_CONN",
        4096,
        "QRD_RELAY_CONN_PER_MIN",
        120,
        "QRD_RELAY_MAX_PER_SOURCE",
        256,
    );
    /// Doc 43 SC-06: WebSocket legs. Each can make the relay hold an unfinished
    /// message of up to `RELAY_PAIRED_MAX_FRAME`, so together they must stay well
    /// below the unit's MemoryMax. Counts loopback: a reverse proxy on this host
    /// brings everybody's connections from there.
    ///
    /// Doc 46 S-05/S-09: tungstenite allocates (and zeroes) a frame's announced
    /// length as soon as the header arrives, about 32 MiB per leg in practice,
    /// before the leg is paired. So 8 legs in all (~256 MiB, well under
    /// MemoryMax=1G) and 2 per source, each with its own variable: they used
    /// to share one, so a single address could hold every leg.
    static ref WS_GATE: crate::conngate::ConnGate = crate::conngate::ConnGate::from_env(
        "relay (WebSocket)",
        "QRD_RELAY_WS_MAX_CONN",
        WS_MAX_CONN_DEFAULT,
        "QRD_RELAY_CONN_PER_MIN",
        120,
        "QRD_RELAY_WS_MAX_PER_SOURCE",
        WS_MAX_PER_SOURCE_DEFAULT,
    )
    .counting_loopback();
    /// Held only for a moment, never over an `await`, see [`usage`] and [`usage_mut`].
    static ref USAGE: std::sync::RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s
static PEER_SEQ: AtomicU64 = AtomicU64::new(1);
static PEERS_FULL_LOG: AtomicU64 = AtomicU64::new(0);
/// How long a leg waits for its partner.
const PAIR_WAIT: Duration = Duration::from_secs(30);
/// Doc 29 (29b A3): legs waiting for a partner, at most.
const PEERS_MAX: usize = 2048;
/// A session in which nothing comes from either side for longer ends.
const IDLE_MAX: Duration = Duration::from_secs(30);
/// Doc 46 S-05/S-09: WebSocket legs at once, in all and per source.
const WS_MAX_CONN_DEFAULT: usize = 8;
const WS_MAX_PER_SOURCE_DEFAULT: usize = 2;
const BLACKLIST_FILE: &str = "blacklist.txt";
const BLOCKLIST_FILE: &str = "blocklist.txt";

/// How an address is written in `BLACKLIST` and `BLOCKLIST`. On a dual-stack
/// listener an IPv4 client comes as `::ffff:a.b.c.d`; the lists hold `a.b.c.d`.
///
/// 名单里地址的写法。双栈监听上 IPv4 客户端以 `::ffff:a.b.c.d` 出现，而名单里是 `a.b.c.d`，
/// 不归一就查不到，封禁不起作用。
fn list_key(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// An entry of the lists as typed, in the same form if it is an address;
/// anything else is kept as it is.
///
/// 名单里手写的一项：是地址就写成同样的形式，不是地址则原样保留。
fn list_entry(s: &str) -> String {
    s.parse().map(list_key).unwrap_or_else(|_| s.to_owned())
}

/// The addresses in a list file: one per line, up to the first space.
fn list_file(contents: &str) -> impl Iterator<Item = String> + '_ {
    contents
        .lines()
        .filter_map(|x| x.trim().split(' ').next())
        .filter(|x| !x.is_empty())
        .map(list_entry)
}

/// Runs QRDeskRelay until a termination signal or a fatal error: loads `blacklist.txt` / `blocklist.txt`
/// from the working directory, then serves relay legs on `port` (TCP, plus
/// KCP over UDP) and WebSocket on `port + 2`, on `bind_addr` or every address.
/// `key` is the server key option (see `get_server_sk`).
#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(bind_addr: Option<IpAddr>, port: &str, key: &str) -> ResultType<()> {
    let key = get_server_sk(key);
    if let Ok(mut file) = std::fs::File::open(BLACKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            BLACKLIST.write().await.extend(list_file(&contents));
        }
    }
    log::info!(
        "#blacklist({}): {}",
        BLACKLIST_FILE,
        BLACKLIST.read().await.len()
    );
    if let Ok(mut file) = std::fs::File::open(BLOCKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            BLOCKLIST.write().await.extend(list_file(&contents));
        }
    }
    log::info!(
        "#blocklist({}): {}",
        BLOCKLIST_FILE,
        BLOCKLIST.read().await.len()
    );
    let port: u16 = port.parse()?;
    log::info!("Listening on tcp :{}", port);
    // b45: report to the main server when registration is configured;
    // b50: to each server listed (main and backup ID server).
    match qrdeskserver::relay_hb::configs_from(
        crate::common::get_arg,
        port,
        crate::relay_udp::enabled(),
        crate::version::VERSION,
    ) {
        Ok(cfgs) => {
            let stats: qrdeskserver::relay_hb::StatsFn = std::sync::Arc::new(relay_stats);
            for cfg in cfgs {
                qrdeskserver::relay_hb::spawn(cfg, stats.clone());
            }
        }
        Err(e) => log::error!("relay registration: {e}"),
    }
    let port2 = port + 2;
    let ws = ws_enabled();
    if ws {
        log::info!("Listening on websocket :{}", port2);
    } else {
        log::info!(
            "WebSocket relay on :{} is off (QRDesk clients do not use it); set QRD_RELAY_WS=Y to turn it on",
            port2
        );
    }
    let main_task = async move {
        loop {
            log::info!("Start");
            let listener2 = if ws {
                Some(crate::common::listen_tcp(bind_addr, port2).await?)
            } else {
                None
            };
            io_loop(
                crate::common::listen_tcp(bind_addr, port).await?,
                listener2,
                crate::common::listen_console(bind_addr, port).await?,
                udp_bind_addr(bind_addr, port),
                &key,
            )
            .await;
        }
    };
    let listen_signal = crate::common::listen_signal();
    tokio::select!(
        res = main_task => res,
        res = listen_signal => res,
    )
}

/// Doc 46 S-05: the WebSocket listener (port + 2) only with `QRD_RELAY_WS=Y`.
/// QRDesk clients never use it ("allow-websocket" is off by default), and a
/// leg there can hold tens of MiB before it is paired.
fn ws_enabled() -> bool {
    ws_switch(crate::common::get_arg_opt("QRD_RELAY_WS").as_deref())
}

/// `QRD_RELAY_WS`'s value: on only for Y (or yes / 1 / true / on), any case,
/// as `QRD_RUNTIME_CONSOLE`.
fn ws_switch(v: Option<&str>) -> bool {
    matches!(
        v.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("y" | "yes" | "1" | "true" | "on")
    )
}

/// Reads the bandwidth options (`DOWNGRADE_THRESHOLD`, `DOWNGRADE_START_CHECK`,
/// `LIMIT_SPEED`, `TOTAL_BANDWIDTH`, `SINGLE_BANDWIDTH`); unset or non-positive
/// values keep the built-in defaults. Each effective value is logged.
fn check_params() {
    let tmp = crate::common::get_arg("DOWNGRADE_THRESHOLD")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        DOWNGRADE_THRESHOLD_100.store((tmp * 100.) as _, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    let tmp = crate::common::get_arg("DOWNGRADE_START_CHECK")
        .parse::<usize>()
        .unwrap_or(0);
    if tmp > 0 {
        DOWNGRADE_START_CHECK.store(tmp * 1000, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    let tmp = crate::common::get_arg("LIMIT_SPEED")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        LIMIT_SPEED.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("TOTAL_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        TOTAL_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }

    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    let tmp = crate::common::get_arg("SINGLE_BANDWIDTH")
        .parse::<f64>()
        .unwrap_or(0.);
    if tmp > 0. {
        SINGLE_BANDWIDTH.store((tmp * 1024. * 1024.) as usize, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

/// The relay's runtime console (loopback TCP on the relay port): one text
/// command in, its text answer out (`h` lists the commands).
async fn check_cmd(cmd: &str, limiter: Limiter) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    match fds.next() {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(list_entry(ip));
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(&list_entry(ip));
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.contains(&list_entry(ip)));
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(list_entry(ip));
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(&list_entry(ip));
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.contains(&list_entry(ip)));
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        DOWNGRADE_THRESHOLD_100.store((v * 100.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<usize>() {
                    if v > 0 {
                        DOWNGRADE_START_CHECK.store(v * 1000, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        LIMIT_SPEED.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        TOTAL_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                        limiter.set_speed_limit(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Ok(v) = v.parse::<f64>() {
                    if v > 0. {
                        SINGLE_BANDWIDTH.store((v * 1024. * 1024.) as _, Ordering::SeqCst);
                    }
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> =
                usage().iter().map(|x| (x.0.clone(), *x.1)).collect();
            tmp.sort_by_key(|x| std::cmp::Reverse((x.1).1));
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

/// Live relayed sessions and their current total Mbit/s (the `usage`
/// console command's numbers), for the heartbeat.
fn relay_stats() -> (u32, f64) {
    match USAGE.try_read() {
        // `speed` is bits per millisecond, i.e. kbit/s.
        Ok(u) => (
            u.len() as u32,
            u.values().map(|x| x.3 as f64).sum::<f64>() / 1000.0,
        ),
        Err(_) => (0, 0.0),
    }
}

/// The relay's accept loop: TCP legs on `listener`, WebSocket legs on
/// `listener2`, the loopback console, and KCP legs from the UDP socket (when
/// enabled). Returns when a listener fails for good; the caller rebinds.
async fn io_loop(
    listener: TcpListener,
    listener2: Option<TcpListener>,
    listener_console: Option<TcpListener>,
    udp_addr: Option<SocketAddr>,
    key: &str,
) {
    check_params();
    let limiter = <Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
    // legacy 1.9.1: KCP legs over UDP on the same port number.
    let (kcp_tx, mut kcp_rx) = tokio::sync::mpsc::channel::<crate::relay_udp::Accepted>(64);
    let udp_task = match udp_addr {
        // TCP legs are served meanwhile when another program has the port.
        Some(a) => Some(tokio::spawn(async move {
            let what = format!("udp {a} (KCP relay legs)");
            let udp = crate::common::open_port(&what, || bind_udp(a)).await;
            log::info!("Listening on {what}");
            let blocked = |ip: IpAddr| {
                BLOCKLIST
                    .try_read()
                    .map(|b| b.contains(&list_key(ip)))
                    .unwrap_or(false)
            };
            crate::relay_udp::serve(std::sync::Arc::new(udp), blocked, kcp_tx).await;
        })),
        None => {
            log::info!("Relay over UDP disabled (QRD_RELAY_UDP=N)");
            None
        }
    };
    let _udp_task = AbortOnDrop(udp_task);
    loop {
        tokio::select! {
            Some(acc) = kcp_rx.recv() => {
                let ip = list_key(acc.addr.ip());
                if BLOCKLIST.read().await.get(&ip).is_some() {
                    log::info!("{} blocked", ip);
                    continue;
                }
                let Ok(permit) = GATE.try_admit(acc.addr.ip()) else {
                    continue;
                };
                log::info!("Relay KCP leg from {} (fec {})", acc.addr, acc.fec_k);
                let key = key.to_owned();
                let limiter = limiter.clone();
                let addr = acc.addr;
                tokio::spawn(async move {
                    make_pair_(KcpLeg { stream: acc.stream, guard: acc.guard, rtt: acc.rtt }, addr, &key, limiter, permit).await;
                });
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                        crate::conngate::accept_pause("listener", &err).await;
                    }
                    Err(err) => {
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener2.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, true).await;
                    }
                    Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                        crate::conngate::accept_pause("listener2", &err).await;
                    }
                    Err(err) => {
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, &limiter, key, false).await;
                    }
                    Err(err) if crate::conngate::accept_error_is_transient(&err) => {
                        crate::conngate::accept_pause("console listener", &err).await;
                    }
                    Err(err) => {
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(t) = self.0.take() {
            t.abort();
        }
    }
}

/// Where the UDP side of the relay listens, or `None` when it is switched off.
/// QRDesk b45: all interfaces means dual-stack `[::]` (IPv4 clients arrive
/// as mapped addresses), so a relay host with only IPv6 serves KCP legs too;
/// `io_loop` falls back to `0.0.0.0` where IPv6 is unavailable.
fn udp_bind_addr(bind_addr: Option<IpAddr>, port: u16) -> Option<SocketAddr> {
    if !crate::relay_udp::enabled() {
        return None;
    }
    let ip = match bind_addr {
        Some(ip) if !ip.is_unspecified() => ip,
        _ => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    Some(SocketAddr::new(ip, port))
}

/// Binds the relay's UDP socket; `[::]` falls back to `0.0.0.0`.
async fn bind_udp(a: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    match tokio::net::UdpSocket::bind(a).await {
        Err(e) if a.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) => {
            let v4 = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), a.port());
            let udp = tokio::net::UdpSocket::bind(v4).await?;
            log::warn!("relay udp bind {a} failed ({e}), IPv4 only");
            Ok(udp)
        }
        r => r,
    }
}

/// A new relay-port (or WebSocket, `ws`) connection: from loopback over
/// plain TCP it is a console command; otherwise it is paired as a relay leg
/// in its own task.
async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    limiter: &Limiter,
    key: &str,
    ws: bool,
) {
    let ip = hbb_common::try_into_v4(addr).ip();
    if !ws && ip.is_loopback() && crate::common::runtime_console_enabled() {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            let mut stream = stream;
            let mut buffer = [0; 1024];
            if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, limiter).await;
                    stream.write_all(res.as_bytes()).await.ok();
                }
            }
        });
        return;
    }
    let gate: &crate::conngate::ConnGate = if ws { &WS_GATE } else { &GATE };
    let Ok(permit) = gate.try_admit(addr.ip()) else {
        return;
    };
    let ip = list_key(ip);
    if BLOCKLIST.read().await.get(&ip).is_some() {
        log::info!("{} blocked", ip);
        return;
    }
    let key = key.to_owned();
    let limiter = limiter.clone();
    tokio::spawn(async move {
        let trusted = if ws {
            crate::common::trusted_proxies()
        } else {
            Vec::new()
        };
        allow_err!(make_pair(stream, addr, &key, limiter, ws, trusted, permit).await);
    });
}

/// Accepts one relay leg (completing the WebSocket handshake first when
/// `ws`, which is where a trusted proxy's client address is taken) and hands
/// it to `make_pair_`.
async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    ws: bool,
    trusted: Vec<ipnetwork::IpNetwork>,
    permit: Permit,
) -> ResultType<()> {
    Socket::of(&stream).keep_alive();
    if ws {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        // X-Real-IP / X-Forwarded-For are believed only when the TCP
        // peer is a reverse proxy listed in TRUSTED_PROXIES (the same setting
        // the API listeners use). Anyone else reaching this port directly
        // would otherwise pick the address the blocklists and logs see.
        let callback = |req: &Request, response: Response| {
            let headers = req.headers();
            // The last one: those before it may be the client's.
            let h = |k: &str| headers.get_all(k).iter().next_back().map(|v| v.as_bytes());
            let ip = crate::common::ws_client_ip(
                addr.ip(),
                h("X-Real-IP"),
                h("X-Forwarded-For"),
                &trusted,
            );
            if ip != addr.ip() {
                addr = SocketAddr::new(ip, 0);
            }
            Ok(response)
        };
        let ws_stream = timeout(
            crate::conngate::WS_HANDSHAKE_MS,
            tokio_tungstenite::accept_hdr_async_with_config(
                stream,
                callback,
                Some(crate::conngate::ws_config_relay()),
            ),
        )
        .await??;
        // Before the handshake only the proxy's address was looked up.
        // 握手前查的是代理的地址，换成真实地址后要再查一次。
        let ip = list_key(addr.ip());
        if BLOCKLIST.read().await.contains(&ip) {
            log::info!("{} blocked", ip);
            return Ok(());
        }
        make_pair_(ws_stream, addr, key, limiter, permit).await;
    } else {
        make_pair_(TcpLeg::new(stream, addr), addr, key, limiter, permit).await;
    }
    Ok(())
}

/// Reads the leg's RequestRelay (30 s at most) and checks the licence key.
/// The first leg with a given uuid waits in `PEERS`; the second is paired
/// with it and the two are relayed until either side closes.
///
/// 读取本段的 RequestRelay（最多等 30 秒）并核对密钥；同一 uuid 的第一段先等待，
/// 第二段到达后配对转发。密钥是公开的，配对前的对端等于没有验证过身份，
/// 所以此时只接受小帧。
///
/// `permit` is this leg's place in the gate. A leg that waits leaves it in the
/// table with its stream, so a relayed session holds two until it ends.
///
/// `permit` 是本段占用的名额；等待时与流一起放进等待表，所以一对会话在结束之前一直占两个名额。
async fn make_pair_(
    stream: impl StreamTrait,
    addr: SocketAddr,
    key: &str,
    limiter: Limiter,
    permit: Permit,
) {
    let mut stream = stream;
    // For the lists, the logs and the usage table: IPv4 as IPv4.
    let addr = hbb_common::try_into_v4(addr);
    // Doc 29 (29b A1): before pairing a leg has proven nothing (the key is
    // public), so only its small RequestRelay is accepted.
    stream.set_max_frame(crate::conngate::RELAY_PREPAIR_MAX_FRAME);
    if let Ok(Some(Ok(bytes))) = timeout(30_000, recv(&mut stream)).await {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
            if let Some(rendezvous_message::Union::RequestRelay(rf)) = msg_in.union {
                if !key.is_empty() && rf.licence_key != key {
                    log::warn!("Relay authentication failed from {} - invalid key", addr);
                    return;
                }
                if !rf.uuid.is_empty() {
                    // Take the waiting partner, or wait ourselves, under one
                    // lock: two legs of one uuid always meet.
                    let (partner, wait) = {
                        let mut m = peers();
                        if let Some(w) = m.remove(&rf.uuid) {
                            (Some((w, stream, permit)), None)
                        } else if m.len() < PEERS_MAX {
                            let seq = PEER_SEQ.fetch_add(1, Ordering::Relaxed);
                            let stream = Box::new(stream);
                            m.insert(
                                rf.uuid.clone(),
                                Waiting {
                                    seq,
                                    stream,
                                    permit,
                                },
                            );
                            let uuid = rf.uuid.clone();
                            (None, Some(Wait { uuid, seq }))
                        } else {
                            (None, None)
                        }
                    };
                    if let Some((w, stream, permit)) = partner {
                        // Until the relay ends; dropped after both streams.
                        let _places = (permit, w.permit);
                        let (mut stream, mut peer) = (stream, w.stream);
                        log::info!(
                            "Relayrequest {} from {} got paired ({}<->{})",
                            rf.uuid,
                            addr,
                            stream.kind(),
                            peer.kind()
                        );
                        // legacy 1.9.2: each KCP leg can now report the other's
                        // round trip to path probes.
                        stream.set_peer_rtt(peer.leg_rtt());
                        peer.set_peer_rtt(stream.leg_rtt());
                        let id = format!("{}:{}", addr.ip(), addr.port());
                        usage_mut().insert(id.clone(), Default::default());
                        if !stream.is_ws() && !peer.is_ws() {
                            peer.set_raw();
                            stream.set_raw();
                            log::info!("Both are raw");
                        } else {
                            // Paired: video frames, possibly large key frames.
                            stream.set_max_frame(crate::conngate::RELAY_PAIRED_MAX_FRAME);
                            peer.set_max_frame(crate::conngate::RELAY_PAIRED_MAX_FRAME);
                        }
                        let mut legs: [Box<dyn StreamTrait>; 2] = [Box::new(stream), peer];
                        let (end, left) = relay(addr, &mut legs, limiter, &id).await;
                        usage_mut().remove(&id);
                        log::info!("Relay of {} closed{}", addr, end);
                        end.tell(legs, left).await;
                    } else if let Some(_wait) = wait {
                        log::info!("New relay request {} from {}", rf.uuid, addr);
                        tokio::time::sleep(PAIR_WAIT).await;
                    } else {
                        let now = hbb_common::get_time() as u64 / 1000;
                        let last = PEERS_FULL_LOG.load(Ordering::Relaxed);
                        if now >= last + 60 {
                            PEERS_FULL_LOG.store(now, Ordering::Relaxed);
                            log::warn!(
                                "relay request from {} refused: {} legs already waiting (logged once a minute)",
                                addr,
                                PEERS_MAX
                            );
                        }
                    }
                }
            }
        }
    }
}

/// How a relayed session ended.
enum End {
    /// One side has closed, and everything it sent has been passed on.
    Proper,
    /// One side is gone, or something could not be passed on. The number: the leg whose client took
    /// nothing for too long, or is gone.
    Broken(hbb_common::anyhow::Error, Option<usize>),
    /// Nothing came from either side for [`IDLE_MAX`].
    Idle,
    Blocked,
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            End::Proper => Ok(()),
            End::Broken(e, _) => write!(f, ": {e}"),
            End::Idle => write!(f, ": Timeout"),
            End::Blocked => write!(f, ": blocked"),
        }
    }
}

impl End {
    /// Closes both legs. Unless this was a proper end, their clients can tell. `left`: how long a
    /// client may take for that.
    async fn tell(self, legs: [Box<dyn StreamTrait>; 2], left: Duration) {
        let [a, b] = legs;
        let (of_a, of_b) = match self {
            End::Proper => return,
            End::Broken(_, late) => {
                let how = |i| {
                    if late == Some(i) {
                        Cut::Now
                    } else {
                        Cut::Broken(left)
                    }
                };
                (how(0), how(1))
            }
            End::Idle => (Cut::Idle, Cut::Idle),
            End::Blocked => (Cut::Now, Cut::Now),
        };
        tokio::join!(a.cut(of_a), b.cut(of_b));
    }
}

/// The state of a session that both directions share.
struct Flow {
    /// Since when each leg is being written to.
    sending: [Option<Instant>; 2],
    /// When something was last read or written.
    last: Instant,
    /// Bits: in all, and since the speed was worked out last.
    total: usize,
    total_s: usize,
    /// Held to `LIMIT_SPEED`.
    blacked: bool,
    downgrade: bool,
}

/// The two legs, each read by one direction and written to by the other. All of it runs in one task,
/// so the locks are never contended; they are not held across an `await`.
///
/// 两段连接：每一段由一个方向读、另一个方向写。全部在同一个任务里运行，所以锁不会争用，也不跨 `await` 持有。
struct Session<'a> {
    legs: [Mutex<&'a mut dyn StreamTrait>; 2],
    flow: Mutex<Flow>,
    /// What each client has not answered yet.
    waits: [Mutex<Unanswered>; 2],
    limiter: Limiter,
    blacklist_limiter: Limiter,
    total_limiter: Limiter,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session<'_> {
    /// Passes on what comes from leg `from`, one piece at a time: the next is only read when this one
    /// is written, so a client that takes nothing slows the other one down instead of filling the
    /// memory. The other direction goes on meanwhile. Returns when the session is over.
    ///
    /// 转发来自 `from` 段的内容，一次一块：写完这一块才读下一块，所以客户端不收时是让对方慢下来，而不是占用更多
    /// 内存。另一个方向同时照常进行。会话结束时返回。
    async fn pass(&self, from: usize) -> End {
        let to = 1 - from;
        loop {
            let got = poll_fn(|cx| lock(&self.legs[from]).poll_recv(cx)).await;
            let Some(Ok(bytes)) = got else {
                return self.ended(got, from);
            };
            let nb = bytes.len() * 8;
            let slow = {
                let mut f = lock(&self.flow);
                f.last = Instant::now();
                f.total += nb;
                f.total_s += nb;
                f.blacked || f.downgrade
            };
            if slow {
                self.blacklist_limiter.consume(nb).await;
            } else {
                self.limiter.consume(nb).await;
            }
            self.total_limiter.consume(nb).await;
            lock(&self.flow).sending[to] = Some(Instant::now());
            let started = lock(&self.legs[to]).start_send(bytes.into());
            let sent = match started {
                Ok(()) => poll_fn(|cx| lock(&self.legs[to]).poll_sent(cx)).await,
                Err(e) => Err(e),
            };
            if let Err(e) = sent {
                return End::Broken(e, Some(to));
            }
            let mut f = lock(&self.flow);
            f.sending[to] = None;
            f.last = Instant::now();
        }
    }

    /// What it means that nothing more comes from a leg. Its client went without a proper end if KCP
    /// says so, if the system got no answer, if it broke off while something was being sent to it, or
    /// if it says so itself: with half a frame, or over WebSocket with an empty text. Two raw legs pass
    /// half a frame on as it is, and nothing is seen of it here.
    /// Anything else counts as a proper end, as a TCP connection may be reset after everything has
    /// arrived, and clients up to b82 also drop a WebSocket without closing it when all is well.
    ///
    /// 某一段不再有内容意味着什么。以下情况算客户端没有正常结束就离开：KCP 这样说；系统得不到应答；正在给它发送
    /// 内容时连接中断；或者它自己这样表示：半个帧，经 WebSocket 则是一条空文本。两段都原样转发时，半个帧照样
    /// 传过去，这里看不到。其他情况都当作正常：TCP 连接在全部内容到达之后也可能被重置，而且 b82 及以前的客户端
    /// 正常结束时也会不关闭 WebSocket 就直接断开。
    fn ended(&self, got: Option<Result<BytesMut, Error>>, from: usize) -> End {
        use std::io::ErrorKind::{
            HostUnreachable, InvalidData, NetworkDown, NetworkUnreachable, Other, TimedOut,
            UnexpectedEof,
        };
        let Some(Err(e)) = got else {
            return End::Proper;
        };
        let sending = lock(&self.flow).sending[from].is_some();
        match e.kind() {
            // A router may have said why there was no answer.
            // 得不到应答时，路由器可能说明了原因。
            TimedOut | HostUnreachable | NetworkUnreachable | NetworkDown => {
                End::Broken(e.into(), Some(from))
            }
            UnexpectedEof | InvalidData => End::Broken(e.into(), Some(from)),
            // The rest of a frame is missing. A WebSocket has other errors of this kind.
            Other if !lock(&self.legs[from]).is_ws() => End::Broken(e.into(), Some(from)),
            _ if sending => End::Broken(e.into(), Some(from)),
            _ => End::Proper,
        }
    }

    /// Returns when the session has to end for lack of time: nothing comes, or a client takes
    /// nothing. One that is there may do that for [`PAUSE_MAX`], one that is gone for as long as it
    /// takes to know that. That is asked at any time: the signs of life of a tunnel are so small that
    /// they can always be written, and they count as traffic.
    ///
    /// 会话因为时限而必须结束时返回：没有内容到来，或者某个客户端不收。还在的客户端可以停到 [`PAUSE_MAX`]，
    /// 已经不在的只留到能够确定为止。是否还在随时都要问：隧道的存活信号很小，总能写出去，而且算有动静。
    fn is_late(&self) -> Option<End> {
        let (sending, last) = {
            let f = lock(&self.flow);
            (f.sending, f.last)
        };
        for (i, since) in sending.iter().enumerate() {
            if lock(&self.legs[i]).is_gone(&mut lock(&self.waits[i])) {
                return Some(End::Broken(anyhow!("a client is gone"), Some(i)));
            }
            if since.is_some_and(|t| t.elapsed() >= PAUSE_MAX) {
                return Some(End::Broken(anyhow!("a client takes nothing"), Some(i)));
            }
        }
        if sending != [None, None] || last.elapsed() <= IDLE_MAX {
            return None;
        }
        // The session ends now in any case, and a client that does not answer has not finished it.
        // 会话反正要结束；不应答的客户端并没有正常结束它。
        let silent = self.waits.iter().position(|w| lock(w).is_silent());
        Some(match silent {
            Some(i) => End::Broken(anyhow!("a client does not answer"), Some(i)),
            None => End::Idle,
        })
    }

    /// How long the end of a broken session may take. The time a client has taken nothing before counts,
    /// or two that never read could keep their places for twice as long.
    ///
    /// 没有正常结束的会话，收尾最多用多久。此前客户端停住不收的时间也算在内，否则两个从不读取的客户端可以把
    /// 名额多占一倍时间。
    fn left(&self) -> Duration {
        let sending = lock(&self.flow).sending;
        let waited = sending.iter().flatten().map(|t| t.elapsed()).max();
        PAUSE_MAX
            .saturating_sub(waited.unwrap_or_default())
            .max(GONE_AFTER)
    }
}

/// Copies traffic between two paired legs, both ways at once, under the per-connection
/// (`SINGLE_BANDWIDTH`) and total (`TOTAL_BANDWIDTH`) limits.
/// A connection that stays above the downgrade threshold, or whose IP is
/// blacklisted, is held to `LIMIT_SPEED`; one whose IP is blocklisted is
/// dropped. Returns how it ended, and how long the end may take.
async fn relay(
    addr: SocketAddr,
    legs: &mut [Box<dyn StreamTrait>; 2],
    total_limiter: Limiter,
    id: &str,
) -> (End, Duration) {
    let sb = SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64;
    let [a, b] = legs;
    let ip = list_key(addr.ip());
    let session = Session {
        legs: [Mutex::new(&mut **a), Mutex::new(&mut **b)],
        flow: Mutex::new(Flow {
            sending: [None, None],
            last: Instant::now(),
            total: 0,
            total_s: 0,
            blacked: false,
            downgrade: false,
        }),
        waits: Default::default(),
        limiter: <Limiter>::new(sb),
        blacklist_limiter: <Limiter>::new(LIMIT_SPEED.load(Ordering::SeqCst) as _),
        total_limiter,
    };
    let end = tokio::select! {
        end = session.pass(0) => end,
        end = session.pass(1) => end,
        end = watch(&session, &ip, id, sb) => end,
    };
    (end, session.left())
}

/// Once a second: the lists, the times, and the traffic for the statistics. Returns when the session
/// must end.
async fn watch(session: &Session<'_>, ip: &str, id: &str, sb: f64) -> End {
    let threshold = DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64;
    let downgrade_threshold = (sb * threshold / 100. / 1000.) as usize; // in bit/ms
    let (mut elapsed, mut highest_s) = (0, 0);
    let mut tm = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if BLOCKLIST.read().await.get(ip).is_some() {
            return End::Blocked;
        }
        let blacked = BLACKLIST.read().await.get(ip).is_some();
        if let Some(end) = session.is_late() {
            return end;
        }
        let n = tm.elapsed().as_millis().max(1) as usize;
        tm = Instant::now();
        elapsed += n;
        let mut f = lock(&session.flow);
        f.blacked = blacked;
        let speed = std::mem::take(&mut f.total_s) / n;
        highest_s = highest_s.max(speed);
        let usage = (elapsed as _, f.total as _, highest_s as _, speed as _);
        if elapsed > DOWNGRADE_START_CHECK.load(Ordering::SeqCst)
            && !f.downgrade
            && f.total > elapsed * downgrade_threshold
        {
            f.downgrade = true;
            log::info!(
                "Downgrade {}, exceed downgrade threshold {}bit/ms in {}ms",
                id,
                downgrade_threshold,
                elapsed
            );
        }
        drop(f);
        usage_mut().insert(id.to_owned(), usage);
    }
}

/// The public key relay requests must present, from the `-k` option: a
/// base64 secret key is reduced to its public half; `-` or `_` loads (or
/// creates) `id_ed25519`, waiting up to 10 s for QRDeskServer to create it.
/// Empty means no key check.
fn get_server_sk(key: &str) -> String {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            log::warn!(
                "-k carries the server's private key: any local user can read it in \
                 the process list; use -k _ (id_ed25519 in the working directory)"
            );
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(10_000);
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Key: {}", key);
    }

    key
}

#[cfg(test)]
mod pair_tests {
    //! Doc 29 (29b A1, A3, A4): the frame limit before pairing, the waiting
    //! table's ownership, and the write timeout of a paired leg.
    use super::*;
    use async_trait::async_trait;
    use hbb_common::{bytes::Bytes, tokio::sync::mpsc};
    use std::{
        sync::{atomic::AtomicUsize, Arc},
        task::{Context, Poll},
    };

    struct Fake {
        rx: mpsc::UnboundedReceiver<BytesMut>,
        stall_send: bool,
        /// How it was closed, if not properly.
        cut: Arc<Mutex<Option<Cut>>>,
        /// Since when its client answers nothing.
        gone: Option<Instant>,
        sent: Arc<AtomicUsize>,
        max: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl StreamTrait for Fake {
        fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<BytesMut, Error>>> {
            self.rx.poll_recv(cx).map(|b| b.map(Ok))
        }
        fn start_send(&mut self, _bytes: Bytes) -> ResultType<()> {
            Ok(())
        }
        fn poll_sent(&mut self, _cx: &mut Context<'_>) -> Poll<ResultType<()>> {
            if self.stall_send {
                return Poll::Pending;
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
        fn is_gone(&self, waits: &mut Unanswered) -> bool {
            let silent = self.gone.map_or(Duration::ZERO, |t| t.elapsed());
            waits.asked = crate::relay_leg::unanswered_pings(silent);
            silent >= GONE_AFTER
        }
        async fn cut(self: Box<Self>, how: Cut) {
            *lock(&self.cut) = Some(how);
        }
        fn is_ws(&self) -> bool {
            false
        }
        fn set_raw(&mut self) {}
        fn set_max_frame(&mut self, n: usize) {
            self.max.store(n, Ordering::SeqCst);
        }
    }

    /// A leg that opens with RequestRelay for `uuid`; the sender feeds it.
    fn leg(
        uuid: &str,
        stall_send: bool,
    ) -> (Fake, mpsc::UnboundedSender<BytesMut>, Arc<AtomicUsize>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        tx.send(BytesMut::from(&m.write_to_bytes().unwrap()[..]))
            .unwrap();
        let max = Arc::new(AtomicUsize::new(usize::MAX));
        (
            Fake {
                rx,
                stall_send,
                cut: Default::default(),
                gone: stall_send.then(Instant::now),
                sent: Default::default(),
                max: max.clone(),
            },
            tx,
            max,
        )
    }

    fn addr() -> SocketAddr {
        "198.51.100.9:5000".parse().unwrap()
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    async fn waiting(uuid: &str) -> Option<u64> {
        peers().get(uuid).map(|w| w.seq)
    }

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_wait_removes_only_itself() {
        let limiter = <Limiter>::new(1e9);
        let u = "pair-test-ownership";
        let (a, _ta, amax) = leg(u, false);
        tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
        settle().await;
        assert!(waiting(u).await.is_some(), "the first leg waits");
        assert_eq!(
            amax.load(Ordering::SeqCst),
            crate::conngate::RELAY_PREPAIR_MAX_FRAME
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        // B takes A; C then waits under the same uuid.
        let (b, _tb, _) = leg(u, false);
        tokio::spawn(make_pair_(b, addr(), "", limiter.clone(), None));
        settle().await;
        assert!(waiting(u).await.is_none(), "B took A");
        let (c, _tc, _) = leg(u, false);
        tokio::spawn(make_pair_(c, addr(), "", limiter.clone(), None));
        settle().await;
        let c_seq = waiting(u).await.expect("C waits");
        // A's 30 s end: C's wait is not A's to remove.
        tokio::time::advance(Duration::from_secs(21)).await;
        settle().await;
        assert_eq!(waiting(u).await, Some(c_seq));
        // C's own 30 s end.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert!(waiting(u).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_partner_ends_the_relay() {
        let limiter = <Limiter>::new(1e9);
        let u = "pair-test-stall";
        let (a, ta, _) = leg(u, false);
        let first = tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
        settle().await;
        // Other sessions use the table of the traffic, too. If the relay had to await it, the paused
        // clock would jump ahead meanwhile.
        let (tx, held) = std::sync::mpsc::channel();
        let busy = std::thread::spawn(move || {
            let _usage = usage_mut();
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
        });
        held.recv().unwrap();
        // B never takes what it is sent (a peer that stopped reading).
        let (b, _tb, _) = leg(u, true);
        let second = tokio::spawn(make_pair_(b, addr(), "", limiter.clone(), None));
        settle().await;
        ta.send(BytesMut::from(&b"video"[..])).unwrap();
        // The relay runs in B's task (the second leg); it must end on the
        // write timeout instead of hanging.
        tokio::time::timeout(Duration::from_secs(40), second)
            .await
            .expect("relay ended by the send timeout")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .expect("first leg done")
            .unwrap();
        busy.join().unwrap();
    }

    /// A client that is still there may take nothing for two minutes, but not for ever.
    #[tokio::test(start_paused = true)]
    async fn a_partner_that_pauses_is_waited_for() {
        let u = "pair-test-pause";
        let limiter = <Limiter>::new(1e9);
        let (a, ta, _) = leg(u, false);
        let (sent, cut) = (a.sent.clone(), a.cut.clone());
        tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
        settle().await;
        let (mut b, tb, _) = leg(u, true);
        b.gone = None;
        let late = b.cut.clone();
        let start = Instant::now();
        let relay = tokio::spawn(make_pair_(b, addr(), "", limiter, None));
        settle().await;
        ta.send(BytesMut::from(&b"video"[..])).unwrap();
        // What it sends meanwhile gets through.
        for n in 1..=12 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            tb.send(BytesMut::from(&b"input"[..])).unwrap();
            settle().await;
            assert_eq!(sent.load(Ordering::SeqCst), n);
        }
        assert!(!relay.is_finished());
        relay.await.unwrap();
        let took = start.elapsed();
        assert!((PAUSE_MAX..PAUSE_MAX * 2).contains(&took), "{took:?}");
        // The end does not take as long once more.
        // 收尾不会再等同样长的时间。
        assert_eq!(*lock(&late), Some(Cut::Now));
        assert_eq!(*lock(&cut), Some(Cut::Broken(GONE_AFTER)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_broken_session_has_its_time() {
        let ((mut a, _ta, _), (mut b, _tb, _)) = (leg("left-a", false), leg("left-b", false));
        let limiter = <Limiter>::new(1e9);
        let session = Session {
            legs: [Mutex::new(&mut a), Mutex::new(&mut b)],
            flow: Mutex::new(Flow {
                sending: [None, None],
                last: Instant::now(),
                total: 0,
                total_s: 0,
                blacked: false,
                downgrade: false,
            }),
            waits: Default::default(),
            limiter: limiter.clone(),
            blacklist_limiter: limiter.clone(),
            total_limiter: limiter,
        };
        // The other client may still have much to read.
        assert_eq!(session.left(), PAUSE_MAX);
        lock(&session.flow).sending[1] = Some(Instant::now());
        for (at, left) in [(100, 50), (140, 30), (150, 30)] {
            let since = lock(&session.flow).sending[1].unwrap();
            tokio::time::sleep_until(since + Duration::from_secs(at)).await;
            assert_eq!(session.left(), Duration::from_secs(left));
        }
    }

    /// The sign of life of an idle tunnel is an empty message. It keeps the session, and it arrives.
    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_is_kept() {
        let u = "pair-test-idle";
        let limiter = <Limiter>::new(1e9);
        let (a, _ta, _) = leg(u, false);
        let sent = a.sent.clone();
        tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
        settle().await;
        let (b, tb, _) = leg(u, false);
        let relay = tokio::spawn(make_pair_(b, addr(), "", limiter, None));
        for n in 1..=40 {
            tokio::time::sleep(Duration::from_secs(15)).await;
            tb.send(BytesMut::new()).unwrap();
            settle().await;
            assert_eq!(sent.load(Ordering::SeqCst), n);
        }
        assert!(!relay.is_finished());
        // Without it the session ends as ever.
        timeout(40_000, relay).await.expect("not ended").unwrap();
    }

    /// One client is gone, and the other one's signs of life can still be written to it.
    #[tokio::test(start_paused = true)]
    async fn an_idle_tunnel_whose_client_is_gone_ends() {
        let u = "pair-test-idle-gone";
        let limiter = <Limiter>::new(1e9);
        let (mut a, _ta, _) = leg(u, false);
        a.gone = Some(Instant::now());
        tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
        settle().await;
        let (b, tb, _) = leg(u, false);
        let cut = b.cut.clone();
        let relay = tokio::spawn(make_pair_(b, addr(), "", limiter, None));
        let mut n = 0;
        while !relay.is_finished() {
            tb.send(BytesMut::new()).ok();
            tokio::time::sleep(Duration::from_secs(15)).await;
            n += 1;
            assert!(n < 5, "still there");
        }
        assert!(matches!(*lock(&cut), Some(Cut::Broken(_))));
    }

    /// Nothing comes from either side, so the session ends anyhow. One client no longer answers: the
    /// other one must not take that for a proper end (doc 89b §4).
    #[tokio::test(start_paused = true)]
    async fn a_silent_session_whose_client_is_gone_is_cut() {
        for gone in [false, true] {
            let u = format!("pair-test-silent-{gone}");
            let limiter = <Limiter>::new(1e9);
            let (mut a, _ta, _) = leg(&u, false);
            // Its last answer came after the last content, so the session is idle first.
            a.gone = gone.then(|| Instant::now() + Duration::from_secs(2));
            tokio::spawn(make_pair_(a, addr(), "", limiter.clone(), None));
            settle().await;
            let (b, _tb, _) = leg(&u, false);
            let cut = b.cut.clone();
            let relay = tokio::spawn(make_pair_(b, addr(), "", limiter, None));
            timeout(60_000, relay).await.expect("not ended").unwrap();
            let how = lock(&cut).take();
            assert_eq!(matches!(how, Some(Cut::Broken(_))), gone, "{how:?}");
        }
    }

    /// Doc 77 B7: a leg with a place in `g`.
    fn admitted(
        g: &crate::conngate::ConnGate,
        uuid: &str,
    ) -> (mpsc::UnboundedSender<BytesMut>, tokio::task::JoinHandle<()>) {
        let permit = g.try_admit(addr().ip()).expect("room for a leg");
        assert!(permit.is_some());
        let (s, tx, _) = leg(uuid, false);
        let limiter = <Limiter>::new(1e9);
        (tx, tokio::spawn(make_pair_(s, addr(), "", limiter, permit)))
    }

    fn gate(max: usize) -> crate::conngate::ConnGate {
        crate::conngate::ConnGate::new("test", max, 1000, max)
    }

    /// Doc 77 B7: a relayed session holds the places of both its legs until it
    /// ends, also after the first leg's wait would have been over.
    #[tokio::test(start_paused = true)]
    async fn a_relayed_session_holds_two_places() {
        let g = gate(2);
        let (ta, _a) = admitted(&g, "pair-test-places");
        settle().await;
        let (_tb, b) = admitted(&g, "pair-test-places");
        settle().await;
        for _ in 0..5 {
            tokio::time::advance(Duration::from_secs(7)).await;
            // An idle session would end.
            ta.send(BytesMut::from(&b"x"[..])).unwrap();
            settle().await;
            assert_eq!(
                g.try_admit(addr().ip()).unwrap_err(),
                crate::conngate::Refused::Full
            );
        }
        // The first leg closes: the relay ends, and both places are free.
        drop(ta);
        b.await.unwrap();
        assert_eq!(g.in_use(), 0);
    }

    /// Doc 77 B7: the ways a leg ends without a partner.
    #[tokio::test(start_paused = true)]
    async fn a_place_is_given_back_once_however_the_wait_ends() {
        let g = gate(4);
        // Nobody comes.
        let u = "pair-test-alone";
        let (_t, a) = admitted(&g, u);
        settle().await;
        tokio::time::advance(Duration::from_secs(29)).await;
        settle().await;
        assert_eq!(g.in_use(), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        a.await.unwrap();
        assert_eq!((g.in_use(), waiting(u).await), (0, None));

        // Its task is cancelled while it waits.
        let (_t, a) = admitted(&g, u);
        settle().await;
        assert!(waiting(u).await.is_some());
        a.abort();
        assert!(a.await.unwrap_err().is_cancelled());
        assert_eq!((g.in_use(), waiting(u).await), (0, None));

        // It left before its partner came: they pair, and that ends at once.
        let (t, _a) = admitted(&g, u);
        settle().await;
        drop(t);
        let (_t2, b) = admitted(&g, u);
        b.await.unwrap();
        assert_eq!(g.in_use(), 0);

        // It never says what it wants, or closes without a word.
        for close in [false, true] {
            let permit = g.try_admit(addr().ip()).unwrap();
            let (tx, rx) = mpsc::unbounded_channel();
            let s = Fake {
                rx,
                stall_send: false,
                cut: Default::default(),
                gone: None,
                sent: Default::default(),
                max: Default::default(),
            };
            let l = <Limiter>::new(1e9);
            let a = tokio::spawn(make_pair_(s, addr(), "", l, permit));
            settle().await;
            assert_eq!(g.in_use(), 1);
            let _open = (!close).then_some(tx);
            a.await.unwrap();
            assert_eq!(g.in_use(), 0);
        }

        // Wrong key.
        let permit = g.try_admit(addr().ip()).unwrap();
        let (s, _t, _) = leg(u, false);
        make_pair_(s, addr(), "key", <Limiter>::new(1e9), permit).await;
        assert_eq!(g.in_use(), 0);
    }

    /// Doc 77 B7: a third leg under the uuid of a relayed session waits by
    /// itself, and a cancelled relay gives back both places.
    #[tokio::test(start_paused = true)]
    async fn a_third_leg_has_its_own_place() {
        let g = gate(4);
        let u = "pair-test-third";
        let (_ta, _a) = admitted(&g, u);
        settle().await;
        let (_tb, b) = admitted(&g, u);
        settle().await;
        let (_tc, c) = admitted(&g, u);
        settle().await;
        assert_eq!(g.in_use(), 3);
        c.await.unwrap(); // its 30 s
        assert_eq!((g.in_use(), waiting(u).await), (2, None));
        b.abort();
        assert!(b.await.unwrap_err().is_cancelled());
        assert_eq!(g.in_use(), 0);
        // No more places than there were.
        let all: Vec<_> = (0..4).map(|_| g.try_admit(addr().ip()).unwrap()).collect();
        assert!(g.try_admit(addr().ip()).is_err());
        drop(all);
    }
}

#[cfg(test)]
mod list_tests {
    //! Doc 77 B2: the lists and IPv4 clients of a dual-stack listener.
    use super::*;
    use hbb_common::{bytes::Bytes, tcp::FramedStream};

    #[test]
    fn one_form_for_an_address() {
        let key = |s: &str| list_key(s.parse().unwrap());
        assert_eq!(key("::ffff:203.0.113.10"), "203.0.113.10");
        assert_eq!(key("203.0.113.10"), "203.0.113.10");
        assert_eq!(key("::ffff:127.0.0.1"), "127.0.0.1");
        assert_eq!(key("2001:db8::7"), "2001:db8::7");
        assert_eq!(key("::1"), "::1");
        // Not a mapped address, although it looks like one.
        assert_ne!(key("::203.0.113.10"), "203.0.113.10");
    }

    #[test]
    fn list_files_are_read_as_before() {
        let text =
            "203.0.113.10\r\n  203.0.113.11 since May\n\n::ffff:203.0.113.12\n2001:DB8::7\nnot-an-ip x\n";
        assert_eq!(
            list_file(text).collect::<Vec<_>>(),
            [
                "203.0.113.10",
                "203.0.113.11",
                "203.0.113.12",
                "2001:db8::7",
                "not-an-ip"
            ]
        );
        assert_eq!(list_file("").count(), 0);
    }

    #[tokio::test]
    async fn console_commands_take_either_form() {
        let run = |c: &'static str| check_cmd(c, <Limiter>::new(1e9));
        for (add, ask, list, remove) in [("ba", "b", "b", "br"), ("Ba", "B", "B", "Br")] {
            let all = |cmd: &str, ip: &str| -> &'static str {
                Box::leak(format!("{cmd} {ip}").into_boxed_str())
            };
            run(all(add, "::ffff:203.0.113.21|203.0.113.22")).await;
            for ip in ["203.0.113.21", "::ffff:203.0.113.21", "::ffff:203.0.113.22"] {
                assert_eq!(run(all(ask, ip)).await, "true\n", "{ip}");
            }
            let shown = run(list).await;
            assert!(shown.lines().any(|l| l == "203.0.113.21"), "{shown}");
            assert!(!shown.contains("ffff"), "{shown}");
            run(all(remove, "203.0.113.21|::ffff:203.0.113.22")).await;
            assert_eq!(run(all(ask, "203.0.113.21")).await, "false\n");
            assert_eq!(run(all(ask, "203.0.113.22")).await, "false\n");
        }
    }

    /// An IPv4 client on a real dual-stack listener, put on the list during
    /// its session. The address is replaced by one no other test uses, as the
    /// list is shared; its form is the one the listener reported.
    #[tokio::test]
    async fn a_blocked_ipv4_session_is_cut() {
        let Ok(listener) = TcpListener::bind("[::]:0").await else {
            return; // no IPv6 on this host
        };
        let port = listener.local_addr().unwrap().port();
        let mut ends = vec![];
        let mut relays = vec![];
        for _ in 0..2 {
            let to = SocketAddr::from(([127, 0, 0, 1], port));
            let mut c = FramedStream::new(to, None, 3_000).await.unwrap();
            let (s, from) = listener.accept().await.unwrap();
            assert!(from.is_ipv6(), "{from}");
            assert_eq!(list_key(from.ip()), "127.0.0.1");
            let from = SocketAddr::new("::ffff:203.0.113.31".parse().unwrap(), from.port());
            let l = <Limiter>::new(1e9);
            relays.push(tokio::spawn(async move {
                make_pair(s, from, "", l, false, vec![], None).await
            }));
            let mut m = RendezvousMessage::new();
            m.set_request_relay(RequestRelay {
                uuid: "list-test-cut".to_owned(),
                ..Default::default()
            });
            c.send(&m).await.unwrap();
            ends.push(c);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (mut b, mut a) = (ends.pop().unwrap(), ends.pop().unwrap());
        let hi = || Bytes::from_static(b"hi");
        a.send_bytes(hi()).await.unwrap();
        assert!(matches!(timeout(3_000, b.next()).await, Ok(Some(Ok(_)))));
        assert!(!usage().keys().any(|k| k.contains("ffff")));

        check_cmd("Ba 203.0.113.31", <Limiter>::new(1e9)).await;
        let started = std::time::Instant::now();
        // Data goes on, so nothing else would end it.
        while !relays[1].is_finished() && started.elapsed() < Duration::from_secs(20) {
            a.send_bytes(hi()).await.ok();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let took = started.elapsed();
        check_cmd("Br 203.0.113.31", <Limiter>::new(1e9)).await;
        assert!(relays[1].is_finished(), "still there after {took:?}");
    }
}

#[cfg(test)]
mod ws_ip_tests {
    use super::*;
    use crate::common::ws_client_ip;
    use hbb_common::futures::SinkExt;

    /// The blocklist goes by the client behind a trusted proxy, and only then by the header.
    #[tokio::test]
    async fn blocked_behind_a_trusted_proxy() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        BLOCKLIST.write().await.insert("192.0.2.77".to_owned());
        let proxy: Vec<ipnetwork::IpNetwork> = vec!["127.0.0.1/32".parse().unwrap()];
        for (n, (ip, trusted, blocked)) in [
            ("192.0.2.77", proxy.clone(), true),
            ("::ffff:192.0.2.77", proxy.clone(), true),
            ("192.0.2.78", proxy, false),
            ("192.0.2.77", vec![], false),
        ]
        .into_iter()
        .enumerate()
        {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = l.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (s, a) = l.accept().await.unwrap();
                make_pair(s, a, "", <Limiter>::new(1e9), true, trusted, None).await
            });
            let mut req = format!("ws://{to}/").into_client_request().unwrap();
            req.headers_mut().insert("X-Real-IP", ip.parse().unwrap());
            let s = TcpStream::connect(to).await.unwrap();
            let (mut ws, _) = tokio_tungstenite::client_async(req, s).await.unwrap();
            let uuid = format!("ws-blocked-test-{n}");
            let mut m = RendezvousMessage::new();
            m.set_request_relay(RequestRelay {
                uuid: uuid.clone(),
                ..Default::default()
            });
            ws.send(tungstenite::Message::Binary(
                m.write_to_bytes().unwrap().into(),
            ))
            .await
            .ok();
            if blocked {
                timeout(5_000, task).await.unwrap().unwrap().unwrap();
                assert!(!peers().contains_key(&uuid), "{ip}");
                continue;
            }
            for _ in 0..250 {
                if peers().contains_key(&uuid) {
                    break;
                }
                hbb_common::sleep(0.02).await;
            }
            assert!(peers().contains_key(&uuid), "{ip}");
            task.abort();
        }
        BLOCKLIST.write().await.remove("192.0.2.77");
    }

    #[test]
    fn forwarded_headers_only_from_trusted_proxies() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let none: Vec<ipnetwork::IpNetwork> = vec![];
        let of_bytes = ws_client_ip;
        let ws_client_ip = |peer, real: Option<&str>, xff: Option<&str>, trusted: &[_]| {
            of_bytes(
                peer,
                real.map(str::as_bytes),
                xff.map(str::as_bytes),
                trusted,
            )
        };
        let proxy: Vec<ipnetwork::IpNetwork> = vec!["127.0.0.1/32".parse().unwrap()];
        let direct = ip("198.51.100.7");
        // Not from a proxy: the headers are ignored, whatever they say.
        assert_eq!(
            ws_client_ip(direct, Some("203.0.113.9"), None, &none),
            direct
        );
        assert_eq!(
            ws_client_ip(direct, None, Some("203.0.113.9"), &none),
            direct
        );
        assert_eq!(
            ws_client_ip(direct, Some("203.0.113.9"), None, &proxy),
            direct
        );
        // From the proxy: X-Real-IP first, else the rightmost XFF entry.
        let lo = ip("127.0.0.1");
        assert_eq!(
            ws_client_ip(lo, Some("203.0.113.9"), Some("192.0.2.1"), &proxy),
            ip("203.0.113.9")
        );
        assert_eq!(
            ws_client_ip(lo, None, Some("192.0.2.1, 203.0.113.10"), &proxy),
            ip("203.0.113.10")
        );
        assert_eq!(
            ws_client_ip(lo, Some("2001:db8::5"), None, &proxy),
            ip("2001:db8::5")
        );
        // With a port too; what cannot be read does not lead to the client's own entry.
        assert_eq!(
            ws_client_ip(lo, None, Some("192.0.2.1, [2001:db8::5]:443"), &proxy),
            ip("2001:db8::5")
        );
        assert_eq!(
            ws_client_ip(lo, None, Some("192.0.2.1, unknown"), &proxy),
            lo
        );
        // What the client put before it need not be text.
        for real in [None, Some(&b"\xff"[..])] {
            assert_eq!(
                of_bytes(lo, real, Some(b"\xff, 192.0.2.9"), &proxy),
                ip("192.0.2.9")
            );
        }
        // An IPv4-mapped peer matches an IPv4 entry.
        assert_eq!(
            ws_client_ip(ip("::ffff:127.0.0.1"), Some("203.0.113.9"), None, &proxy),
            ip("203.0.113.9")
        );
        // Garbage or nothing: the peer.
        assert_eq!(ws_client_ip(lo, Some("not an ip"), None, &proxy), lo);
        assert_eq!(ws_client_ip(lo, None, None, &proxy), lo);
    }

    /// Doc 46 S-05: the WebSocket listener stays off unless asked for.
    #[test]
    fn websocket_listener_is_off_by_default() {
        assert!(!ws_switch(None));
        assert!(!ws_switch(Some("")));
        assert!(!ws_switch(Some("N")));
        assert!(!ws_switch(Some("no")));
        assert!(ws_switch(Some("Y")));
        assert!(ws_switch(Some(" y ")));
        assert!(ws_switch(Some("yes")));
        assert!(ws_switch(Some("1")));
    }

    /// Doc 46 S-09: one source cannot take every WebSocket leg.
    #[test]
    fn websocket_gate_limits_each_source() {
        assert!(WS_MAX_PER_SOURCE_DEFAULT < WS_MAX_CONN_DEFAULT);
        let g = crate::conngate::ConnGate::new(
            "test ws",
            WS_MAX_CONN_DEFAULT,
            120,
            WS_MAX_PER_SOURCE_DEFAULT,
        )
        .counting_loopback();
        let a = "198.51.100.7".parse::<IpAddr>().unwrap();
        let held: Vec<_> = (0..WS_MAX_PER_SOURCE_DEFAULT)
            .map(|_| g.try_admit(a).unwrap())
            .collect();
        assert_eq!(
            g.try_admit(a).unwrap_err(),
            crate::conngate::Refused::SourceFull
        );
        // Another source still gets in.
        let b = "198.51.100.8".parse::<IpAddr>().unwrap();
        assert!(g.try_admit(b).is_ok());
        drop(held);
    }
}

#[cfg(test)]
mod udp_tests {
    //! legacy 1.9.1: KCP relay legs end to end, through `serve` and
    //! `make_pair_`, against KCP and TCP partners.
    use super::*;
    use crate::relay_udp::{self, FecDecoder, FecEncoder, KCP_HDR};
    use hbb_common::{
        bytes::Bytes,
        bytes_codec::BytesCodec,
        sleep,
        tcp::{DynTcpStream, FramedStream},
        tokio::{net::UdpSocket, sync::oneshot},
        tokio_util::codec::Framed,
    };
    use kcp_sys::endpoint::KcpEndpoint;
    use std::sync::Arc;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    struct Client {
        stream: FramedStream,
        _endpoint: KcpEndpoint,
        _stop: oneshot::Sender<()>,
        /// Send one `FRP1` path probe (seq) / its reply, raw.
        probe: tokio::sync::mpsc::Sender<u32>,
        replies: tokio::sync::mpsc::Receiver<Vec<u8>>,
        /// Whether the relay has sent an RST.
        reset: tokio::sync::watch::Receiver<bool>,
        /// `LoseWindow`: whether its window was shut, how many datagrams were lost, and when the
        /// relay last sent data.
        window: tokio::sync::watch::Receiver<(bool, u32, std::time::Instant)>,
    }

    const FIN: u8 = 0x04;
    const RST: u8 = 0x10;

    /// How a client takes the relay's FIN and what it answers after its own.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kind {
        /// Reads what is there first, and repeats its FIN.
        Now,
        /// Up to b81: the FIN goes to kcp-sys, and every PING after its own is answered with an RST;
        /// here one comes in any case.
        B81,
        /// Leaves with an RST and no FIN.
        Gone,
        /// As `Now`, but loses the relay's FIN for 100 ms, as a full buffer does.
        Late,
        /// As `Now`, but the first three datagrams that say that its window is open again after it was
        /// shut are lost.
        LoseWindow,
    }

    /// Whether the sender of a datagram says that its window is open. All segments of one say the
    /// same.
    fn window_is_open(d: &[u8]) -> Option<bool> {
        let segment = d.get(KCP_HDR..KCP_HDR + 24)?;
        (d[12] & 8 != 0).then(|| segment[6..8] != [0, 0])
    }

    /// What the client's `kcp_leg` (qrd_relay.rs) does, minimal.
    async fn kcp_client(relay: SocketAddr, fec_k: u8) -> ResultType<Client> {
        kcp_client_of(relay, fec_k, Kind::Now).await
    }

    async fn kcp_client_of(relay: SocketAddr, fec_k: u8, kind: Kind) -> ResultType<Client> {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        udp.connect(relay).await?;
        let mut endpoint = KcpEndpoint::new();
        endpoint.set_kcp_config_factory(relay_udp::kcp_factory());
        endpoint.run().await;
        let input = endpoint.input_sender();
        let mut output = endpoint.output_receiver().unwrap();
        let (stop, mut stop_rx) = oneshot::channel::<()>();
        let (probe, mut probe_rx) = tokio::sync::mpsc::channel::<u32>(4);
        let (reply_tx, replies) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let (reset_tx, reset) = tokio::sync::watch::channel(false);
        let now = std::time::Instant::now();
        let (window_tx, window) = tokio::sync::watch::channel((false, 0, now));
        let u = udp.clone();
        tokio::spawn(async move {
            let mut enc = FecEncoder::new(fec_k);
            let mut dec = FecDecoder::new();
            let mut buf = vec![0u8; 2048];
            let mut hdr: Option<Vec<u8>> = None;
            let mut closed = false;
            let mut first_end: Option<std::time::Instant> = None;
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    Some(d) = output.recv() => {
                        let mut d = d.inner();
                        hdr = Some(d[..12].to_vec());
                        if kind == Kind::LoseWindow {
                            let (shut, lost, _) = *window_tx.borrow();
                            match window_is_open(&d) {
                                Some(false) => window_tx.send_modify(|w| w.0 = true),
                                Some(true) if shut && lost < 3 => {
                                    window_tx.send_modify(|w| w.1 += 1);
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let mut out = Vec::new();
                        if d[12] & FIN != 0 {
                            closed = true;
                            if kind == Kind::Gone {
                                d[12] = RST;
                            }
                            out.push(d.to_vec());
                            if kind == Kind::B81 {
                                d[12] = RST;
                                d.extend_from_slice(b"FRS1");
                                d.resize(32, 0);
                                out.push(d.to_vec());
                            }
                        } else {
                            if d[12] & RST != 0 && closed && matches!(kind, Kind::Now | Kind::LoseWindow) {
                                d[12] = FIN;
                            }
                            out.push(d.to_vec());
                        }
                        for d in out {
                            let (p, par) = enc.push(&d);
                            let _ = u.send(&p).await;
                            if let Some(par) = par { let _ = u.send(&par).await; }
                        }
                        // No flush timer here: the path is lossless.
                    }
                    Some(seq) = probe_rx.recv() => {
                        let Some(h) = hdr.clone() else { continue };
                        let mut p = h;
                        p.extend_from_slice(&[0x20, 0]);
                        p.extend_from_slice(b"FRP1");
                        p.extend_from_slice(&seq.to_be_bytes());
                        p.resize(200, 0x5a);
                        let (w, par) = enc.push(&p);
                        let _ = u.send(&w).await;
                        if let Some(par) = par { let _ = u.send(&par).await; }
                    }
                    Ok(n) = u.recv(&mut buf) => {
                        for d in dec.push(&buf[..n], fec_k > 0) {
                            if d.len() >= KCP_HDR + 4 && d[12] & 0x40 != 0 && &d[KCP_HDR..KCP_HDR + 4] == b"FRP1" {
                                let _ = reply_tx.send(d.to_vec()).await;
                                continue;
                            }
                            // KCP's own PUSH.
                            if window_is_open(&d).is_some() && d[KCP_HDR + 4] == 81 {
                                window_tx.send_modify(|w| w.2 = std::time::Instant::now());
                            }
                            if kind == Kind::Late && d.len() >= KCP_HDR && d[12] & (FIN | RST) != 0 {
                                let first = first_end.get_or_insert_with(std::time::Instant::now);
                                if first.elapsed() < Duration::from_millis(100) {
                                    continue;
                                }
                            }
                            if d.len() >= KCP_HDR && d[12] & RST != 0 {
                                reset_tx.send(true).ok();
                            }
                            if kind != Kind::B81 && d.len() >= KCP_HDR && d[12] & (FIN | RST) != 0 {
                                // QRDesk's own client reads what is there first, and so must this
                                // one.
                                let input = input.clone();
                                tokio::spawn(async move {
                                    sleep(1.).await;
                                    let _ = input.send(BytesMut::from(&d[..]).into()).await;
                                });
                                continue;
                            }
                            if d.len() >= KCP_HDR {
                                let _ = input.send(BytesMut::from(&d[..]).into()).await;
                            }
                        }
                    }
                }
            }
        });
        let mut hello = relay_udp::HELLO.to_vec();
        hello.push(fec_k);
        let conn = endpoint
            .connect(Duration::from_millis(800), 0, 0, Bytes::from(hello))
            .await?;
        if fec_k == 0 {
            // As after a SYN that was answered late: an RST for the connection it was for.
            let mut stray = vec![7; 12];
            stray.extend_from_slice(&[RST, 0]);
            sleep(0.005).await;
            udp.send(&stray).await?;
        }
        let s = kcp_sys::stream::KcpStream::new(&endpoint, conn)
            .ok_or_else(|| hbb_common::anyhow::anyhow!("no stream"))?;
        Ok(Client {
            stream: FramedStream(
                Framed::new(DynTcpStream(Box::new(s)), BytesCodec::new()),
                relay,
                None,
                0,
            ),
            _endpoint: endpoint,
            _stop: stop,
            probe,
            replies,
            reset,
            window,
        })
    }

    /// A relay on loopback: UDP via `serve`, TCP via `make_pair`.
    async fn relay() -> (SocketAddr, SocketAddr) {
        let limiter = <Limiter>::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ua = udp.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<relay_udp::Accepted>(64);
        tokio::spawn(relay_udp::serve(Arc::new(udp), |_| false, tx));
        let l2 = limiter.clone();
        tokio::spawn(async move {
            while let Some(acc) = rx.recv().await {
                let l = l2.clone();
                tokio::spawn(async move {
                    let addr = acc.addr;
                    make_pair_(
                        KcpLeg {
                            stream: acc.stream,
                            guard: acc.guard,
                            rtt: acc.rtt,
                        },
                        addr,
                        "",
                        l,
                        None,
                    )
                    .await;
                });
            }
        });
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ta = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            // One error, such as a client that is gone already on Windows, does not end the listener.
            let mut errors = 0;
            while errors < 20 {
                let Ok((s, a)) = tcp.accept().await else {
                    errors += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                errors = 0;
                let l = limiter.clone();
                tokio::spawn(async move {
                    let _ = make_pair(s, a, "", l, false, vec![], None).await;
                });
            }
        });
        (ua, ta)
    }

    /// b45: on a dual-stack `[::]` socket, IPv4 (mapped) and IPv6 clients both
    /// finish the KCP handshake, and the leg reports the plain IPv4 address.
    #[tokio::test]
    async fn kcp_on_dual_stack_socket() {
        let Ok(udp) = bind_udp(udp_bind_addr(None, 0).unwrap()).await else {
            return;
        };
        let port = udp.local_addr().unwrap().port();
        if !udp.local_addr().unwrap().is_ipv6() {
            return; // no IPv6 on this host
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel::<relay_udp::Accepted>(4);
        tokio::spawn(relay_udp::serve(Arc::new(udp), |_| false, tx));
        let c4 = kcp_client(SocketAddr::from(([127, 0, 0, 1], port)), 0)
            .await
            .unwrap();
        let a = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.addr.ip(), IpAddr::from([127, 0, 0, 1]));
        drop(c4);
        let c6 = kcp_client6(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            port,
        ))
        .await;
        if let Some(_c6) = c6 {
            let a = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(a.addr.is_ipv6());
        }
    }

    /// A client's SYN, as it is on the wire inside the FEC layer.
    fn syn(fec_k: u8) -> Vec<u8> {
        let mut syn = vec![7; 12];
        syn.extend_from_slice(&[1, 0]);
        syn.extend_from_slice(relay_udp::HELLO);
        syn.push(fec_k);
        syn
    }

    /// A client that sends its SYN again has not got the answer, and gets it again.
    #[tokio::test]
    async fn a_syn_that_comes_again_is_answered_again() {
        for fec_k in [0, 4] {
            let (ua, _) = relay().await;
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.connect(ua).await.unwrap();
            let syn = syn(fec_k);
            let (mut enc, mut dec) = (FecEncoder::new(fec_k), FecDecoder::new());
            for i in 0..4 {
                udp.send(&enc.push(&syn).0).await.unwrap();
                let answered = async {
                    let mut buf = [0; 2048];
                    loop {
                        let n = udp.recv(&mut buf).await.unwrap();
                        // Not the relay's PINGs.
                        let mut got = dec.push(&buf[..n], fec_k > 0).into_iter();
                        if got.any(|d| d[..12] == syn[..12] && d[12] == 1 | 2) {
                            break;
                        }
                    }
                };
                let res = timeout(5_000, answered).await;
                assert!(res.is_ok(), "fec {fec_k}: no answer to SYN {i}");
                sleep(0.05).await;
            }
        }
    }

    /// Whoever repeats a SYN, from an address that may be forged, does not bring more than was sent.
    /// The PINGs are left out: the first SYN starts them, however many follow.
    #[tokio::test]
    async fn repeated_syns_bring_no_more_than_was_sent() {
        // Of a datagram, besides its contents: IPv4 and UDP.
        const HEADERS: usize = 28;
        for fec_k in [0, 1, 4] {
            // As fast as answers are given at most; and in a flood.
            for (count, gap) in [(30, 0.045), (1000, 0.)] {
                let (ua, _) = relay().await;
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                udp.connect(ua).await.unwrap();
                let syn = syn(fec_k);
                let mut enc = FecEncoder::new(fec_k);
                let (mut sent, mut got, mut answers) = (0, 0, 0);
                let (mut pings, mut parities) = (0, 0);
                let mut buf = [0; 2048];
                for i in 0..count {
                    // A flood does not trouble itself with parities.
                    sent += udp.send(&enc.push(&syn).0).await.unwrap() + HEADERS;
                    if gap > 0. {
                        sleep(gap).await;
                    } else if i % 20 == 0 {
                        sleep(0.002).await;
                    }
                }
                sleep(0.2).await;
                while let Ok(n) = udp.try_recv(&mut buf) {
                    let fec = if fec_k > 0 { 5 } else { 0 };
                    if fec_k > 0 && buf[3] == buf[4] {
                        parities += 1;
                    } else if buf[fec + 12] & 0x20 != 0 {
                        pings += 1;
                    } else {
                        got += n + HEADERS;
                        answers += 1;
                    }
                }
                assert!(answers > 1, "fec {fec_k}, {count}: {answers} answers");
                assert!(answers <= 21, "fec {fec_k}, {count}: {answers} answers");
                assert!(got <= sent, "fec {fec_k}, {count}: {got} for {sent} bytes");
                // One for the first answer; none for those that repeat it.
                assert!(
                    parities <= pings + 1,
                    "fec {fec_k}, {count}: {parities} parities, {pings} pings"
                );
            }
        }
    }

    /// 30 % of all datagrams lost, both ways, and a client that repeats its SYN as QRDesk's does.
    #[tokio::test]
    async fn the_handshake_survives_heavy_loss() {
        use hbb_common::rand::{rngs::StdRng, Rng, SeedableRng};
        let one = |fec_k: u8, seed: u64| async move {
            // One relay each: it takes few sessions at a time from one address.
            let (ua, _) = relay().await;
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            udp.connect(ua).await.unwrap();
            let syn = syn(fec_k);
            let (mut enc, mut dec) = (FecEncoder::new(fec_k), FecDecoder::new());
            let mut out = StdRng::seed_from_u64(seed);
            let mut back = StdRng::seed_from_u64(seed + 1000);
            let mut gap = 50;
            let start = std::time::Instant::now();
            let mut buf = [0; 2048];
            while start.elapsed().as_secs() < 9 {
                let pkt = enc.push(&syn).0;
                if !out.gen_bool(0.3) {
                    udp.send(&pkt).await.unwrap();
                }
                let next = tokio::time::Instant::now() + Duration::from_millis(gap);
                gap = (gap * 2).min(800);
                while let Ok(Ok(n)) = tokio::time::timeout_at(next, udp.recv(&mut buf)).await {
                    if back.gen_bool(0.3) {
                        continue;
                    }
                    let mut got = dec.push(&buf[..n], fec_k > 0).into_iter();
                    if got.any(|d| d[..12] == syn[..12] && d[12] == 1 | 2) {
                        return true;
                    }
                }
            }
            false
        };
        let all = (0..60).map(|i| one([0, 1, 4][i % 3], i as u64));
        let all = hbb_common::futures::future::join_all(all).await;
        let failed: Vec<_> = (0..all.len()).filter(|i| !all[*i]).collect();
        assert!(failed.is_empty(), "not connected: {failed:?}");
    }

    /// The relay's FIN goes out again until the client can have it; it answers no more afterwards.
    #[tokio::test]
    async fn a_fin_that_is_lost_at_first_still_arrives() {
        for fec_k in [0, 4] {
            let (ua, _) = relay().await;
            let mut a = kcp_client_of(ua, fec_k, Kind::Now).await.unwrap();
            let mut b = kcp_client_of(ua, fec_k, Kind::Late).await.unwrap();
            a.stream.send(&request("late")).await.unwrap();
            sleep(0.2).await;
            b.stream.send(&request("late")).await.unwrap();
            exchange(&mut a.stream, &mut b.stream).await;
            let Client {
                stream,
                _endpoint,
                _stop,
                ..
            } = a;
            drop(stream);
            // The client passes it on after a second.
            let end = timeout(4_000, b.stream.next()).await;
            assert!(!matches!(end.expect("never told"), Some(Ok(_))));
        }
    }

    /// The server's relay health check (`relays::probe_kcp`) completes a
    /// handshake with a real relay socket.
    #[tokio::test]
    async fn server_kcp_probe_succeeds() {
        let (ua, _ta) = relay().await;
        assert!(qrdeskserver::relays::probe_kcp(&ua.to_string()).await);
    }

    /// A bare KCP handshake from `[::1]` (None when the host has no IPv6 loopback).
    async fn kcp_client6(relay: SocketAddr) -> Option<KcpEndpoint> {
        let udp = Arc::new(UdpSocket::bind("[::1]:0").await.ok()?);
        udp.connect(relay).await.ok()?;
        let mut endpoint = KcpEndpoint::new();
        endpoint.set_kcp_config_factory(relay_udp::kcp_factory());
        endpoint.run().await;
        let input = endpoint.input_sender();
        let mut output = endpoint.output_receiver().unwrap();
        let u = udp.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                tokio::select! {
                    Some(d) = output.recv() => { let _ = u.send(&d.inner()).await; }
                    Ok(n) = u.recv(&mut buf) => {
                        let _ = input.send(BytesMut::from(&buf[..n]).into()).await;
                    }
                    else => break,
                }
            }
        });
        let mut hello = relay_udp::HELLO.to_vec();
        hello.push(0);
        endpoint
            .connect(Duration::from_millis(800), 0, 0, Bytes::from(hello))
            .await
            .ok()?;
        Some(endpoint)
    }

    fn request(uuid: &str) -> RendezvousMessage {
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        m
    }

    async fn exchange(a: &mut FramedStream, b: &mut FramedStream) {
        // Big enough to span many KCP segments.
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        a.send_bytes(Bytes::from(big.clone())).await.unwrap();
        let got = timeout(5_000, b.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(&got[..], &big[..]);
        b.send_bytes(Bytes::from_static(b"pong")).await.unwrap();
        let got = timeout(5_000, a.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(&got[..], b"pong");
    }

    #[tokio::test]
    async fn kcp_leg_pairs_with_tcp_leg() {
        let (ua, ta) = relay().await;
        let mut k = kcp_client(ua, 0).await.unwrap();
        k.stream.send(&request("udp-test-1")).await.unwrap();
        sleep(0.2).await;
        let mut t = hbb_common::tcp::FramedStream::new(ta, None, 3_000)
            .await
            .unwrap();
        t.send(&request("udp-test-1")).await.unwrap();
        sleep(0.3).await;
        exchange(&mut k.stream, &mut t).await;
    }

    #[tokio::test]
    async fn kcp_legs_pair_with_fec() {
        let (ua, _) = relay().await;
        let mut a = kcp_client(ua, 4).await.unwrap();
        let mut b = kcp_client(ua, 0).await.unwrap();
        a.stream.send(&request("udp-test-2")).await.unwrap();
        sleep(0.2).await;
        b.stream.send(&request("udp-test-2")).await.unwrap();
        sleep(0.3).await;
        exchange(&mut a.stream, &mut b.stream).await;
    }

    /// One end sends much and closes; the other reads slowly. It gets everything, and then sees
    /// the end soon.
    async fn last_part_arrives(from_tcp: bool) {
        let (ua, ta) = relay().await;
        // The table of waiting legs is shared by all tests.
        let id = format!("udp-test-end-{from_tcp}");
        let mut slow = kcp_client(ua, 0).await.unwrap();
        slow.stream.send(&request(&id)).await.unwrap();
        sleep(0.2).await;
        let data: Vec<u8> = (0..4_000_000u32).map(|i| (i >> 3) as u8).collect();
        let sent = Bytes::from(data.clone());
        if from_tcp {
            let mut t = FramedStream::new(ta, None, 3_000).await.unwrap();
            t.send(&request(&id)).await.unwrap();
            sleep(0.3).await;
            t.set_raw();
            tokio::spawn(async move { t.send_bytes(sent).await.unwrap() });
        } else {
            let mut k = kcp_client(ua, 0).await.unwrap();
            k.stream.send(&request(&id)).await.unwrap();
            sleep(0.3).await;
            k.stream.set_raw();
            tokio::spawn(async move {
                k.stream.send_bytes(sent).await.unwrap();
                let Client {
                    stream,
                    _endpoint,
                    _stop,
                    ..
                } = k;
                // Its FIN goes out once the relay has everything.
                drop(stream);
                sleep(20.).await;
            });
        }
        slow.stream.set_raw();
        let mut got = Vec::new();
        // Not only after a minute without an answer.
        while let Some(Ok(b)) = timeout(20_000, slow.stream.next()).await.expect("no end") {
            got.extend_from_slice(&b);
            if got.len() % 7 == 0 {
                sleep(0.002).await;
            }
        }
        assert_eq!(got.len(), data.len());
        assert!(got == data);
    }

    #[tokio::test]
    async fn last_part_arrives_from_tcp() {
        last_part_arrives(true).await;
    }

    #[tokio::test]
    async fn last_part_arrives_from_kcp() {
        last_part_arrives(false).await;
    }

    /// `from` sends `size` bytes as soon as it is paired, while the relay's PINGs are densest, and
    /// closes; `to` reads slowly. Returns what came, and whether the end was an RST.
    async fn short_transfer(from: Kind, to: Kind, fec_k: u8, size: usize) -> (Vec<u8>, bool) {
        let (ua, _) = relay().await;
        let id = format!("udp-test-short-{from:?}-{to:?}-{fec_k}-{size}");
        let mut far = kcp_client_of(ua, fec_k, to).await.unwrap();
        far.stream.send(&request(&id)).await.unwrap();
        sleep(0.1).await;
        let mut near = kcp_client_of(ua, fec_k, from).await.unwrap();
        near.stream.send(&request(&id)).await.unwrap();
        near.stream.set_raw();
        far.stream.set_raw();
        let sent = Bytes::from(some(size));
        tokio::spawn(async move {
            // Alone in its segment, the request is a frame of its own.
            sleep(0.01).await;
            near.stream.send_bytes(sent).await.unwrap();
            let Client {
                stream,
                _endpoint,
                _stop,
                ..
            } = near;
            drop(stream);
            sleep(20.).await;
        });
        let mut got = Vec::new();
        while let Some(Ok(b)) = timeout(20_000, far.stream.next()).await.expect("no end") {
            got.extend_from_slice(&b);
            sleep(0.001).await;
        }
        let reset = *far.reset.borrow();
        (got, reset)
    }

    fn some(size: usize) -> Vec<u8> {
        (0..size as u32).map(|i| (i >> 3) as u8).collect()
    }

    /// Whatever the versions of the two clients: all of it, and a proper end. A client up to b81
    /// that has closed answers with an RST, and one that reads stops at the FIN. The end is not
    /// asked of a sender up to b81: it sends its FIN once, and on a busy machine that may be lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_short_transfer_arrives_from_and_to_old_and_new_clients() {
        let mut failed = Vec::new();
        for (from, to) in [
            (Kind::B81, Kind::Now),
            (Kind::Now, Kind::B81),
            (Kind::B81, Kind::B81),
            (Kind::Now, Kind::Now),
        ] {
            for (fec_k, size) in [
                (0, 1_000_000),
                (0, 3_000_000),
                (4, 3_000_000),
                (0, 5_000_000),
            ] {
                let (got, reset) = short_transfer(from, to, fec_k, size).await;
                if got != some(size) || (reset && from != Kind::B81) {
                    failed.push((from, to, fec_k, size, got.len(), reset));
                }
            }
        }
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// A client that goes without a FIN: the other gets what had come, soon, and is told that this
    /// was no proper end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_is_gone_is_no_proper_end() {
        let start = std::time::Instant::now();
        let (got, reset) = short_transfer(Kind::Gone, Kind::Now, 0, 1_000_000).await;
        assert!(got == some(1_000_000));
        assert!(reset);
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    /// A reader's window that is open again is noticed soon, also when the one datagram with which
    /// kcp-sys says so is lost. Up to b81 that took 7 s.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_open_window_is_noticed_when_its_notice_is_lost() {
        for fec_k in [0, 4] {
            let (ua, _) = relay().await;
            let id = format!("udp-test-window-{fec_k}");
            let mut far = kcp_client_of(ua, fec_k, Kind::LoseWindow).await.unwrap();
            far.stream.send(&request(&id)).await.unwrap();
            sleep(0.1).await;
            let mut near = kcp_client(ua, 0).await.unwrap();
            near.stream.send(&request(&id)).await.unwrap();
            near.stream.set_raw();
            far.stream.set_raw();
            const SIZE: usize = 5_000_000;
            let sending = tokio::spawn(async move {
                // Alone in its segment, the request is a frame of its own.
                sleep(0.01).await;
                near.stream.send_bytes(some(SIZE).into()).await.unwrap();
                near
            });
            // Until the window is shut and nothing is on its way: anything else would bring the news.
            let start = std::time::Instant::now();
            loop {
                let (shut, _, last) = *far.window.borrow();
                if shut && last.elapsed() > Duration::from_secs(1) {
                    break;
                }
                let long = start.elapsed() > Duration::from_secs(60);
                assert!(!long, "FEC {fec_k}: never shut");
                sleep(0.02).await;
            }
            let mut got = Vec::new();
            let mut took = Duration::ZERO;
            while got.len() < SIZE {
                let start = std::time::Instant::now();
                let b = timeout(20_000, far.stream.next()).await.expect("stuck");
                got.extend_from_slice(&b.unwrap().unwrap());
                took = took.max(start.elapsed());
            }
            assert_eq!(far.window.borrow().1, 3, "FEC {fec_k}: not lost");
            assert!(got == some(SIZE));
            assert!(took < Duration::from_secs(5), "FEC {fec_k}: {took:?}");
            drop(sending.await.unwrap());
        }
    }

    /// The end of a transfer between a WebSocket leg, as a browser has, and a KCP leg. Nothing is raw here.
    async fn last_part_arrives_with_ws(from_ws: bool) {
        use hbb_common::futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        const PART: usize = 50_000;
        let (ua, _) = relay().await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, a) = l.accept().await.unwrap();
            make_pair(s, a, "", <Limiter>::new(1e9), true, vec![], None).await
        });
        let id = format!("udp-test-end-ws-{from_ws}");
        let s = TcpStream::connect(to).await.unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{to}/"), s)
            .await
            .unwrap();
        let first = request(&id).write_to_bytes().unwrap();
        ws.send(Message::Binary(first.into())).await.unwrap();
        sleep(0.2).await;
        let mut k = kcp_client(ua, 0).await.unwrap();
        k.stream.send(&request(&id)).await.unwrap();
        sleep(0.3).await;

        let data: Vec<u8> = (0..4_000_000u32).map(|i| (i >> 3) as u8).collect();
        let parts: Vec<Bytes> = data.chunks(PART).map(Bytes::copy_from_slice).collect();
        let mut got = Vec::new();
        if from_ws {
            tokio::spawn(async move {
                for p in parts {
                    ws.send(Message::Binary(p)).await.unwrap();
                }
                ws.close(None).await.ok();
                // Until the relay closes, as a browser does.
                while let Some(Ok(_)) = ws.next().await {}
            });
            while let Some(Ok(b)) = timeout(20_000, k.stream.next()).await.expect("no end") {
                got.extend_from_slice(&b);
                sleep(0.01).await;
            }
        } else {
            let Client {
                mut stream,
                _endpoint,
                _stop,
                ..
            } = k;
            tokio::spawn(async move {
                for p in parts {
                    stream.send_bytes(p).await.unwrap();
                }
                drop(stream);
                sleep(20.).await;
                drop((_endpoint, _stop));
            });
            while let Some(Ok(m)) = timeout(20_000, ws.next()).await.expect("no end") {
                got.extend_from_slice(&m.into_data());
                sleep(0.01).await;
            }
        }
        assert_eq!(got.len(), data.len());
        assert!(got == data);
    }

    #[tokio::test]
    async fn last_part_arrives_from_ws_to_kcp() {
        last_part_arrives_with_ws(true).await;
    }

    #[tokio::test]
    async fn last_part_arrives_from_kcp_to_ws() {
        last_part_arrives_with_ws(false).await;
    }

    /// A client of any kind.
    enum Any {
        Framed(Box<FramedStream>),
        Kcp(Box<Client>),
        Ws(Box<tokio_tungstenite::WebSocketStream<TcpStream>>),
    }

    impl Any {
        async fn new(kind: &str, relay: (SocketAddr, SocketAddr), id: &str) -> Self {
            use hbb_common::futures::SinkExt;
            match kind {
                "tcp" => {
                    let mut s = FramedStream::new(relay.1, None, 3_000).await.unwrap();
                    s.send(&request(id)).await.unwrap();
                    Self::Framed(Box::new(s))
                }
                "kcp" => {
                    let mut k = kcp_client(relay.0, 0).await.unwrap();
                    k.stream.send(&request(id)).await.unwrap();
                    Self::Kcp(Box::new(k))
                }
                _ => {
                    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let to = l.local_addr().unwrap();
                    tokio::spawn(async move {
                        let (s, a) = l.accept().await.unwrap();
                        make_pair(s, a, "", <Limiter>::new(1e9), true, vec![], None).await
                    });
                    let s = TcpStream::connect(to).await.unwrap();
                    let url = format!("ws://{to}/");
                    let (mut ws, _) = tokio_tungstenite::client_async(url, s).await.unwrap();
                    let first = request(id).write_to_bytes().unwrap();
                    ws.send(WsMessage::Binary(first.into())).await.unwrap();
                    Self::Ws(Box::new(ws))
                }
            }
        }

        async fn send(&mut self, b: Bytes) {
            use hbb_common::futures::SinkExt;
            match self {
                Self::Framed(s) => s.send_bytes(b).await.unwrap(),
                Self::Kcp(k) => k.stream.send_bytes(b).await.unwrap(),
                Self::Ws(ws) => ws.send(WsMessage::Binary(b)).await.unwrap(),
            }
        }

        /// The next frame; `Ok(None)`: a normal end.
        async fn next(&mut self) -> Result<Option<Bytes>, String> {
            use hbb_common::futures::StreamExt;
            let got = match self {
                Self::Framed(s) => s.next().await,
                Self::Kcp(k) => match k.stream.next().await {
                    // To kcp-sys every end is an error; QRDesk goes by whether an RST came.
                    Some(Err(_)) | None if !*k.reset.borrow() => None,
                    b => b,
                },
                Self::Ws(ws) => match ws.next().await {
                    Some(Ok(WsMessage::Binary(b))) => return Ok(Some(b)),
                    // As in a client with an encrypted session.
                    Some(Ok(WsMessage::Text(_))) => return Err("text".to_owned()),
                    _ => return Ok(None),
                },
            };
            match got {
                Some(Ok(b)) => Ok(Some(b.freeze())),
                Some(Err(e)) => Err(e.to_string()),
                None => Ok(None),
            }
        }
    }

    async fn two(from: &str, to: &str, name: &str) -> (Any, Any) {
        let relay = relay().await;
        let id = format!("udp-test-{name}-{from}-{to}");
        let near = Any::new(from, relay, &id).await;
        sleep(0.3).await;
        let far = Any::new(to, relay, &id).await;
        sleep(0.5).await;
        (near, far)
    }

    const PAIRS: [(&str, &str); 5] = [
        ("tcp", "tcp"),
        ("kcp", "tcp"),
        ("tcp", "kcp"),
        ("kcp", "ws"),
        ("ws", "tcp"),
    ];

    /// A client reads nothing for almost two minutes, with more to come than fits anywhere: it gets
    /// everything in the end, and what it sends meanwhile arrives at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_may_pause_for_two_minutes() {
        const PART: usize = 30_000;
        // `closes`: the other client is done, and what is left fits into the relay's side.
        let one = |from: &'static str, to: &'static str, closes: bool| async move {
            let parts = if closes { 80 } else { 200 };
            let (near, mut far) = two(from, to, &format!("pause-{closes}")).await;
            // The two directions of `near` are one stream here, so its answers go through a channel.
            let (note, mut notes) = tokio::sync::mpsc::unbounded_channel();
            let what = format!("{from} {to}");
            let sends = tokio::spawn(async move {
                let mut near = near;
                for i in 0..parts {
                    near.send(vec![i; PART].into()).await;
                }
                if closes {
                    return;
                }
                while let Ok(Some(b)) = near.next().await {
                    note.send(b).unwrap();
                }
            });
            sleep(115.).await;
            for i in 0..parts {
                let b = timeout(20_000, far.next()).await.expect("stuck");
                let b = b.unwrap().unwrap_or_else(|| panic!("{what}: ended at {i}"));
                assert!(b.len() == PART && b.iter().all(|x| *x == i), "{what}: {i}");
            }
            if closes {
                let end = timeout(20_000, far.next()).await.expect("no end");
                return assert_eq!(end, Ok(None), "{what}");
            }
            far.send(Bytes::from_static(b"thanks")).await;
            let b = timeout(5_000, notes.recv()).await.unwrap();
            assert_eq!(b.as_deref(), Some(&b"thanks"[..]), "{what}");
            sends.abort();
        };
        let mut all = Vec::from(PAIRS.map(|(from, to)| tokio::spawn(one(from, to, false))));
        all.push(tokio::spawn(one("tcp", "kcp", true)));
        for a in all {
            a.await.unwrap();
        }
    }

    /// One client leaves without a proper end: the other one gets what came, and then sees that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_session_that_broke_off_is_no_proper_end() {
        for to in ["tcp", "kcp", "ws"] {
            let relay = relay().await;
            let id = format!("udp-test-broke-{to}");
            let mut far = Any::new(to, relay, &id).await;
            sleep(0.3).await;
            let mut near = kcp_client_of(relay.0, 0, Kind::Gone).await.unwrap();
            near.stream.send(&request(&id)).await.unwrap();
            sleep(0.3).await;
            for _ in 0..50 {
                let part = Bytes::from(vec![7; 30_000]);
                near.stream.send_bytes(part).await.unwrap();
            }
            let Client {
                stream,
                _endpoint,
                _stop,
                ..
            } = near;
            drop(stream);
            for i in 0..50 {
                let b = timeout(20_000, far.next()).await.expect("stuck");
                assert_eq!(b.unwrap().map(|b| b.len()), Some(30_000), "{to} {i}");
            }
            let end = timeout(20_000, far.next()).await.expect("no end");
            assert!(end.is_err(), "{to}: a proper end");
        }
    }

    /// A client that falls silent, without a word, has soon left more than one ping unanswered. It
    /// does not count as gone yet by then: its network may come back.
    ///
    /// 客户端一声不响地失去联系，很快就有不止一次询问没有应答；但这时还不算不在，它的网络可能会恢复。
    #[tokio::test]
    async fn a_kcp_client_without_answers_is_told_before_it_counts_as_gone() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<relay_udp::Accepted>(4);
        tokio::spawn(relay_udp::serve(Arc::new(udp), |_| false, tx));
        let client = kcp_client(at, 0).await.unwrap();
        let acc = timeout(5_000, rx.recv()).await.unwrap().unwrap();
        let leg = KcpLeg {
            stream: acc.stream,
            guard: acc.guard,
            rtt: acc.rtt,
        };
        let mut waits = Unanswered::default();
        assert!(!leg.is_gone(&mut waits) && !waits.is_silent());
        // Its datagrams stop in both directions; it says nothing, as when the network is lost.
        client._stop.send(()).unwrap();
        let silent = async {
            loop {
                let gone = leg.is_gone(&mut waits);
                if waits.is_silent() {
                    return gone;
                }
                sleep(0.1).await;
            }
        };
        let gone = timeout(20_000, silent).await.expect("never told");
        assert!(!gone, "gone at once");
    }

    /// A client that breaks off a tunnel says so, and the other one can tell although one of the two
    /// comes over WebSocket. One that only leaves has ended properly: older versions do no more.
    ///
    /// 客户端中断隧道时会说明；即使两者之一走 WebSocket，另一方也看得出来。只是直接离开的算正常结束：旧版本就是
    /// 这样结束的。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_that_breaks_off_is_no_proper_end_with_ws() {
        use hbb_common::futures::SinkExt;
        for (from, to) in [("tcp", "ws"), ("kcp", "ws"), ("ws", "tcp"), ("ws", "kcp")] {
            for says in [true, false] {
                let (mut near, mut far) = two(from, to, &format!("break-{says}")).await;
                near.send(Bytes::from_static(b"part")).await;
                if says {
                    match &mut near {
                        Any::Ws(ws) => ws.send(WsMessage::Text("".into())).await.unwrap(),
                        Any::Framed(s) => {
                            s.write_buffer_mut().extend_from_slice(&[1]);
                            SinkExt::<Bytes>::close(&mut s.0).await.unwrap();
                        }
                        Any::Kcp(k) => {
                            k.stream.write_buffer_mut().extend_from_slice(&[1]);
                            SinkExt::<Bytes>::close(&mut k.stream.0).await.unwrap();
                        }
                    }
                } else if let Any::Ws(_) | Any::Framed(_) = &near {
                    drop(near);
                } else {
                    continue;
                }
                let what = format!("{from} {to} {says}");
                let b = timeout(5_000, far.next()).await.expect("no part");
                assert_eq!(b, Ok(Some(Bytes::from_static(b"part"))), "{what}");
                let end = timeout(5_000, far.next()).await.expect("no end");
                assert_eq!(end.is_err(), says, "{what}: {end:?}");
            }
        }
    }

    /// Breaks the line of a client, or mends it. Needs root on a machine of its own (a container), as
    /// it changes the firewall there. So do the tests that use it.
    #[cfg(target_os = "linux")]
    fn line_of(client: &Any, broken: bool, how: &[&str]) {
        let port = match client {
            Any::Framed(f) => f.1.port(),
            Any::Ws(ws) => ws.get_ref().local_addr().unwrap().port(),
            Any::Kcp(_) => panic!(),
        };
        for side in ["--sport", "--dport"] {
            let mut cmd = std::process::Command::new("iptables");
            cmd.args(["-w", if broken { "-I" } else { "-D" }, "INPUT", "-p", "tcp"]);
            cmd.args([side, &port.to_string(), "-j"]).args(how);
            assert!(cmd.status().unwrap().success());
        }
    }

    /// TCP clients whose machine is gone, one in the middle of a transfer, one idle, one idle while
    /// the other client sends signs of life, and one of which a router says that it cannot be reached:
    /// each is noticed within a minute, and the other client can tell.
    #[cfg(target_os = "linux")]
    #[ignore]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_machine_that_is_gone_is_noticed() {
        for busy in ["sends", "idle", "signs", "unreachable"] {
            let (mut near, far) = two("tcp", "tcp", &format!("gone-{busy}")).await;
            let how: &[&str] = match busy {
                "unreachable" => &["REJECT", "--reject-with", "icmp-host-unreachable"],
                _ => &["DROP"],
            };
            line_of(&far, true, how);
            let start = std::time::Instant::now();
            let mut sign_at = Instant::now();
            let end = loop {
                if busy == "signs" && Instant::now() >= sign_at {
                    near.send(Bytes::new()).await;
                    sign_at += Duration::from_secs(15);
                }
                if busy == "sends" {
                    let part = Bytes::from(vec![1; 30_000]);
                    let Any::Framed(n) = &mut near else { panic!() };
                    // Stands still once the buffers are full, and then only the end comes.
                    timeout(100, n.send_bytes(part)).await.ok();
                }
                if let Ok(end) = timeout(100, near.next()).await {
                    break end;
                }
                assert!(start.elapsed() < Duration::from_secs(60), "busy {busy}");
            };
            println!("busy {busy}: {:?} {end:?}", start.elapsed());
            assert!(end.is_err(), "busy {busy}: a proper end");
            assert!(start.elapsed() > Duration::from_secs(25));
        }
    }

    /// A line that is broken for a moment ends no tunnel, although nothing was sent to that client
    /// for a minute: it only sent signs of life itself.
    #[cfg(target_os = "linux")]
    #[ignore]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_short_break_after_a_long_silence_ends_nothing() {
        for kind in ["tcp", "ws"] {
            let (mut near, mut far) = two(kind, kind, &format!("short-break-{kind}")).await;
            for _ in 0..5 {
                far.send(Bytes::new()).await;
                assert_eq!(near.next().await, Ok(Some(Bytes::new())), "{kind}");
                sleep(12.).await;
            }
            line_of(&far, true, &["DROP"]);
            near.send(Bytes::from_static(b"key")).await;
            sleep(3.).await;
            line_of(&far, false, &["DROP"]);
            let got = timeout(20_000, far.next()).await.expect("nothing came");
            assert_eq!(got, Ok(Some(Bytes::from_static(b"key"))), "{kind}");
            far.send(Bytes::from_static(b"echo")).await;
            let got = timeout(5_000, near.next()).await.expect("nothing came");
            assert_eq!(got, Ok(Some(Bytes::from_static(b"echo"))), "{kind}");
        }
    }

    /// The line of a client is broken for 25 s, while the other one sends signs of life.
    #[cfg(target_os = "linux")]
    #[ignore]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_break_of_25_seconds_ends_nothing() {
        for kind in ["tcp", "ws"] {
            let (mut near, mut far) = two(kind, kind, &format!("long-break-{kind}")).await;
            near.send(Bytes::new()).await;
            assert_eq!(far.next().await, Ok(Some(Bytes::new())), "{kind}");
            line_of(&far, true, &["DROP"]);
            let start = std::time::Instant::now();
            near.send(Bytes::new()).await;
            sleep(15.).await;
            near.send(Bytes::new()).await;
            sleep(10.).await;
            line_of(&far, false, &["DROP"]);
            for _ in 0..2 {
                let got = timeout(40_000, far.next()).await.expect("nothing came");
                assert_eq!(got, Ok(Some(Bytes::new())), "{kind}");
            }
            println!("{kind}: went on after {:?}", start.elapsed());
            far.send(Bytes::from_static(b"echo")).await;
            let got = timeout(5_000, near.next()).await.expect("nothing came");
            assert_eq!(got, Ok(Some(Bytes::from_static(b"echo"))), "{kind}");
        }
    }

    /// An empty frame, the sign of life of a tunnel, arrives over every kind of leg.
    #[tokio::test]
    async fn a_sign_of_life_is_passed_on() {
        for (from, to) in PAIRS {
            let (mut near, mut far) = two(from, to, "sign").await;
            near.send(Bytes::new()).await;
            let b = timeout(5_000, far.next()).await.expect("not passed on");
            assert_eq!(b, Ok(Some(Bytes::new())), "{from} {to}");
        }
    }

    /// The relay's peer-leg time in a probe reply: `PL || u32 BE`.
    async fn probe_peer_ms(c: &mut Client, seq: u32) -> u32 {
        c.probe.send(seq).await.unwrap();
        let r = timeout(2_000, c.replies.recv()).await.unwrap().unwrap();
        assert_eq!(r.len(), 200, "the reply echoes the probe");
        assert_eq!(&r[KCP_HDR + 4..KCP_HDR + 8], &seq.to_be_bytes());
        assert_eq!(&r[KCP_HDR + 8..KCP_HDR + 10], b"PL");
        u32::from_be_bytes([
            r[KCP_HDR + 10],
            r[KCP_HDR + 11],
            r[KCP_HDR + 12],
            r[KCP_HDR + 13],
        ])
    }

    /// legacy 1.9.2: once two KCP legs are paired, a probe on one is answered
    /// with the other leg's measured round trip; before pairing (or against a
    /// TCP partner) it is "unknown".
    #[tokio::test]
    async fn probe_reply_carries_the_other_legs_rtt() {
        let (ua, ta) = relay().await;
        let mut a = kcp_client(ua, 0).await.unwrap();
        let mut b = kcp_client(ua, 4).await.unwrap();
        a.stream.send(&request("udp-test-3")).await.unwrap();
        sleep(0.3).await;
        assert_eq!(probe_peer_ms(&mut a, 1).await, relay_udp::RTT_UNKNOWN);
        b.stream.send(&request("udp-test-3")).await.unwrap();
        sleep(0.3).await;
        let ms = probe_peer_ms(&mut a, 2).await;
        assert!(ms < 50, "loopback leg: {ms} ms");
        assert!(probe_peer_ms(&mut b, 3).await < 50);
        // The session itself is untouched by the probes and leg pings.
        exchange(&mut a.stream, &mut b.stream).await;

        let mut k = kcp_client(ua, 0).await.unwrap();
        k.stream.send(&request("udp-test-4")).await.unwrap();
        sleep(0.2).await;
        let mut t = hbb_common::tcp::FramedStream::new(ta, None, 3_000)
            .await
            .unwrap();
        t.send(&request("udp-test-4")).await.unwrap();
        sleep(0.3).await;
        assert_eq!(probe_peer_ms(&mut k, 4).await, relay_udp::RTT_UNKNOWN);
        exchange(&mut k.stream, &mut t).await;
    }

    #[tokio::test]
    async fn new_sessions_per_ip_are_capped() {
        let (ua, _) = relay().await;
        let mut keep = vec![];
        for _ in 0..relay_udp::PER_IP_NEW {
            keep.push(kcp_client(ua, 0).await.expect("within the cap"));
        }
        assert!(
            kcp_client(ua, 0).await.is_err(),
            "over the cap must not get a session"
        );
    }
}
