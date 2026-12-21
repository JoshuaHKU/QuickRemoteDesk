//! QRDesk b45 (doc 17 §2.3): how fast this device reaches each relay.
//!
//! The server lists its relays in the signed caps answer (`relays`). Each
//! process that needs the numbers runs [`start`]: the `--server` process
//! reports them in its heartbeat (`relay_rtt`, for when this device is the
//! controlled side) and the UI process puts them into `PunchHoleRequest`
//! (`qrd_relay_rtt`, for when it controls). The server then picks the relay
//! with the lowest sum over both ends and sends the next two as
//! `qrd_relay_alts`, which [`take_alts`] hands to the relay fallback.
//!
//! Measured 30 s after start, every 10 minutes, and when this host's
//! addresses change: TCP connect time to each relay (median of 3) and one
//! KCP handshake (does UDP get through). A relay with only IPv6 addresses is
//! "no IPv6" without trying when this host has no global IPv6. Results live
//! in memory only.
//!
//! 测量本机到各个中继的快慢（文档 17 §2.3）。中继名单来自服务端签名过的能力应答；`--server`
//! 进程把结果放进心跳（本机当被控端时用），界面进程放进 `PunchHoleRequest`（当控制端时用），
//! 由服务端选两端之和最小的中继，另给两个备用（`qrd_relay_alts`）。
//!
//! 启动 30 秒后、每 10 分钟、以及本机地址变化时各测一次。结果只在内存里，过期的不上报；
//! 测不出来只是没有数字，不影响连接。

use hbb_common::{log, tokio};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

/// First measurement this long after start-up (the connection is settled by then).
const FIRST_AFTER: Duration = Duration::from_secs(30);
/// Measured again this often...
const EVERY: Duration = Duration::from_secs(600);
/// ...or when the network changed (checked this often).
const NET_CHECK: Duration = Duration::from_secs(60);
/// Timeout of one TCP connect.
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
/// TCP connects per relay; their median is the result.
const TCP_TRIES: usize = 3;
/// Results older than this are not reported.
const FRESH: Duration = Duration::from_secs(30 * 60);
/// At most this many relays are reported, fastest first.
pub const REPORT_MAX: usize = 4;

/// A relay as the server lists it.
#[derive(Clone, Debug, PartialEq)]
pub struct RelayInfo {
    pub id: i64,
    pub name: String,
    pub addr: String,
    /// The server's own UDP check passed.
    pub udp: bool,
}

/// One measurement.
#[derive(Clone, Debug)]
pub struct Measured {
    pub relay: RelayInfo,
    /// Median TCP connect time; `None`: unreachable.
    pub ms: Option<u32>,
    pub udp_ok: bool,
    /// Why there is no number: "no_ipv6", "unreachable", "bad_addr".
    pub note: &'static str,
    pub at: Instant,
}

lazy_static::lazy_static! {
    static ref RESULTS: Mutex<Vec<Measured>> = Default::default();
    static ref STARTED: Mutex<bool> = Mutex::new(false);
    /// Peer id -> fallback relays from its last punch answer.
    static ref ALTS: Mutex<HashMap<String, (Vec<String>, Instant)>> = Default::default();
}

/// Reads caps `relays`: entries lacking an id or an address are dropped, and
/// name, address length and number of entries are bounded.
///
/// 读取能力应答里的 `relays`。内容仍按不可信处理：缺字段的丢弃，名称、地址长度和条数都有上限。
pub fn parse_relays(v: &Value) -> Vec<RelayInfo> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(RelayInfo {
                        id: r["id"].as_i64()?,
                        name: r["name"].as_str().unwrap_or("").chars().take(64).collect(),
                        addr: r["addr"]
                            .as_str()
                            .filter(|s| !s.is_empty() && s.len() < 256)?
                            .to_owned(),
                        udp: r["udp"].as_bool().unwrap_or(false),
                    })
                })
                .take(32)
                .collect()
        })
        .unwrap_or_default()
}

/// Starts measuring in the background (once per process).
pub fn start() {
    {
        let mut s = STARTED.lock().unwrap();
        if *s {
            return;
        }
        *s = true;
    }
    std::thread::spawn(|| {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(run());
    });
}

/// Background loop: measure after `FIRST_AFTER`, then every `EVERY` and again
/// whenever the network fingerprint changes.
async fn run() {
    tokio::time::sleep(FIRST_AFTER).await;
    let mut last_net = net_fingerprint().await;
    let mut last_run: Option<Instant> = None;
    loop {
        if last_run.map_or(true, |t| t.elapsed() >= EVERY) {
            measure_now().await;
            last_run = Some(Instant::now());
        }
        tokio::time::sleep(NET_CHECK).await;
        let net = net_fingerprint().await;
        if net != last_net {
            log::info!("relay probe: network changed, measuring again");
            last_net = net;
            last_run = None;
        }
    }
}

/// The relays the configured server lists (empty: none, or not a b45 server).
async fn server_relays() -> Vec<RelayInfo> {
    let base = crate::hbbs_http::qrd_api::base_url();
    if base.is_empty() {
        return Vec::new();
    }
    crate::hbbs_http::qrd_api::caps_for(&base)
        .await
        .map(|c| c.relays)
        .unwrap_or_default()
}

/// Measures every relay now and keeps the results.
pub async fn measure_now() -> Vec<Measured> {
    let relays = server_relays().await;
    if relays.is_empty() {
        RESULTS.lock().unwrap().clear();
        return Vec::new();
    }
    let all = measure_list(relays).await;
    let summary: Vec<String> = all
        .iter()
        .map(|m| match m.ms {
            Some(ms) => format!(
                "{}={}ms{}",
                m.relay.id,
                ms,
                if m.udp_ok { "+udp" } else { "" }
            ),
            None => format!("{}={}", m.relay.id, m.note),
        })
        .collect();
    log::info!("relay probe: {}", summary.join(" "));
    *RESULTS.lock().unwrap() = all.clone();
    all
}

/// Measures `relays` (without keeping the results).
pub async fn measure_list(relays: Vec<RelayInfo>) -> Vec<Measured> {
    let v6 = has_global_v6().await;
    hbb_common::futures::future::join_all(relays.into_iter().map(|r| measure(r, v6))).await
}

/// Measures one relay: median TCP connect time to its IPv4 address (IPv6 only
/// when this host has a global IPv6 address) and, when KCP is on, whether it
/// answers a KCP handshake. `note` says why there is no time.
async fn measure(relay: RelayInfo, have_v6: bool) -> Measured {
    let mut m = Measured {
        relay,
        ms: None,
        udp_ok: false,
        note: "unreachable",
        at: Instant::now(),
    };
    let target = crate::check_port(m.relay.addr.clone(), hbb_common::config::RELAY_PORT);
    // Doc 29c C-10: bounded, so a hanging resolver cannot stall the round.
    let addrs: Vec<SocketAddr> = match crate::qrd_relay::lookup_host_timeout(&target).await {
        Ok(a) => a.into_iter().map(canonical).collect(),
        Err(_) => {
            m.note = "bad_addr";
            return m;
        }
    };
    let addr = match addrs.iter().find(|a| a.is_ipv4()).copied() {
        Some(a) => a,
        None => match addrs.iter().find(|a| a.is_ipv6()).copied() {
            Some(_) if !have_v6 => {
                m.note = "no_ipv6";
                return m;
            }
            Some(a) => a,
            None => {
                m.note = "bad_addr";
                return m;
            }
        },
    };
    m.ms = tcp_median(addr).await;
    if m.ms.is_some() {
        m.note = "";
        if crate::qrd_relay::enabled() {
            m.udp_ok = crate::qrd_relay::kcp_reachable(addr).await;
        }
    }
    m
}

/// Median of `TCP_TRIES` connect times in ms (at least 1); `None` if none connected.
async fn tcp_median(addr: SocketAddr) -> Option<u32> {
    let mut ms = Vec::new();
    for _ in 0..TCP_TRIES {
        let t = Instant::now();
        if let Ok(Ok(s)) =
            tokio::time::timeout(TCP_TIMEOUT, tokio::net::TcpStream::connect(addr)).await
        {
            ms.push(t.elapsed().as_millis().max(1) as u32);
            drop(s);
        }
    }
    median(ms)
}

/// Upper median; `None` for an empty list.
fn median(mut v: Vec<u32>) -> Option<u32> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

/// An IPv4-mapped IPv6 address as plain IPv4.
fn canonical(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => a,
        },
        _ => a,
    }
}

/// The source address this host would use towards `probe` (no packet is sent).
async fn route_src(probe: &str) -> Option<IpAddr> {
    let bind = if probe.starts_with('[') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let s = tokio::net::UdpSocket::bind(bind).await.ok()?;
    s.connect(probe).await.ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// Whether this host has a route over global IPv6.
pub async fn has_global_v6() -> bool {
    match route_src("[2400:3200::1]:53").await {
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
        }
        _ => false,
    }
}

async fn net_fingerprint() -> (Option<IpAddr>, Option<IpAddr>) {
    (
        route_src("1.1.1.1:53").await,
        route_src("[2400:3200::1]:53").await,
    )
}

/// The fresh measurements worth sending, fastest first.
pub fn rtt_list() -> Vec<(i64, u32)> {
    let mut v: Vec<(i64, u32)> = RESULTS
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.at.elapsed() < FRESH)
        .filter_map(|m| Some((m.relay.id, m.ms?)))
        .collect();
    v.sort_by_key(|x| x.1);
    v.truncate(REPORT_MAX);
    v
}

/// The heartbeat field (`[[id, ms], ...]`), None when nothing was measured.
pub fn heartbeat_field() -> Option<Value> {
    let v = rtt_list();
    if v.is_empty() {
        None
    } else {
        Some(json!(v
            .iter()
            .map(|(i, m)| json!([i, m]))
            .collect::<Vec<_>>()))
    }
}

/// For `PunchHoleRequest.qrd_relay_rtt`.
pub fn punch_field() -> Vec<hbb_common::rendezvous_proto::QrdRelayRtt> {
    rtt_list()
        .into_iter()
        .map(|(id, ms)| hbb_common::rendezvous_proto::QrdRelayRtt {
            id,
            ms,
            ..Default::default()
        })
        .collect()
}

/// The list for the settings page: name, address, ms or why not, UDP,
/// fastest marked.
pub fn list_json(all: &[Measured]) -> Value {
    let best = all
        .iter()
        .filter_map(|m| m.ms.map(|ms| (ms, m.relay.id)))
        .min()
        .map(|x| x.1);
    json!(all
        .iter()
        .map(|m| json!({
            "id": m.relay.id,
            "name": m.relay.name,
            "addr": m.relay.addr,
            "ms": m.ms,
            "udp": m.udp_ok,
            "note": m.note,
            "best": Some(m.relay.id) == best,
        }))
        .collect::<Vec<_>>())
}

/// The read-only list under the relay field in Settings › Network (doc 17
/// §2.7, b50): every relay the server lists (`relays`, from caps), with
/// this process's last measurement where there is one, else note
/// "pending". Relays measured but no longer listed are left out; with no
/// server list (not fetched yet), the measurements alone.
pub fn settings_list_json(relays: &[RelayInfo], measured: &[Measured]) -> Value {
    if relays.is_empty() {
        return list_json(measured);
    }
    let mut v = list_json(
        &relays
            .iter()
            .filter_map(|r| {
                measured
                    .iter()
                    .find(|m| m.relay.id == r.id && m.relay.addr == r.addr)
            })
            .cloned()
            .collect::<Vec<_>>(),
    );
    let mut out = Vec::new();
    for r in relays {
        let found = v.as_array_mut().and_then(|a| {
            a.iter()
                .position(|m| m["id"] == json!(r.id) && m["addr"] == json!(r.addr))
                .map(|i| a.remove(i))
        });
        out.push(found.unwrap_or_else(|| {
            json!({
                "id": r.id,
                "name": r.name,
                "addr": r.addr,
                "ms": null,
                "udp": null,
                "note": "pending",
                "best": false,
            })
        }));
    }
    json!(out)
}

/// [`settings_list_json`] for the configured server (cached caps) and this
/// process's measurements; starts measuring if nothing has yet.
pub fn settings_json() -> Value {
    start();
    let relays = crate::hbbs_http::qrd_api::cached_relays();
    settings_list_json(&relays, &RESULTS.lock().unwrap())
}

/// Remembers the fallback relays the server sent with a punch answer.
///
/// 记下服务端随打洞应答给的备用中继；只保留 120 秒，空列表表示清除。
pub fn set_alts(peer: &str, alts: Vec<String>) {
    let mut m = ALTS.lock().unwrap();
    m.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(120));
    if alts.is_empty() {
        m.remove(peer);
    } else {
        m.insert(peer.to_owned(), (alts, Instant::now()));
    }
}

/// The fallback relays for `peer` (taken once).
///
/// 取出 `peer` 的备用中继；只能取一次，过期的不返回。
pub fn take_alts(peer: &str) -> Vec<String> {
    match ALTS.lock().unwrap().remove(peer) {
        Some((v, at)) if at.elapsed() < Duration::from_secs(120) => v,
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_lists() {
        let r = parse_relays(&json!([
            {"id": 1, "name": "a", "addr": "10.0.0.1:41117", "udp": true},
            {"id": -1, "name": "b", "addr": "[2409::1]:41117"},
            {"name": "no id", "addr": "x"},
            {"id": 3, "addr": ""}
        ]));
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].id, r[1].udp), (-1, false));
        assert_eq!(median(vec![30, 10, 20]), Some(20));
        assert_eq!(median(vec![]), None);
        let mk = |id, ms: Option<u32>| Measured {
            relay: RelayInfo {
                id,
                name: String::new(),
                addr: String::new(),
                udp: false,
            },
            ms,
            udp_ok: false,
            note: if ms.is_some() { "" } else { "no_ipv6" },
            at: Instant::now(),
        };
        let l = list_json(&[mk(1, Some(40)), mk(2, Some(15)), mk(3, None)]);
        assert_eq!(
            (l[1]["best"].clone(), l[0]["best"].clone()),
            (json!(true), json!(false))
        );
        assert_eq!(l[2]["note"], "no_ipv6");
        // Settings list (doc 17 §2.7): server order, measured or pending.
        let info = |id, addr: &str| RelayInfo {
            id,
            name: format!("r{id}"),
            addr: addr.into(),
            udp: true,
        };
        let mut m1 = mk(1, Some(40));
        m1.relay = info(1, "a:1");
        let mut m9 = mk(9, Some(5));
        m9.relay = info(9, "z:1");
        let l = settings_list_json(&[info(2, "b:1"), info(1, "a:1")], &[m1.clone(), m9.clone()]);
        assert_eq!(
            l.as_array().map(|a| a.len()),
            Some(2),
            "unlisted relay 9 left out"
        );
        assert_eq!(
            (l[0]["id"].clone(), l[0]["note"].clone()),
            (json!(2), json!("pending"))
        );
        assert_eq!(
            (l[1]["ms"].clone(), l[1]["best"].clone()),
            (json!(40), json!(true))
        );
        // Same id, new address: not the old measurement.
        let l = settings_list_json(&[info(1, "a:2")], &[m1]);
        assert_eq!(l[0]["note"], "pending");
        // No server list yet: the measurements alone.
        assert_eq!(settings_list_json(&[], &[m9])[0]["id"], json!(9));
        set_alts("p", vec!["a:1".into()]);
        assert_eq!(take_alts("p"), vec!["a:1"]);
        assert!(take_alts("p").is_empty());
        assert_eq!(
            canonical("[::ffff:1.2.3.4]:5".parse().unwrap()),
            "1.2.3.4:5".parse::<SocketAddr>().unwrap()
        );
    }
}
