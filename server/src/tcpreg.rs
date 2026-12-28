//! Devices registered over a TCP or WebSocket connection instead of UDP (doc 76).
//!
//! A client behind a SOCKS/HTTP proxy, with UDP disabled, or set to use WebSocket keeps one
//! signalling connection open and registers on it (`RegisterPk`). Once that succeeds the
//! connection stays open: the server sends an empty frame every [`HEARTBEAT`], the client
//! echoes it, and each echo keeps the device online. Messages for the device (PunchHole,
//! RequestRelay, FetchLocalAddr, ...) are written to this connection instead of being sent
//! over UDP: this table maps the connection's address to the queue its task reads.
//!
//! One entry per device ID, and at most [`max`] in all and [`per_source`] per source (an
//! IPv4 address or an IPv6 /64; trusted reverse proxies are exempt from the second).
//!
//! 经 TCP 或 WebSocket 连接注册、而不是经 UDP 注册的设备（文档 76）。
//!
//! 走 SOCKS/HTTP 代理、禁用了 UDP 或设为使用 WebSocket 的客户端，会保持一条信令连接并在上面
//! 注册（`RegisterPk`）。注册成功后连接保持不断：服务端每 [`HEARTBEAT`] 发一个空帧，客户端
//! 原样回送，每次回送都让设备保持在线。发给这台设备的消息（PunchHole、RequestRelay、
//! FetchLocalAddr 等）写进这条连接，不再经 UDP 发送：本表把连接地址映射到其任务读取的队列。
//!
//! 每个设备 ID 只有一项；总数不超过 [`max`]，每个来源（IPv4 地址或 IPv6 /64）不超过
//! [`per_source`]，受信反向代理不受后一条限制。

use hbb_common::{bytes::Bytes, tokio::sync::mpsc, try_into_v4};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

/// How often the server sends the empty heartbeat frame. Below `REG_TIMEOUT` (30 s), so a
/// device that answers stays online; the connection is closed after three silent periods.
///
/// 服务端发送空心跳帧的间隔。小于 `REG_TIMEOUT`（30 秒），回应的设备就一直在线；连续三个
/// 间隔没有任何回应就断开连接。
pub const HEARTBEAT: Duration = Duration::from_secs(12);

/// Sent in `RegisterPkResponse.keep_alive` (seconds): the client drops the connection after
/// 1.5 times this without hearing from the server.
pub const KEEP_ALIVE_SECS: i32 = 60;

/// Messages queued for one connection; more are dropped, as UDP would lose them.
const QUEUE: usize = 64;

/// `QRD_TCP_REG_MAX`: TCP/WS registrations in all (default 4096).
pub fn max() -> usize {
    num("QRD_TCP_REG_MAX", 4096)
}

/// `QRD_TCP_REG_PER_SOURCE`: TCP/WS registrations per source (default 64).
pub fn per_source() -> usize {
    num("QRD_TCP_REG_PER_SOURCE", 64)
}

fn num(name: &str, default: usize) -> usize {
    let v = crate::common::get_arg_or(name, default.to_string());
    match v.trim().parse::<usize>() {
        Ok(n) if n > 0 => n,
        _ => default,
    }
}

static NEXT_GEN: AtomicU64 = AtomicU64::new(1);

struct Entry {
    id: String,
    /// Tells this connection's entry from a later one at the same address.
    gen: u64,
    tx: mpsc::Sender<Bytes>,
}

/// A connection that got an entry: its generation and the queue to serve.
pub struct Admitted {
    pub gen: u64,
    pub rx: mpsc::Receiver<Bytes>,
}

/// The table, shared by every clone of the server.
#[derive(Clone, Default)]
pub struct TcpRegs(Arc<Mutex<HashMap<SocketAddr, Entry>>>);

impl TcpRegs {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Entry>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Files the connection at `addr` as device `id`'s route. Any other entry of `id` is
    /// removed: its connection sees its queue close and ends. A connection that already has an
    /// entry gets a new one (and a new queue). `None` when a limit is reached, and then nothing
    /// has changed; `shared` (a trusted proxy) skips the per-source one.
    ///
    /// 把 `addr` 这条连接登记为设备 `id` 的路由，并删掉 `id` 的其他表项（那些连接的队列随之
    /// 关闭，连接结束）。已有表项的连接换一个新表项和新队列。达到上限时返回 `None`，并且什么都
    /// 不改；`shared`（受信代理）不受单来源上限限制。
    pub fn admit(
        &self,
        addr: SocketAddr,
        id: &str,
        max: usize,
        per_source: usize,
        shared: bool,
    ) -> Option<Admitted> {
        let key = try_into_v4(addr);
        let mut m = self.lock();
        if !has_room(&m, key, id, max, per_source, shared) {
            return None;
        }
        m.retain(|a, e| !(e.id == id && *a != key));
        let gen = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(QUEUE);
        m.insert(
            key,
            Entry {
                id: id.to_owned(),
                gen,
                tx,
            },
        );
        Some(Admitted { gen, rx })
    }

    /// Whether [`Self::admit`] would take the connection now.
    pub fn has_room(
        &self,
        addr: SocketAddr,
        id: &str,
        max: usize,
        per_source: usize,
        shared: bool,
    ) -> bool {
        has_room(&self.lock(), try_into_v4(addr), id, max, per_source, shared)
    }

    /// Whether device `id` is registered over the connection at `addr`.
    pub fn is_route(&self, addr: SocketAddr, id: &str) -> bool {
        self.lock()
            .get(&try_into_v4(addr))
            .map_or(false, |e| e.id == id)
    }

    /// Whether the connection at `addr` still has the entry of generation `gen`.
    pub fn holds(&self, addr: SocketAddr, gen: u64) -> bool {
        self.lock()
            .get(&try_into_v4(addr))
            .map_or(false, |e| e.gen == gen)
    }

    #[cfg(test)]
    pub fn generation(&self, addr: SocketAddr) -> Option<u64> {
        self.lock().get(&try_into_v4(addr)).map(|e| e.gen)
    }

    /// The queue of the connection registered at `addr`, if any.
    pub fn sender(&self, addr: SocketAddr) -> Option<mpsc::Sender<Bytes>> {
        self.lock().get(&try_into_v4(addr)).map(|e| e.tx.clone())
    }

    /// Whether a device is registered over the connection at `addr`.
    pub fn contains(&self, addr: SocketAddr) -> bool {
        self.lock().contains_key(&try_into_v4(addr))
    }

    /// Removes the entry at `addr` if it is still generation `gen`; whether it was.
    pub fn remove(&self, addr: SocketAddr, gen: u64) -> bool {
        let key = try_into_v4(addr);
        let mut m = self.lock();
        if m.get(&key).map(|e| e.gen) == Some(gen) {
            m.remove(&key);
            true
        } else {
            false
        }
    }

    /// Device `id` now registers from `keep` (over UDP): its TCP entries elsewhere go.
    pub fn drop_id_except(&self, id: &str, keep: SocketAddr) {
        let keep = try_into_v4(keep);
        self.lock().retain(|a, e| !(e.id == id && *a != keep));
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }
}

/// The limits. The device's other entries do not count: they make way for the new one.
///
/// 上限判断。该设备的其他表项不计入：它们会让位给新的。
fn has_room(
    m: &HashMap<SocketAddr, Entry>,
    key: SocketAddr,
    id: &str,
    max: usize,
    per_source: usize,
    shared: bool,
) -> bool {
    if m.contains_key(&key) {
        return true;
    }
    let src = crate::conngate::source_key(key.ip());
    let (mut all, mut same) = (0, 0);
    for (a, _) in m.iter().filter(|(_, e)| e.id != id) {
        all += 1;
        same += usize::from(crate::conngate::source_key(a.ip()) == src);
    }
    all < max && (shared || same < per_source)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn qrd_tcpreg_one_route_per_id() {
        let t = TcpRegs::default();
        let first = t
            .admit(a("10.0.0.1:1000"), "310000001", 10, 10, false)
            .unwrap();
        assert!(t.contains(a("10.0.0.1:1000")));
        // The same device from another connection replaces it; the old queue closes.
        let mut first_rx = first.rx;
        let second = t
            .admit(a("10.0.0.2:2000"), "310000001", 10, 10, false)
            .unwrap();
        assert!(!t.contains(a("10.0.0.1:1000")));
        assert!(matches!(
            first_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert_eq!(t.len(), 1);
        // A stale generation does not remove the live entry.
        assert!(!t.remove(a("10.0.0.2:2000"), first.gen));
        assert!(t.remove(a("10.0.0.2:2000"), second.gen));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn qrd_tcpreg_limits() {
        let t = TcpRegs::default();
        assert!(t.admit(a("10.0.0.1:1"), "a1", 3, 2, false).is_some());
        assert!(t.admit(a("10.0.0.1:2"), "a2", 3, 2, false).is_some());
        // Third from one source: refused, unless it is a trusted proxy.
        assert!(t.admit(a("10.0.0.1:3"), "a3", 3, 2, false).is_none());
        assert!(t.admit(a("10.0.0.1:3"), "a3", 3, 2, true).is_some());
        // Total reached.
        assert!(t.admit(a("10.0.0.9:1"), "a4", 3, 2, false).is_none());
        // Re-registering an existing connection is not a new one.
        assert!(t.admit(a("10.0.0.1:1"), "a1", 3, 2, false).is_some());
        // A device that comes back from elsewhere: refused, its old route stays; one that comes
        // back from the same source takes its own place.
        let mut old = t.admit(a("10.0.0.1:2"), "a2", 3, 2, false).unwrap();
        assert!(t.admit(a("10.0.0.7:1"), "a5", 3, 2, false).is_none());
        assert!(t.admit(a("10.0.0.8:1"), "a2", 3, 0, false).is_none());
        assert!(t.is_route(a("10.0.0.1:2"), "a2") && t.holds(a("10.0.0.1:2"), old.gen));
        assert!(matches!(
            old.rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(t.has_room(a("10.0.0.8:1"), "a2", 3, 2, false));
        assert_eq!(t.len(), 3);
        // IPv4-mapped IPv6 is the same address.
        assert!(t.contains(a("[::ffff:10.0.0.1]:1")));
    }

    #[test]
    fn qrd_tcpreg_udp_takes_over() {
        let t = TcpRegs::default();
        let _r = t.admit(a("10.0.0.1:1"), "dev", 10, 10, false).unwrap();
        t.drop_id_except("dev", a("10.0.0.1:1"));
        assert!(t.contains(a("10.0.0.1:1")));
        t.drop_id_except("dev", a("10.0.0.5:9"));
        assert!(!t.contains(a("10.0.0.1:1")));
    }

    #[tokio::test]
    async fn qrd_tcpreg_queue() {
        let t = TcpRegs::default();
        let mut r = t.admit(a("10.0.0.1:1"), "dev", 10, 10, false).unwrap();
        let tx = t.sender(a("10.0.0.1:1")).unwrap();
        tx.try_send(Bytes::from_static(b"x")).unwrap();
        assert_eq!(r.rx.recv().await.unwrap(), Bytes::from_static(b"x"));
        assert!(t.sender(a("10.0.0.1:2")).is_none());
    }
}
