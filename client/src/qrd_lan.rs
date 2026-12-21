//! QRDesk doc 30 stages 0 + 1 (b50): LAN mode without a server, and the
//! encrypted LAN channel.
//!
//! The controlled side listens on its own TCP port ([`DEFAULT_LAN_PORT`],
//! option [`OPT_LAN_PORT`]) when LAN mode is on, or when the user turned the
//! listener on in server mode ([`OPT_LAN_LISTEN`], off by default there:
//! decision 7A). It speaks the same secure handshake as a session through
//! the server -- `SignedId` signed with the device key, `PublicKey` with the
//! sealed session key, then `Hash` / `LoginRequest` -- with two changes:
//!
//! * `SignedId.qrd_device_pk` carries the device's public key, since no
//!   server vouches for it. The controller pins it on first use (TOFU) after
//!   the user compared the fingerprint, and refuses a different key for the
//!   same device ID later ([`PinStore`]).
//! * `Hash.qrd_lan_bind` asks for the password proof bound to this
//!   connection's handshake ([`bound_h2`]): a man in the middle who relays
//!   between two encrypted connections sees two different handshakes, so the
//!   proof he forwards does not verify.
//!
//! The plaintext direct-IP port (21118, `direct-server`) is unchanged. A new
//! controller tries this port first and falls back to 21118 (with the C-1
//! plaintext prompt) only when nothing secure answers there (decision 4A).
//!
//! LAN discovery answers carry `{"qrd_lan":1,"port":N,"fp":"<16 hex>"}` in
//! `PeerDiscovery.misc`. That is unsigned UDP: it only picks the port and is
//! shown; trust comes from the pin store alone.
//!
//! 文档 30 阶段 0 + 1：没有服务端也能用的局域网模式，以及加密的局域网通道。
//!
//! 被控端在自己的 TCP 端口上监听，握手与经服务端的会话相同，差别有两处：
//! * 没有服务端作证，设备公钥放在 `SignedId.qrd_device_pk` 里。第一次由用户比对
//!   指纹后固定下来（TOFU），以后同一个设备 ID 换了公钥就拒绝；
//! * 密码证明绑定本次握手（`bound_h2`）。中间人两头各建一条加密连接时，两次握手
//!   不同，他转发的证明验不过。
//!
//! 局域网发现的应答是没有签名的 UDP，谁都能伪造：只用来取端口和显示，信任只来自
//! 固定下来的公钥。明文直连端口（21118）不变，只在加密端口没有回应时才退到那里，
//! 并且要先提示用户。

use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{self, Config, CONNECT_TIMEOUT, READ_TIMEOUT, RELAY_PORT},
    log,
    message_proto::*,
    protobuf::Message as _,
    sodiumoxide::crypto::sign,
    timeout, ResultType, Stream,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

/// LAN-only mode: no ID server; the encrypted LAN listener is on (unless
/// [`OPT_LAN_LISTEN`] is `N`), the main window shows the LAN pages only.
pub const OPT_LAN_MODE: &str = "qrd-lan-mode";
/// The encrypted LAN listener: `Y` on, `N` off, empty = on only in LAN mode.
pub const OPT_LAN_LISTEN: &str = "qrd-lan-listen";
/// Port of the encrypted LAN listener (default [`DEFAULT_LAN_PORT`]).
pub const OPT_LAN_PORT: &str = "qrd-lan-port";
/// Not 21114-21120: those are the server's, and 21118 / 21119 are the
/// plaintext direct port and LAN discovery on every device.
pub const DEFAULT_LAN_PORT: u16 = 21121;
/// How long a controller waits for the encrypted port when no port was typed
/// before it tries the plaintext one (a firewall that drops instead of
/// refusing would otherwise hold it for the full connect timeout).
pub const PROBE_MS: u64 = 3_000;
/// Handshakes the listener runs at once; more are dropped (cheap flood guard;
/// each costs a signature and a key pair).
const MAX_HANDSHAKES: usize = 16;
/// File (in the config directory) of the pinned LAN device keys.
const PINS_FILE: &str = "qrd_lan_pins.json";
/// Fingerprint prefix in the discovery answer: enough to tell devices
/// apart in a list, too short to be mistaken for the real check.
const MISC_FP_LEN: usize = 16;

// ------------------------------------------------------------------ options

/// The option as this process sees it: the UI keeps its own copy of the
/// options, the service reads `Config`.
fn option(k: &str) -> String {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !crate::is_server() && !crate::qrd_broker::is_broker() {
        return crate::ui_interface::get_option(k);
    }
    Config::get_option(k)
}

/// This device is in LAN-only mode.
pub fn lan_mode() -> bool {
    option(OPT_LAN_MODE) == "Y"
}

/// Whether the encrypted listener runs, from the two options' values.
pub fn listener_enabled_with(mode: &str, listen: &str) -> bool {
    match listen {
        "Y" => true,
        "N" => false,
        _ => mode == "Y",
    }
}

/// Whether the encrypted listener runs on this device.
pub fn listener_enabled() -> bool {
    listener_enabled_with(&option(OPT_LAN_MODE), &option(OPT_LAN_LISTEN))
        && !config::option2bool("stop-service", &option("stop-service"))
}

/// The listener port from the option's value: 1024-65535 and not one of the
/// server's / plaintext ports, else the default.
pub fn port_from(v: &str) -> u16 {
    match v.trim().parse::<u16>() {
        Ok(p) if p >= 1024 && !(21114..=21120).contains(&p) => p,
        _ => DEFAULT_LAN_PORT,
    }
}

/// The port this device's listener uses.
pub fn lan_port() -> u16 {
    port_from(&option(OPT_LAN_PORT))
}

// ------------------------------------------------------------------ binding

/// H(handshake): the `SignedId` frame the controlled side sent and the
/// `PublicKey` frame the controller answered, exactly as on the wire.
///
/// 对握手的两帧（被控端的 `SignedId`、控制端的 `PublicKey`）求散列。两帧都必须是线上
/// 的原始字节，重新编码过的不行；每帧前面加长度，边界不会混淆。
pub fn transcript_hash(signed_id_frame: &[u8], public_key_frame: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QRD1H");
    h.update((signed_id_frame.len() as u64).to_be_bytes());
    h.update(signed_id_frame);
    h.update((public_key_frame.len() as u64).to_be_bytes());
    h.update(public_key_frame);
    h.finalize().into()
}

/// h2' = sha256("QRD1B" ‖ h1 ‖ challenge ‖ H(handshake)) (doc 30 §2.2 E2).
///
/// 绑定到本次握手的密码证明。中间人两头的握手不同，拿到一头的证明在另一头无效。
pub fn bound_h2(h1: &[u8], challenge: &[u8], bind: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QRD1B");
    h.update(h1);
    h.update(challenge);
    h.update(bind);
    h.finalize().into()
}

// ------------------------------------------------------------------ pins

/// Lower-case hex of the public key: the pin store's key.
pub fn fp_hex(pk: &[u8]) -> String {
    pk.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One pinned device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// The device ID it announced (a label: not unique without a server).
    #[serde(default)]
    pub id: String,
    /// Host name from LAN discovery, when known.
    #[serde(default)]
    pub name: String,
    /// Last address it answered on (`ip:port`).
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub first: u64,
    #[serde(default)]
    pub last: u64,
}

/// What the pin store says about a key a device presented.
///
/// 公钥与固定记录比对的结果。`New` 要先由用户比对指纹，`Changed` 一律拒绝，直到用户
/// 自己“忘记”这台设备（可能是重装，也可能有中间人）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheck {
    /// Pinned: go on.
    Known,
    /// Never seen: the user has to compare the fingerprint first.
    New,
    /// Another key is pinned for the same device ID: refuse until the user
    /// forgets the device (reinstalled, or someone in the middle).
    Changed { old_fp: String },
}

/// `qrd_lan_pins.json` in the config directory: fingerprint (hex) -> pin.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PinStore {
    #[serde(default)]
    pub v: u32,
    #[serde(default)]
    pub pins: BTreeMap<String, Pin>,
}

lazy_static::lazy_static! {
    static ref PINS_LOCK: Mutex<()> = Mutex::new(());
    static ref HANDSHAKES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
}

/// Where the pin store lives (a per-process temp file under test).
fn pins_path() -> PathBuf {
    // Tests never touch the installed app's file.
    if cfg!(test) {
        return std::env::temp_dir().join(format!("qrd_lan_pins_test_{}.json", std::process::id()));
    }
    Config::path(PINS_FILE)
}

impl PinStore {
    /// Reads `path`; a missing or unreadable file is empty.
    ///
    /// 文件缺失或损坏时当作空表：已固定的设备会重新变成 `New`，要再比对一次指纹，
    /// 不会因此被直接信任。
    pub fn load_from(path: &Path) -> Self {
        let mut s = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<PinStore>(&b).ok())
            .unwrap_or_default();
        // Keys that are not a 32-byte key in hex are dropped.
        s.pins
            .retain(|k, _| k.len() == 64 && k.bytes().all(|c| c.is_ascii_hexdigit()));
        s
    }

    /// Writes `path` atomically (temp file + rename, doc 29c C-14 naming),
    /// owner-only on Unix.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let mut me = self.clone();
        me.v = 1;
        let data = serde_json::to_vec_pretty(&me)?;
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).ok();
        }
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

    /// Reads the pin store from disk (under the store lock).
    pub fn load() -> Self {
        let _l = PINS_LOCK.lock().unwrap();
        Self::load_from(&pins_path())
    }

    /// Read, change and write the store under one lock.
    ///
    /// 读、改、写在同一把锁内完成，并发的固定 / 忘记不会互相覆盖。
    fn update<R>(f: impl FnOnce(&mut PinStore) -> R) -> R {
        let _l = PINS_LOCK.lock().unwrap();
        let path = pins_path();
        let mut s = Self::load_from(&path);
        let r = f(&mut s);
        if let Err(e) = s.save_to(&path) {
            log::error!("qrd_lan: cannot write {}: {e}", path.display());
        }
        r
    }

    /// Known when this key is pinned; Changed when another key is pinned
    /// under the same device ID; else New.
    ///
    /// 公钥已固定为 `Known`；同一设备 ID 下固定的是别的公钥为 `Changed`；其余为 `New`。
    pub fn check(&self, pk: &[u8], id: &str) -> PinCheck {
        let fp = fp_hex(pk);
        if self.pins.contains_key(&fp) {
            return PinCheck::Known;
        }
        if !id.is_empty() {
            if let Some((old, _)) = self.pins.iter().find(|(_, p)| p.id == id) {
                return PinCheck::Changed {
                    old_fp: old.clone(),
                };
            }
        }
        PinCheck::New
    }

    /// Pins `pk` (or refreshes its address and time).
    ///
    /// 固定公钥 `pk`；已固定的只更新地址和时间。
    pub fn pin(&mut self, pk: &[u8], id: &str, name: &str, addr: &str, now: u64) {
        let e = self.pins.entry(fp_hex(pk)).or_insert_with(|| Pin {
            first: now,
            ..Default::default()
        });
        e.id = id.to_owned();
        if !name.is_empty() {
            e.name = name.to_owned();
        }
        if !addr.is_empty() {
            e.addr = addr.to_owned();
        }
        e.last = now;
    }

    /// Removes the pin with fingerprint `fp` (hex, spaces ignored).
    pub fn forget(&mut self, fp: &str) -> bool {
        let k: String = fp
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_lowercase();
        self.pins.remove(&k).is_some()
    }

    /// Port of the last address pinned for `ip`, if any.
    pub fn port_for_ip(&self, ip: &IpAddr) -> Option<u16> {
        self.pins
            .values()
            .filter_map(|p| p.addr.parse::<SocketAddr>().ok())
            .find(|a| a.ip() == *ip)
            .map(|a| a.port())
    }

    /// Whether a LAN list entry is pinned: by device ID for a discovered
    /// one, by address for one added by hand.
    pub fn covers(&self, peer: &config::DiscoveryPeer) -> bool {
        if peer.qrd_manual {
            let ip = peer
                .id
                .parse::<SocketAddr>()
                .map(|a| a.ip())
                .or_else(|_| peer.id.parse::<IpAddr>());
            return ip
                .map(|ip| self.port_for_ip(&ip).is_some())
                .unwrap_or(false);
        }
        !peer.id.is_empty() && self.pins.values().any(|p| p.id == peer.id)
    }

    /// Whether some pin's last address is `ip`.
    pub fn has_ip(&self, ip: &str) -> bool {
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return false;
        };
        self.port_for_ip(&ip).is_some()
    }
}

/// The settings list: `[{fp, fingerprint, id, name, addr, last}]`.
pub fn pins_json() -> String {
    let s = PinStore::load();
    let mut v: Vec<_> = s
        .pins
        .iter()
        .map(|(k, p)| {
            let pk = hex_to_bytes(k).unwrap_or_default();
            serde_json::json!({
                "fp": k,
                "fingerprint": crate::common::pk_to_fingerprint(pk),
                "id": p.id,
                "name": p.name,
                "addr": p.addr,
                "last": p.last,
            })
        })
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x["last"].as_u64().unwrap_or(0)));
    serde_json::Value::Array(v).to_string()
}

/// "Forget this device" in the settings.
pub fn forget(fp: &str) -> bool {
    let r = PinStore::update(|s| s.forget(fp));
    log::info!("qrd_lan: forget {fp}: {r}");
    r
}

/// Decodes lower/upper-case hex; `None` on odd length or a non-hex digit.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

// ------------------------------------------------------------------ discovery

/// The encrypted-LAN capability of a discovery answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanCap {
    /// TCP port of the encrypted LAN listener.
    pub port: u16,
    /// Up to 16 lower-case hex digits of the fingerprint; may be empty.
    pub fp: String,
}

impl LanCap {
    /// The JSON for `PeerDiscovery.misc` announcing this capability.
    pub fn to_misc(&self) -> String {
        serde_json::json!({"qrd_lan": 1, "port": self.port, "fp": self.fp}).to_string()
    }
}

/// `PeerDiscovery.misc` for this device's answer: empty unless the listener
/// runs.
pub fn own_misc() -> String {
    if !listener_enabled() {
        return String::new();
    }
    let pk = Config::get_key_pair().1;
    let fp: String = fp_hex(&pk).chars().take(MISC_FP_LEN).collect();
    LanCap {
        port: lan_port(),
        fp,
    }
    .to_misc()
}

/// Parses `PeerDiscovery.misc`. Anything else than our object (old
/// versions send nothing; a forged answer may send anything) is `None`; an
/// odd fingerprint is dropped, not the port.
///
/// 输入来自没有签名的 UDP，不可信：格式不对就当没有，指纹不对只丢指纹、保留端口。
pub fn parse_misc(s: &str) -> Option<LanCap> {
    if s.is_empty() || s.len() > 512 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(s).ok()?;
    let o = v.as_object()?;
    if o.get("qrd_lan").and_then(|x| x.as_u64()).unwrap_or(0) < 1 {
        return None;
    }
    let port = o.get("port").and_then(|x| x.as_u64())?;
    if port == 0 || port > u16::MAX as u64 {
        return None;
    }
    let fp = o
        .get("fp")
        .and_then(|x| x.as_str())
        .filter(|f| f.len() <= 64 && f.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(|f| f.to_lowercase())
        .unwrap_or_default();
    Some(LanCap {
        port: port as u16,
        fp,
    })
}

/// The address to connect to over LAN for a discovered device, from its
/// cached IP and capability: `ip:port` when it announced the encrypted
/// port, else the bare IP (the controller then tries the default encrypted
/// port and falls back to 21118).
pub fn target_of(peer: &config::DiscoveryPeer) -> String {
    if peer.qrd_manual {
        return peer.id.clone();
    }
    let mut ips: Vec<&String> = peer.ip_mac.keys().collect();
    ips.sort();
    let Some(ip) = ips.first().and_then(|s| s.parse::<IpAddr>().ok()) else {
        return String::new();
    };
    match parse_misc(&peer.qrd_lan) {
        Some(c) => SocketAddr::new(ip, c.port).to_string(),
        None => ip.to_string(),
    }
}

/// Server mode, a connection by ID failed: the device's LAN address when it
/// is in the discovery cache and announced the encrypted port (the session
/// window then offers to connect over LAN; never automatic).
///
/// 按 ID 连接失败时，给出这台设备的局域网地址供界面提示。只是建议，绝不自动改连。
pub fn offer_for(id: &str) -> Option<String> {
    if id.is_empty() || crate::common::is_direct_ip_access(id) || lan_mode() {
        return None;
    }
    config::LanPeers::load()
        .peers
        .iter()
        .find(|p| p.id == id && !p.qrd_manual && parse_misc(&p.qrd_lan).is_some())
        .map(target_of)
        .filter(|t| !t.is_empty())
}

/// "Add LAN device": `addr` (IP or IP:port) with an optional name; kept in
/// the LAN list until removed. Returns false for an address that is not one.
pub fn add_manual(addr: &str, name: &str) -> bool {
    let addr = addr.trim();
    if !hbb_common::is_ip_str(addr) {
        return false;
    }
    let mut peers = config::LanPeers::load().peers;
    peers.retain(|p| p.id != addr);
    peers.insert(
        0,
        config::DiscoveryPeer {
            id: addr.to_owned(),
            hostname: name.trim().chars().take(64).collect(),
            qrd_manual: true,
            ..Default::default()
        },
    );
    config::LanPeers::store(&peers);
    true
}

/// `{"mode":bool,"listen":bool,"port":N,"fingerprint":"..."}` for the
/// settings page (this device as the controlled side).
pub fn status_json() -> String {
    serde_json::json!({
        "mode": lan_mode(),
        "listen": listener_enabled(),
        "port": lan_port(),
    })
    .to_string()
}

// ------------------------------------------------------------------ controller

/// The encrypted handshake with a LAN device succeeded.
#[derive(Debug, Clone)]
pub struct LanSession {
    /// The device's public key (from its `SignedId`), proved in the handshake.
    pub device_pk: [u8; 32],
    /// The device ID it announced.
    pub id: String,
    /// Transcript hash of the handshake; the password proof is bound to it.
    pub bind: [u8; 32],
    /// How the key compares with the pinned one.
    pub check: PinCheck,
    /// The address the session was made to.
    pub addr: String,
}

impl LanSession {
    /// The fingerprint of the device key (as shown to the user for pinning).
    pub fn fingerprint(&self) -> String {
        crate::common::pk_to_fingerprint(self.device_pk.to_vec())
    }

    /// Pins the key (after the user confirmed, or to refresh a known one).
    pub fn remember(&self) {
        let name = config::LanPeers::load()
            .peers
            .iter()
            .find(|p| p.id == self.id && !p.qrd_manual)
            .map(|p| p.hostname.clone())
            .unwrap_or_default();
        PinStore::update(|s| s.pin(&self.device_pk, &self.id, &name, &self.addr, unix_now()));
    }
}

/// What answered on the encrypted port.
pub enum Probe {
    Secure(Stream, LanSession),
    /// A plaintext direct-access server (it sent `Hash` first).
    Plain,
}

/// Where a typed IP goes first: `None` for an explicit 21118 (plaintext as
/// before). Without a port: the port this IP announced or was pinned with,
/// else the default.
pub fn secure_target(peer: &str) -> Option<(String, bool)> {
    if let Ok(sa) = peer.parse::<SocketAddr>() {
        if sa.port() as i32 == RELAY_PORT + 1 {
            return None;
        }
        return Some((sa.to_string(), true));
    }
    let ip = peer.parse::<IpAddr>().ok()?;
    let port = config::LanPeers::load()
        .peers
        .iter()
        .filter(|p| p.ip_mac.contains_key(&ip.to_string()))
        .find_map(|p| parse_misc(&p.qrd_lan))
        .map(|c| c.port)
        .or_else(|| PinStore::load().port_for_ip(&ip))
        .unwrap_or(DEFAULT_LAN_PORT);
    Some((SocketAddr::new(ip, port).to_string(), false))
}

/// Connects to `addr` and runs the controller's half of the handshake.
pub async fn connect_secure(addr: &str, connect_ms: u64) -> ResultType<Probe> {
    let mut conn = hbb_common::socket_client::connect_tcp_local(addr, None, connect_ms).await?;
    let r = client_handshake(&mut conn, addr).await?;
    Ok(match r {
        Some(s) => Probe::Secure(conn, s),
        None => Probe::Plain,
    })
}

/// The controller's half on a connected stream; `None` when the other side
/// is a plaintext server.
///
/// The key check is only reported here, in `LanSession::check`: the caller must not send
/// a login before it has dealt with `New` (ask the user) and `Changed` (refuse).
///
/// 控制端的一半握手。对方是明文服务端时返回 `None`。这里只报告公钥比对结果
/// （`LanSession::check`），不替调用方做决定：`New` 要先问用户，`Changed` 要拒绝，
/// 处理完之前不能发登录请求。
pub async fn client_handshake(conn: &mut Stream, addr: &str) -> ResultType<Option<LanSession>> {
    let frame = match timeout(READ_TIMEOUT, conn.next()).await? {
        Some(r) => r?,
        None => bail!("Reset by the peer"),
    };
    let msg = Message::parse_from_bytes(&frame)?;
    let si = match msg.union {
        Some(message::Union::Hash(_)) => return Ok(None),
        Some(message::Union::SignedId(si)) => si,
        _ => bail!("qrd_lan: unexpected first message"),
    };
    let Some(pk) = to32(&si.qrd_device_pk) else {
        bail!("qrd_lan: no device key");
    };
    let (id, their_box_pk, offered) = crate::common::decode_id_pk_enc(&si.id, &sign::PublicKey(pk))
        .map_err(|e| anyhow!("qrd_lan: bad signature: {e}"))?;
    if !id.is_empty() && !crate::common::is_valid_untrusted_peer_id(&id) {
        bail!("qrd_lan: bad device id");
    }
    let (answer, enc) = crate::common::qrd_session_key(&si.id, their_box_pk, offered)?;
    let mut out = Message::new();
    out.set_public_key(answer);
    let out_frame = out.write_to_bytes()?;
    timeout(CONNECT_TIMEOUT, conn.send_raw(out_frame.clone())).await??;
    conn.set_encrypt(enc);
    let check = PinStore::load().check(&pk, &id);
    if let PinCheck::Changed { old_fp } = &check {
        log::warn!(
            "qrd_lan: {addr} (ID {id}) presented key {} but {} is pinned for that ID",
            fp_hex(&pk),
            old_fp
        );
    }
    Ok(Some(LanSession {
        device_pk: pk,
        id,
        bind: transcript_hash(&frame, &out_frame),
        check,
        addr: addr.to_owned(),
    }))
}

/// The slice as a 32-byte array; `None` on any other length.
fn to32(b: &[u8]) -> Option<[u8; 32]> {
    if b.len() != 32 {
        return None;
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(b);
    Some(a)
}

/// Server mode: the ID a pinned key belongs to differs from what the server
/// vouches for (a log line, doc 30 §3.1; the server's word decides).
///
/// 只写日志：服务端模式下以服务端给出的公钥为准。
pub fn note_server_key(id: &str, pk: &[u8]) {
    let s = PinStore::load();
    if let PinCheck::Changed { old_fp } = s.check(pk, id) {
        log::warn!(
            "qrd_lan: the server's key for {id} ({}) differs from the LAN pin {old_fp}",
            fp_hex(pk)
        );
    }
}

// ------------------------------------------------------------------ controlled side

/// The controlled side's half of the handshake: sends `SignedId` with the
/// device key, requires an encrypted answer (no plaintext fallback on this
/// port) and returns H(handshake).
///
/// 被控端的一半握手。这个端口没有明文退路：对方不加密就报错断开。
pub async fn server_handshake(
    stream: &mut Stream,
    sk: &[u8],
    pk: &[u8],
    id: String,
) -> ResultType<[u8; 32]> {
    use hbb_common::{bytes::Bytes, sodiumoxide::crypto::box_};
    if pk.len() != sign::PUBLICKEYBYTES || sk.len() != sign::SECRETKEYBYTES {
        bail!("qrd_lan: no device key pair");
    }
    let mut sk_ = [0u8; sign::SECRETKEYBYTES];
    sk_[..].copy_from_slice(sk);
    let sk = sign::SecretKey(sk_);
    let (our_pk_b, our_sk_b) = box_::gen_keypair();
    let mut msg = Message::new();
    let signed_id = sign::sign(
        &IdPk {
            id,
            pk: Bytes::from(our_pk_b.0.to_vec()),
            qrd_enc: hbb_common::tcp::QRD_ENC_VERSION,
            ..Default::default()
        }
        .write_to_bytes()?,
        &sk,
    );
    msg.set_signed_id(SignedId {
        id: signed_id.clone().into(),
        qrd_device_pk: Bytes::from(pk.to_vec()),
        ..Default::default()
    });
    let sid_frame = msg.write_to_bytes()?;
    timeout(CONNECT_TIMEOUT, stream.send_raw(sid_frame.clone())).await??;
    let frame = match timeout(CONNECT_TIMEOUT, stream.next()).await? {
        Some(r) => r?,
        None => bail!("qrd_lan: no public key"),
    };
    let msg_in = Message::parse_from_bytes(&frame)?;
    let Some(message::Union::PublicKey(k)) = msg_in.union else {
        bail!("qrd_lan: expected the public key");
    };
    if k.asymmetric_value.len() != box_::PUBLICKEYBYTES {
        bail!("qrd_lan: the controller did not encrypt");
    }
    stream.set_encrypt(crate::common::qrd_accept_session_key(
        &signed_id, &k, &our_sk_b,
    )?);
    Ok(transcript_hash(&sid_frame, &frame))
}

/// The encrypted LAN listener (a variant of `direct_server`): runs while
/// [`listener_enabled`], follows port changes.
///
/// At most `MAX_HANDSHAKES` run at once; further connections are dropped before any key is
/// generated for them. A slot is given back when its handshake ends, either way.
///
/// 加密局域网监听：跟随开关和端口变化。同时最多处理 `MAX_HANDSHAKES` 个握手，多出的
/// 直接断开，不为它们生成密钥；握手无论成败，结束时都归还名额。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn listen_loop(server: crate::server::ServerPtr) {
    use hbb_common::tokio;
    use std::sync::atomic::Ordering;
    let mut listener: Option<hbb_common::tokio::net::TcpListener> = None;
    let mut port = 0u16;
    let mut failed_port = 0u16;
    loop {
        let enabled = listener_enabled();
        if enabled && listener.is_none() {
            port = lan_port();
            match hbb_common::tcp::listen_any(port).await {
                Ok(l) => {
                    log::info!("qrd_lan: encrypted LAN listener on {:?}", l.local_addr());
                    listener = Some(l);
                    failed_port = 0;
                }
                Err(e) => {
                    if failed_port != port {
                        log::error!("qrd_lan: cannot listen on {port}: {e}");
                        failed_port = port;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    continue;
                }
            }
        }
        let Some(l) = listener.as_mut() else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        if !enabled || port != lan_port() {
            log::info!("qrd_lan: encrypted LAN listener stopped");
            listener = None;
            continue;
        }
        let Ok(Ok((stream, addr))) = timeout(1000, l.accept()).await else {
            continue;
        };
        if HANDSHAKES.load(Ordering::SeqCst) >= MAX_HANDSHAKES {
            log::warn!("qrd_lan: too many handshakes, dropping {addr}");
            continue;
        }
        stream.set_nodelay(true).ok();
        log::info!("qrd_lan: connection from {addr}");
        let local_addr = stream
            .local_addr()
            .unwrap_or(Config::get_any_listen_addr(true));
        let server = server.clone();
        HANDSHAKES.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let r = crate::server::create_lan_connection(
                server,
                Stream::from(stream, local_addr),
                addr,
                || {
                    HANDSHAKES.fetch_sub(1, Ordering::SeqCst);
                },
            )
            .await;
            if let Err(e) = r {
                log::warn!("qrd_lan: {addr}: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qrd_lan_t_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join(PINS_FILE)
    }

    #[test]
    fn qrd_lan_options() {
        assert!(listener_enabled_with("Y", ""));
        assert!(!listener_enabled_with("", ""));
        assert!(!listener_enabled_with("Y", "N"));
        assert!(listener_enabled_with("", "Y"));
        assert_eq!(port_from(""), DEFAULT_LAN_PORT);
        assert_eq!(port_from("21118"), DEFAULT_LAN_PORT);
        assert_eq!(port_from("21120"), DEFAULT_LAN_PORT);
        assert_eq!(port_from("80"), DEFAULT_LAN_PORT);
        assert_eq!(port_from("x"), DEFAULT_LAN_PORT);
        assert_eq!(port_from(" 30000 "), 30000);
        assert!(!(21114..=21120).contains(&DEFAULT_LAN_PORT));
    }

    #[test]
    fn qrd_lan_pin_store_roundtrip() {
        let p = tmp("rt");
        let mut s = PinStore::load_from(&p);
        assert!(s.pins.is_empty());
        let pk = [7u8; 32];
        assert_eq!(s.check(&pk, "123"), PinCheck::New);
        s.pin(&pk, "123", "host", "192.0.2.5:21121", 100);
        s.save_to(&p).unwrap();
        // No temp file left behind.
        let left: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(left.is_empty());
        let s2 = PinStore::load_from(&p);
        assert_eq!(s2.v, 1);
        let e = &s2.pins[&fp_hex(&pk)];
        assert_eq!(
            (e.id.as_str(), e.name.as_str(), e.addr.as_str()),
            ("123", "host", "192.0.2.5:21121")
        );
        assert_eq!((e.first, e.last), (100, 100));
        assert_eq!(s2.check(&pk, "123"), PinCheck::Known);
        assert_eq!(s2.port_for_ip(&"192.0.2.5".parse().unwrap()), Some(21121));
        assert!(s2.has_ip("192.0.2.5"));
        assert!(!s2.has_ip("192.0.2.6"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        // A refresh keeps `first` and the name when none is known.
        let mut s3 = s2.clone();
        s3.pin(&pk, "123", "", "192.0.2.9:21121", 200);
        let e = &s3.pins[&fp_hex(&pk)];
        assert_eq!((e.first, e.last, e.name.as_str()), (100, 200, "host"));
        // Forget accepts the spaced display form.
        let spaced = crate::common::pk_to_fingerprint(pk.to_vec()).to_uppercase();
        assert!(s3.forget(&spaced));
        assert!(s3.pins.is_empty());
        assert!(!s3.forget(&spaced));
    }

    #[test]
    fn qrd_lan_pin_store_tolerates_garbage() {
        let p = tmp("garbage");
        std::fs::write(&p, b"not json").unwrap();
        assert!(PinStore::load_from(&p).pins.is_empty());
        std::fs::write(
            &p,
            br#"{"pins":{"zz":{"id":"1"},"0707070707070707070707070707070707070707070707070707070707070707":{"id":"2","extra":true}},"future":1}"#,
        )
        .unwrap();
        let s = PinStore::load_from(&p);
        assert_eq!(s.pins.len(), 1);
        assert_eq!(s.check(&[7u8; 32], "2"), PinCheck::Known);
    }

    #[test]
    fn qrd_lan_fingerprint_change_detected() {
        let mut s = PinStore::default();
        let a = [1u8; 32];
        let b = [2u8; 32];
        s.pin(&a, "555", "", "", 1);
        assert_eq!(s.check(&a, "555"), PinCheck::Known);
        assert_eq!(s.check(&b, "555"), PinCheck::Changed { old_fp: fp_hex(&a) });
        // Another device (another ID) with a new key is just new.
        assert_eq!(s.check(&b, "556"), PinCheck::New);
        // An empty ID cannot match a pin by ID.
        assert_eq!(s.check(&b, ""), PinCheck::New);
        // A pinned key is known whatever ID it now announces.
        assert_eq!(s.check(&a, "999"), PinCheck::Known);
    }

    #[test]
    fn qrd_lan_bound_h2_matches_and_binds() {
        let h1 = [3u8; 32];
        let t1 = transcript_hash(b"signed-id", b"public-key");
        let t1b = transcript_hash(b"signed-id", b"public-key");
        assert_eq!(t1, t1b);
        assert_eq!(
            bound_h2(&h1, b"abcdef", &t1),
            bound_h2(&h1, b"abcdef", &t1b)
        );
        // Another handshake (a relaying man in the middle): another proof.
        let t2 = transcript_hash(b"signed-id", b"public-kez");
        assert_ne!(bound_h2(&h1, b"abcdef", &t1), bound_h2(&h1, b"abcdef", &t2));
        let t3 = transcript_hash(b"signed-iD", b"public-key");
        assert_ne!(t1, t3);
        // Frames are length-prefixed: moving bytes across them changes it.
        assert_ne!(transcript_hash(b"ab", b"c"), transcript_hash(b"a", b"bc"));
        // Not the legacy h2.
        let mut h = Sha256::new();
        h.update(h1);
        h.update(b"abcdef");
        let legacy: [u8; 32] = h.finalize().into();
        assert_ne!(legacy, bound_h2(&h1, b"abcdef", &t1));
    }

    #[test]
    fn qrd_lan_misc_parsing() {
        let c = LanCap {
            port: 21121,
            fp: "0a1b2c3d4e5f6071".into(),
        };
        assert_eq!(parse_misc(&c.to_misc()), Some(c.clone()));
        for bad in [
            "",
            "x",
            "[]",
            "{}",
            r#"{"qrd_lan":0,"port":21121}"#,
            r#"{"qrd_lan":"1","port":21121}"#,
            r#"{"qrd_lan":1}"#,
            r#"{"qrd_lan":1,"port":0}"#,
            r#"{"qrd_lan":1,"port":70000}"#,
            r#"{"qrd_lan":1,"port":"21121"}"#,
            r#"{"qrd_lan":1,"port":-1}"#,
        ] {
            assert_eq!(parse_misc(bad), None, "{bad}");
        }
        // Too long: refused whole.
        let long = format!(r#"{{"qrd_lan":1,"port":1,"x":"{}"}}"#, "a".repeat(600));
        assert_eq!(parse_misc(&long), None);
        // A later version / extra fields: still read.
        let v2 = parse_misc(r#"{"qrd_lan":2,"port":30000,"fp":"ABCD","new":[1]}"#).unwrap();
        assert_eq!((v2.port, v2.fp.as_str()), (30000, "abcd"));
        // An odd fingerprint is dropped, the port kept.
        let odd = parse_misc(r#"{"qrd_lan":1,"port":30000,"fp":"<script>"}"#).unwrap();
        assert_eq!((odd.port, odd.fp.as_str()), (30000, ""));
        let num = parse_misc(r#"{"qrd_lan":1,"port":30000,"fp":12}"#).unwrap();
        assert_eq!(num.fp, "");
    }

    #[test]
    fn qrd_lan_targets() {
        assert_eq!(secure_target("192.0.2.7:21118"), None);
        assert_eq!(
            secure_target("192.0.2.7:30000"),
            Some(("192.0.2.7:30000".to_owned(), true))
        );
        assert_eq!(
            secure_target("[2001:db8::1]:30000"),
            Some(("[2001:db8::1]:30000".to_owned(), true))
        );
        assert!(secure_target("not an ip").is_none());
        let mut p = config::DiscoveryPeer {
            id: "123".into(),
            ip_mac: [("192.0.2.8".to_owned(), "".to_owned())].into(),
            ..Default::default()
        };
        assert_eq!(target_of(&p), "192.0.2.8");
        p.qrd_lan = LanCap {
            port: 30001,
            fp: "".into(),
        }
        .to_misc();
        assert_eq!(target_of(&p), "192.0.2.8:30001");
        p.ip_mac = [("2001:db8::2".to_owned(), "".to_owned())].into();
        assert_eq!(target_of(&p), "[2001:db8::2]:30001");
        p.ip_mac.clear();
        assert_eq!(target_of(&p), "");
        let m = config::DiscoveryPeer {
            id: "192.0.2.9:30002".into(),
            qrd_manual: true,
            ..Default::default()
        };
        assert_eq!(target_of(&m), "192.0.2.9:30002");
    }

    /// Both halves of the handshake over 127.0.0.1, then the login proof.
    #[tokio::test]
    async fn qrd_lan_loopback_handshake() {
        let (pk, sk) = sign::gen_keypair();
        let l = hbb_common::tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let pk_b = pk.0.to_vec();
        let srv = tokio::spawn(async move {
            let (s, peer) = l.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut st = Stream::from(s, local);
            let _ = peer;
            let bind = server_handshake(&mut st, &sk.0, &pk_b, "424242".into())
                .await
                .unwrap();
            // Then what Connection does: Hash with the flag.
            let mut m = Message::new();
            m.set_hash(Hash {
                salt: "salt".into(),
                challenge: "chall".into(),
                qrd_lan_bind: true,
                ..Default::default()
            });
            st.send(&m).await.unwrap();
            let f = st.next().await.unwrap().unwrap();
            let lr = Message::parse_from_bytes(&f).unwrap();
            let Some(message::Union::LoginRequest(lr)) = lr.union else {
                panic!("no login");
            };
            (bind, lr.password.to_vec(), st.is_secured())
        });
        let Probe::Secure(mut conn, lan) = connect_secure(&addr.to_string(), 2_000).await.unwrap()
        else {
            panic!("not secure");
        };
        assert_eq!(conn.enc_version(), 2);
        assert_eq!(lan.id, "424242");
        assert_eq!(lan.device_pk, pk.0);
        assert_eq!(lan.check, PinCheck::New);
        assert_eq!(lan.addr, addr.to_string());
        let f = conn.next().await.unwrap().unwrap();
        let Some(message::Union::Hash(h)) = Message::parse_from_bytes(&f).unwrap().union else {
            panic!("no hash");
        };
        assert!(h.qrd_lan_bind);
        let h1 = [9u8; 32];
        let proof = bound_h2(&h1, h.challenge.as_bytes(), &lan.bind);
        let mut m = Message::new();
        m.set_login_request(LoginRequest {
            password: proof.to_vec().into(),
            ..Default::default()
        });
        conn.send(&m).await.unwrap();
        let (bind, got, secured) = srv.await.unwrap();
        assert!(secured);
        assert_eq!(bind, lan.bind, "both ends hash the same handshake");
        assert_eq!(got, bound_h2(&h1, b"chall", &bind).to_vec());
    }

    /// A plaintext direct-access server (Hash first) is recognised, so the
    /// controller can reconnect in plaintext instead of failing.
    #[tokio::test]
    async fn qrd_lan_plain_server_detected() {
        let l = hbb_common::tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut st = Stream::from(s, local);
            let mut m = Message::new();
            m.set_hash(Hash::default());
            st.send(&m).await.unwrap();
            let _ = st.next().await;
        });
        assert!(matches!(
            connect_secure(&addr.to_string(), 2_000).await.unwrap(),
            Probe::Plain
        ));
    }

    /// The listener's half refuses a controller that answers in plaintext
    /// (an old controller, or a downgrade attempt).
    #[tokio::test]
    async fn qrd_lan_server_requires_encryption() {
        let (pk, sk) = sign::gen_keypair();
        let l = hbb_common::tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut st = Stream::from(s, local);
            server_handshake(&mut st, &sk.0, &pk.0, "1".into()).await
        });
        let mut c = hbb_common::socket_client::connect_tcp_local(addr, None, 2_000)
            .await
            .unwrap();
        let _ = c.next().await;
        let mut m = Message::new();
        m.set_public_key(PublicKey::new());
        c.send(&m).await.unwrap();
        assert!(srv.await.unwrap().is_err());
    }
}
