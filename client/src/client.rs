//! The controller's side of a session: making the connection, logging in, and the shared pieces
//! of video, audio and input.
//!
//! Making a connection, [`Client::start`]:
//! - An IP or domain:port goes straight to the device: the encrypted LAN port first, then the
//!   plaintext port, and the user is asked before going on in plaintext.
//! - An ID goes to the ID server (`_start_inner`). Its answer is either a punched address
//!   (`connect`: direct TCP, UDP, IPv6 and private candidates race, the relay is the fallback)
//!   or an offer of a relay, which private candidates and IPv6 may still beat
//!   (`qrd_candidates::choose_path`). A second TCP-only attempt starts when the first is slow
//!   or fails.
//! - `secure_connection` then agrees on the session key with the device whose key the ID server
//!   signed. If that cannot be verified the stream stays unencrypted and
//!   [`confirm_insecure_connection`] asks the user.
//! - `qrd_pathfinder` measures and switches paths while the session runs.
//! - "Always relay" ([`LoginConfigHandler::qrd_relay_only`]) leaves only the relay of all this.
//!
//! Logging in: the device sends `Hash`; [`handle_hash`] picks a password and answers with a
//! proof bound to its challenge, never the password.
//!
//! Reconnecting: [`check_if_retry`] decides whether an error is worth another try,
//! `Session::reconnect` (ui_session_interface.rs) starts a new round. What makes it quiet is
//! kept in [`LoginConfigHandler`]: the session id, the password hash and a hand-over ticket.
//!
//! 控制端的会话：建立连接、登录，以及视频、音频、输入的公用部分。
//!
//! 建立连接，入口 [`Client::start`]：
//! - IP 或 域名:端口 直接连设备：先试局域网加密端口，再试明文端口，明文连接会先询问用户。
//! - ID 则问 ID 服务器（`_start_inner`）。答复要么是打洞地址（`connect`：直连 TCP、UDP、IPv6 和
//!   内网候选同时尝试，都不通再走中继），要么是给出一个中继，此时内网候选和 IPv6 仍可抢先
//!   （`qrd_candidates::choose_path`）。第一次尝试太慢或失败时，再加一次只用 TCP 的尝试。
//! - 随后 `secure_connection` 与 ID 服务器签名担保了公钥的设备协商会话密钥。无法核实时连接不加
//!   密，由 [`confirm_insecure_connection`] 询问用户。
//! - 会话进行中由 `qrd_pathfinder` 测量并切换路径。
//! - “始终走中继”（[`LoginConfigHandler::qrd_relay_only`]）时，以上只剩中继一条路。
//!
//! 登录：设备发来 `Hash`，[`handle_hash`] 选定密码，回一个与其挑战绑定的证明，从不发送密码本
//! 身。
//!
//! 重连：[`check_if_retry`] 判断某个错误是否值得再试，`Session::reconnect`
//! （ui_session_interface.rs）发起新的一轮。能安静重连所需的会话号、密码散列和交接票据都存在
//! [`LoginConfigHandler`] 里。

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::clipboard::clipboard_listener;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_clip_read::{describe, part_of, Backoff, Notice, Retry, Watched};
#[cfg(not(target_os = "linux"))]
use crate::qrd_sound::{Player, Signals};
use async_trait::async_trait;
use bytes::Bytes;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use clipboard_master::CallbackResult;
#[cfg(not(target_os = "linux"))]
use cpal::{
    traits::{DeviceTrait, HostTrait, StreamTrait},
    Device, Host, StreamConfig,
};
use crossbeam_queue::ArrayQueue;
use magnum_opus::{Channels::*, Decoder as AudioDecoder};
#[cfg(not(target_os = "linux"))]
use ringbuf::{ring_buffer::RbBase, Rb};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::c_void,
    net::SocketAddr,
    ops::Deref,
    str::FromStr,
    sync::{
        mpsc::{self, RecvTimeoutError},
        Arc, Mutex, RwLock,
    },
};
use uuid::Uuid;

use crate::{
    check_port,
    common::input::{MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT, MOUSE_TYPE_DOWN, MOUSE_TYPE_UP},
    decode_id_pk, get_rs_pk, is_keyboard_mode_supported,
    kcp_stream::KcpStream,
    secure_tcp,
    ui_interface::{get_builtin_option, resolve_avatar_url, use_texture_render},
    ui_session_interface::{InvokeUiSession, Session},
};
#[cfg(feature = "unix-file-copy-paste")]
use crate::{clipboard::check_clipboard_files, clipboard_file::unix_file_clip};
pub use file_trait::FileManager;
use hbb_common::{
    allow_err,
    anyhow::{anyhow, Context},
    bail,
    config::{
        self, keys, use_ws, Config, LocalConfig, PeerConfig, PeerInfoSerde, Resolution,
        CONNECT_TIMEOUT, READ_TIMEOUT, RELAY_PORT, RENDEZVOUS_PORT,
    },
    fs::JobType,
    futures::future::{select, select_ok, Either, FutureExt},
    get_version_number, log,
    message_proto::{option_message::BoolOption, *},
    protobuf::{Message as _, MessageField},
    rand,
    rendezvous_proto::*,
    sha2::{Digest, Sha256},
    socket_client::{connect_tcp, connect_tcp_local, ipv4_to_ipv6, new_direct_udp_for},
    sodiumoxide::{base64, crypto::sign},
    timeout,
    tokio::{
        self,
        net::UdpSocket,
        sync::{
            mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
            oneshot,
        },
        time::{Duration, Instant},
    },
    AddrMangle, ResultType, Stream,
};
pub use helper::*;
use scrap::{
    codec::Decoder,
    record::{Recorder, RecorderContext},
    CodecFormat, ImageFormat, ImageRgb, ImageTexture,
};

#[cfg(not(target_os = "ios"))]
use crate::clipboard::CLIPBOARD_INTERVAL;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::clipboard::{check_clipboard, ClipboardSide};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_copy_first::LOCAL_COPY;
#[cfg(not(feature = "flutter"))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::ui_session_interface::SessionPermissionConfig;

pub use super::lang::*;

mod file_receive;
pub mod file_trait;
pub mod helper;
pub mod io_loop;
#[cfg(all(test, target_os = "linux", feature = "flutter"))]
mod qrd_clipboard_tests;
pub mod qrd_drop;
#[cfg(test)]
pub(crate) mod qrd_fake_net;
pub mod qrd_identity;
#[cfg(test)]
mod qrd_relay_only_tests;
pub mod qrd_relay_wish;
pub mod qrd_session_only;
pub mod qrd_view_size;
pub mod screenshot;

pub const MILLI1: Duration = Duration::from_millis(1);
pub const SEC30: Duration = Duration::from_secs(30);
/// b45: prefix of a `request_relay` error meaning the relay could not be
/// reached (as opposed to the server refusing), so another relay may work.
///
/// `request_relay` 错误的前缀，表示中继本身连不上（不是服务器拒绝），可以换下一个中继。
const RELAY_UNREACHABLE: &str = "relay unreachable";
/// b50 (doc 17 §2.5): how long a relay may take to pair us with the peer
/// (the peer's first frame arriving) before the next relay the server
/// offered is tried. Only used while there is a next one; the last relay
/// keeps the handshake's own `READ_TIMEOUT`.
const RELAY_PAIR_TIMEOUT_MS: u64 = 30_000;
// Empirical restart reconnect grace window.
const RESTART_REMOTE_DEVICE_GRACE: Duration = Duration::from_secs(5 * 60);
/// A hand-over ticket is good for 90 s on the host (qrd_handover::TICKET_SECS);
/// stop sending it a little before that.
///
/// 交接票据在被控端有效 90 秒（qrd_handover::TICKET_SECS），这里稍早停止发送。
const QRD_HANDOVER_KEEP: Duration = Duration::from_secs(85);
/// `LoginRequest.qrd_caps` bit: we follow a moved session (doc 53).
///
/// `LoginRequest.qrd_caps` 的位：本端能跟随被移走的会话（文档 53）。
pub const QRD_CAP_SESSION_RESUME: u32 = 1;
/// `LoginRequest.qrd_caps` bit: we report held keys and buttons (doc 63 item 2).
pub const QRD_CAP_HELD: u32 = 1 << 1;
/// `LoginRequest.qrd_caps` bit: file clipboard on macOS / Linux (doc 63 item 14). Not sent yet.
pub const QRD_CAP_FILE_CLIPBOARD: u32 = 1 << 2;
/// `LoginRequest.qrd_caps` bit: we know how a tunnel says that it ends (`Stream::queue_end`).
///
/// `LoginRequest.qrd_caps` 的位：本端认识隧道正常结束的标记（`Stream::queue_end`）。
pub const QRD_CAP_TUNNEL_END: u32 = 1 << 3;
/// `LoginRequest.qrd_caps` bit: we know the sign of life `Sign::Byte`.
///
/// `LoginRequest.qrd_caps` 的位：本端认识存活信号 `Sign::Byte`。
pub const QRD_CAP_TUNNEL_SIGN: u32 = 1 << 4;
pub const VIDEO_QUEUE_SIZE: usize = 120;
const MAX_DECODE_FAIL_COUNTER: usize = 3;

#[cfg(target_os = "linux")]
pub const LOGIN_MSG_DESKTOP_NOT_INITED: &str = "Desktop env is not inited";
pub const LOGIN_MSG_DESKTOP_SESSION_NOT_READY: &str = "Desktop session not ready";
pub const LOGIN_MSG_DESKTOP_XSESSION_FAILED: &str = "Desktop xsession failed";
pub const LOGIN_MSG_DESKTOP_SESSION_ANOTHER_USER: &str = "Desktop session another user login";
pub const LOGIN_MSG_DESKTOP_XORG_NOT_FOUND: &str = "Desktop xorg not found";
// ls /usr/share/xsessions/
pub const LOGIN_MSG_DESKTOP_NO_DESKTOP: &str = "Desktop none";
pub const LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_EMPTY: &str =
    "Desktop session not ready, password empty";
pub const LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_WRONG: &str =
    "Desktop session not ready, password wrong";
pub const LOGIN_MSG_PASSWORD_EMPTY: &str = "Empty Password";
/// Doc 36 A.17: how long a signed-in controller waits for the login's outcome before it
/// asks for the password (a same-account login answers within about 2 s).
pub const QRD_PASSWORD_PROMPT_DELAY: Duration = Duration::from_millis(2500);
pub const LOGIN_MSG_PASSWORD_WRONG: &str = "Wrong Password";
pub const LOGIN_MSG_2FA_WRONG: &str = "Wrong 2FA Code";
pub const REQUIRE_2FA: &'static str = "2FA Required";
pub const LOGIN_MSG_NO_PASSWORD_ACCESS: &str = "No Password Access";
pub const LOGIN_MSG_OFFLINE: &str = "Offline";
pub const LOGIN_SCREEN_WAYLAND: &str = "Wayland login screen is not supported";
#[cfg(target_os = "linux")]
pub const SCRAP_UBUNTU_HIGHER_REQUIRED: &str = "ubuntu-21-04-required";
#[cfg(target_os = "linux")]
pub const SCRAP_OTHER_VERSION_OR_X11_REQUIRED: &str = "wayland-requires-higher-linux-version";
#[cfg(target_os = "linux")]
pub const SCRAP_XDP_PORTAL_UNAVAILABLE: &str = "xdp-portal-unavailable";
pub const SCRAP_X11_REQUIRED: &str = "x11 expected";
pub const SCRAP_X11_REF_URL: &str = "https://rustdesk.com/docs/en/manual/linux/#x11-required";

#[cfg(not(target_os = "linux"))]
pub const AUDIO_BUFFER_MS: usize = 3000;

#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) struct ClientClipboardContext;

#[cfg(not(feature = "flutter"))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) struct ClientClipboardContext {
    pub cfg: SessionPermissionConfig,
    pub tx: UnboundedSender<Data>,
    #[cfg(feature = "unix-file-copy-paste")]
    pub is_file_supported: bool,
}

/// Client of the remote desktop.
pub struct Client;

#[cfg(not(target_os = "ios"))]
struct ClipboardState {
    #[cfg(feature = "flutter")]
    is_text_required: bool,
    #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
    is_file_required: bool,
    running: bool,
    /// Which loop is the one that runs. An older one that has not ended yet may not touch
    /// anything any more.
    #[cfg(not(target_os = "android"))]
    round: u64,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl ClipboardState {
    fn is_current(&self, round: u64) -> bool {
        self.running && self.round == round
    }
}

#[cfg(not(target_os = "linux"))]
lazy_static::lazy_static! {
    static ref AUDIO_HOST: Host = cpal::default_host();
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
lazy_static::lazy_static! {
    static ref ENIGO: Arc<Mutex<enigo::Enigo>> = Arc::new(Mutex::new(enigo::Enigo::new()));
}

#[cfg(not(target_os = "ios"))]
lazy_static::lazy_static! {
    static ref CLIPBOARD_STATE: Arc<Mutex<ClipboardState>> = Arc::new(Mutex::new(ClipboardState::new()));
}

const PUBLIC_SERVER: &str = "public";

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_key_state(key: enigo::Key) -> bool {
    use enigo::KeyboardControllable;
    #[cfg(target_os = "macos")]
    if key == enigo::Key::NumLock {
        return true;
    }
    ENIGO.lock().unwrap().get_key_state(key)
}

impl Client {
    const CLIENT_CLIPBOARD_NAME: &'static str = "client-clipboard";

    /// Start a new connection.
    pub async fn start(
        peer: &str,
        key: &str,
        token: &str,
        conn_type: ConnType,
        interface: impl Interface,
    ) -> ResultType<(
        (
            Stream,
            bool,
            Option<Vec<u8>>,
            Option<KcpStream>,
            &'static str,
            Option<SocketAddr>,
        ),
        (i32, String),
    )> {
        debug_assert!(peer == interface.get_id());
        interface.update_direct(None);
        interface.update_received(false);
        match Self::_start(peer, key, token, conn_type, interface.clone()).await {
            Err(err) => Err(qrd_try_later(err)),
            Ok(x) => {
                // Set x.2 to true only in the connect() function to indicate that direct_failures needs to be updated; everywhere else it should be set to false.
                if x.2 {
                    let direct_failures = interface.get_lch().read().unwrap().direct_failures;
                    let direct = x.0 .1;
                    if !interface.is_force_relay() && (direct_failures == 0) != direct {
                        let n = if direct { 0 } else { 1 };
                        log::info!("direct_failures updated to {}", n);
                        interface.get_lch().write().unwrap().set_direct_failure(n);
                    }
                }
                Ok((x.0, x.1))
            }
        }
    }

    /// Start a new connection.
    async fn _start(
        peer: &str,
        key: &str,
        token: &str,
        conn_type: ConnType,
        interface: impl Interface,
    ) -> ResultType<(
        (
            Stream,
            bool,
            Option<Vec<u8>>,
            Option<KcpStream>,
            &'static str,
            Option<SocketAddr>,
        ),
        (i32, String),
        bool,
    )> {
        if config::is_incoming_only() {
            bail!("Incoming only mode");
        }
        interface.get_lch().write().unwrap().qrd_lan = None;
        {
            let lc = interface.get_lch();
            let lc = lc.read().unwrap();
            let why = lc.qrd_why_relay_only();
            if crate::common::is_direct_ip_access(peer) {
                // No server is asked, so there is no relay either: connect to what the user typed.
                // 不询问服务器，也就没有中继可用：照用户输入的地址直接连接。
                if why.is_some() {
                    log::info!("path: connecting by address, which no relay setting applies to");
                }
            } else if let Some(why) = why {
                log::info!("path: relay only ({why})");
            } else if lc.qrd_relay_wish.is_set_aside() {
                log::info!(
                    "path: relay mark of b81 or earlier, and a WebSocket or a proxy is on: \
                     private addresses stay allowed"
                );
            }
        }
        // to-do: remember the port for each peer, so that we can retry easier
        if hbb_common::is_ip_str(peer) {
            let mut addr = check_port(peer, RELAY_PORT + 1);
            // Doc 30 (b50): the encrypted LAN port first. Without a typed
            // port, nothing secure answering falls back to the plaintext
            // 21118 (decision 4A; the C-1 prompt follows).
            let mut secure_failed = false;
            if let Some((target, explicit)) = crate::qrd_lan::secure_target(peer) {
                let ms = if explicit {
                    CONNECT_TIMEOUT
                } else {
                    crate::qrd_lan::PROBE_MS
                };
                match crate::qrd_lan::connect_secure(&target, ms).await {
                    Ok(crate::qrd_lan::Probe::Secure(stream, lan)) => {
                        if let crate::qrd_lan::PinCheck::Changed { .. } = lan.check {
                            bail!("{QRD_LAN_KEY_CHANGED} {{{}}}", lan.id);
                        }
                        log::info!("qrd_lan: encrypted LAN connection to {target}");
                        let pk = lan.device_pk.to_vec();
                        let first = target.parse::<SocketAddr>().ok();
                        interface.get_lch().write().unwrap().qrd_lan = Some(lan);
                        return Ok((
                            (stream, true, Some(pk), None, "TCP", first),
                            (0, "".to_owned()),
                            false,
                        ));
                    }
                    Ok(crate::qrd_lan::Probe::Plain) => {
                        log::info!("qrd_lan: {target} is a plaintext direct-access port");
                        addr = target;
                    }
                    Err(e) => {
                        if explicit {
                            return Err(qrd_lan_unreachable(&target, e));
                        }
                        log::info!("qrd_lan: {target}: {e}; trying the plaintext port");
                        secure_failed = true;
                    }
                }
            }
            return Ok((
                (
                    connect_tcp_local(addr.clone(), None, CONNECT_TIMEOUT)
                        .await
                        .map_err(|e| {
                            if secure_failed {
                                qrd_lan_unreachable(peer, e)
                            } else {
                                qrd_direct_unreachable(&addr, e)
                            }
                        })?,
                    true,
                    None,
                    None,
                    "TCP",
                    addr.parse::<SocketAddr>().ok(),
                ),
                (0, "".to_owned()),
                false,
            ));
        }
        // Allow connect to {domain}:{port}
        if hbb_common::is_domain_port_str(peer) {
            return Ok((
                (
                    connect_tcp_local(peer, None, CONNECT_TIMEOUT)
                        .await
                        .map_err(|e| qrd_direct_unreachable(peer, e))?,
                    true,
                    None,
                    None,
                    "TCP",
                    None,
                ),
                (0, "".to_owned()),
                false,
            ));
        }

        let other_server = interface.get_lch().read().unwrap().other_server.clone();
        let (peer, other_server, key, token) = if let Some((a, b, c)) = other_server.as_ref() {
            (a.as_ref(), b.as_ref(), c.as_ref(), "")
        } else {
            (peer, "", key, token)
        };
        let (rendezvous_server, servers, contained) = if other_server.is_empty() {
            crate::get_rendezvous_server(1_000).await
        } else {
            if other_server == PUBLIC_SERVER {
                // There is no built-in public server in QRDesk.
                bail!("No ID server configured");
            } else {
                (check_port(other_server, RENDEZVOUS_PORT), Vec::new(), true)
            }
        };
        if rendezvous_server.is_empty() {
            bail!("No ID server configured");
        }
        // QRD (doc 29c C-3): without the server key the peer cannot be
        // verified; QRDeskServer would refuse the request anyway
        // (LICENSE_MISMATCH), so say what is actually wrong. The direct IP
        // cases returned above.
        if qrd_server_key_missing(false, key) {
            bail!("qrd_no_server_key");
        }

        if crate::get_ipv6_punch_enabled() && !interface.is_force_relay() {
            crate::test_ipv6().await;
        }

        let (stop_udp_tx, stop_udp_rx) = oneshot::channel::<()>();
        let udp =
        // no need to care about multiple rendezvous servers case, since it is acutally not used any more.
        // Shared state for UDP NAT test result
        if crate::get_udp_punch_enabled() && !interface.is_force_relay() {
            // Doc 60: normally done before our request goes out; else the TCP result is used.
            if crate::qrd_nat::current() == crate::qrd_nat::Mapping::Unknown {
                tokio::spawn(crate::qrd_nat::refresh());
            }
            if let Ok((socket, addr)) = new_direct_udp_for(&rendezvous_server).await {
                let udp_port = Arc::new(Mutex::new(0));
                let up_cloned = udp_port.clone();
                let socket_cloned = socket.clone();
                let func = async move {
                    allow_err!(test_udp_uat(socket_cloned, addr, up_cloned, stop_udp_rx).await);
                };
                tokio::spawn(func);
                (Some(socket), Some(udp_port))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        // QRD: fired when the first attempt gets the server's answer.
        let (progress_tx, progress_rx) = oneshot::channel::<()>();
        let fut = Self::_start_inner(
            peer.to_owned(),
            key.to_owned(),
            token.to_owned(),
            conn_type,
            interface.clone(),
            udp.clone(),
            Some(stop_udp_tx),
            Some(progress_tx),
            rendezvous_server.clone(),
            servers.clone(),
            contained,
        );
        if udp.0.is_none() {
            return fut.await;
        }
        // QRD: upstream raced this UDP-punch attempt against a plain TCP
        // one from the start and dropped the loser -- after the server had
        // already told the peer to build a relay for it, so every connection
        // left the peer waiting 18 s on a relay nobody joined ("Failed to
        // create relay connection ... deadline has elapsed"). Where the UDP
        // NAT test fails (win-1) the two attempts were even identical. Now the
        // TCP attempt only starts if the first has no connection after
        // SECOND_ATTEMPT_DELAY_MS, or as soon as it fails for a reason that
        // another attempt might not hit.
        //
        // QRD: once the first attempt has the server's answer it is past
        // the stage the timer is for and has its own timeouts and relay
        // fallback; a TCP attempt started then only asks for a second relay
        // (b24, win-1 -> mac-3 misjudged as LAN: the LAN timeout and this timer
        // both fired at 1 s, two relays were requested and the handshake took
        // 1.2 s longer). From then on the TCP attempt starts only on failure.
        let (go_tx, mut go_rx) = oneshot::channel::<()>();
        let mut progress_rx = progress_rx;
        let (peer, key, token) = (peer.to_owned(), key.to_owned(), token.to_owned());
        let second = async move {
            tokio::select! {
                _ = hbb_common::sleep(SECOND_ATTEMPT_DELAY_MS as f32 / 1000.) => {
                    log::info!("no connection after {SECOND_ATTEMPT_DELAY_MS} ms, starting the TCP attempt too");
                }
                _ = &mut go_rx => {}
                Ok(()) = &mut progress_rx => {
                    log::debug!("first attempt answered by the server; TCP attempt only if it fails");
                    let _ = go_rx.await;
                }
            }
            Self::_start_inner(
                peer,
                key,
                token,
                conn_type,
                interface,
                (None, None),
                None,
                None,
                rendezvous_server,
                servers,
                contained,
            )
            .await
        }
        .boxed();
        let res = match select(fut.boxed(), second).await {
            Either::Left((Ok(conn), _)) => Ok(conn),
            Either::Left((Err(e), second)) => {
                if is_final_connect_error(&e.to_string()) {
                    return Err(e);
                }
                log::info!("first attempt failed ({e}), trying TCP now");
                drop(go_tx);
                second.await
            }
            Either::Right((Ok(conn), _)) => Ok(conn),
            Either::Right((Err(_), first)) => first.await,
        };
        res
    }

    /// One attempt through the ID server: asks for the peer, sends a fresh account proof with
    /// each try, and connects by punching or relay. `progress_tx` fires when the server has
    /// answered, so that the second attempt no longer starts on its timer.
    ///
    /// 经 ID 服务器的一次尝试：查询对端，每次重试都带新的账号证明，再打洞或走中继。服务器一答复
    /// 就触发 `progress_tx`，第二次尝试便不再按定时启动。
    async fn _start_inner(
        peer: String,
        key: String,
        // Shadowed to empty immediately below -- see the comment there. Kept in the
        // signature so the two call sites and the upstream diff stay recognisable.
        _pro_token: String,
        conn_type: ConnType,
        interface: impl Interface,
        mut udp: (Option<Arc<UdpSocket>>, Option<Arc<Mutex<u16>>>),
        stop_udp_tx: Option<oneshot::Sender<()>>,
        mut progress_tx: Option<oneshot::Sender<()>>,
        mut rendezvous_server: String,
        servers: Vec<String>,
        contained: bool,
    ) -> ResultType<(
        (
            Stream,
            bool,
            Option<Vec<u8>>,
            Option<KcpStream>,
            &'static str,
            Option<SocketAddr>,
        ),
        (i32, String),
        bool,
    )> {
        let mut start = Instant::now();
        // QRDesk S6b (doc 17 §3.3): with backup ID servers the primary gets
        // QRD_PRIMARY_TIMEOUT, then each backup the same, then the primary
        // once more with the full timeout (a slow but working primary still
        // wins over a backup this device cannot reach, e.g. IPv6 only).
        let first_timeout = if servers.is_empty() {
            CONNECT_TIMEOUT
        } else {
            QRD_PRIMARY_TIMEOUT
        };
        let mut socket = connect_tcp(&*rendezvous_server, first_timeout).await;
        debug_assert!(!servers.contains(&rendezvous_server));
        let rtt = start.elapsed();
        log::debug!("TCP connection establishment time used: {:?}", rtt);
        if socket.is_err() && !servers.is_empty() {
            log::info!("try the other servers: {:?}", servers);
            let primary = rendezvous_server.clone();
            for server in servers {
                let server = check_port(server, RENDEZVOUS_PORT);
                socket = connect_tcp(&*server, QRD_PRIMARY_TIMEOUT).await;
                if socket.is_ok() {
                    log::info!("ID server {primary} unreachable, using the backup {server}");
                    rendezvous_server = server;
                    break;
                }
            }
            if socket.is_err() {
                socket = connect_tcp(&*primary, CONNECT_TIMEOUT).await;
            }
            crate::refresh_rendezvous_server();
        } else if !contained {
            crate::refresh_rendezvous_server();
        }
        log::info!("rendezvous server: {}", rendezvous_server);
        let mut socket = match socket {
            Ok(socket) => socket,
            // Straight to the server, a failure says that it cannot be reached. Through a proxy
            // or as a WebSocket there is more that can go wrong: those keep their own words.
            Err(e) if Config::get_socks().is_none() && !use_ws() => {
                log::error!("{rendezvous_server}: {e}");
                return Err(qrd_no_server(e));
            }
            Err(e) => return Err(e),
        };
        let my_addr = socket.local_addr();
        let mut signed_id_pk = Vec::new();
        let mut relay_server = "".to_owned();
        let mut peer_addr = Config::get_any_listen_addr(true);
        let mut peer_nat_type = NatType::UNKNOWN_NAT;
        let my_nat_type = crate::get_nat_type(100).await;
        let mut is_local = false;
        let mut feedback = 0;
        // legacy 1.9: private-address candidates (direct LAN / VPN paths).
        let mut candidates: Vec<SocketAddr> = Vec::new();
        let mut candidate_secret: Vec<u8> = Vec::new();
        use hbb_common::protobuf::Enum;
        let relay_only = interface.qrd_relay_only();
        let no_punch = relay_only || interface.is_force_relay();
        let nat_type = if no_punch {
            NatType::SYMMETRIC
        } else {
            NatType::from_i32(my_nat_type).unwrap_or(NatType::UNKNOWN_NAT)
        };

        // LOCAL FORK: the rendezvous server never sees this token.
        //
        // `token` is the RustDesk Server **Pro** access token. Upstream sends it on
        // PunchHoleRequest / RequestRelay and, because it is a credential, first asks
        // the server for a `KeyExchange` to encrypt the control channel.
        //
        // The open-source server does not implement `KeyExchange` at all, and it never
        // reads `PunchHoleRequest.token` either -- `handle_punch_hole_request` looks at
        // `licence_key` and `id`, nothing else. So the token has no recipient here,
        // while its mere presence made every connection stall for the full read timeout
        // and fail with "Failed to secure tcp: deadline has elapsed".
        //
        // This fork stores the address-book login under the same `access_token` key
        // (that is upstream's key, used all over the Dart side), so signing in to the
        // address book used to break remote control. Our own account plumbing travels
        // in the `account_token` fields added to RegisterPk / ListPeersRequest and is
        // unaffected by this.
        let token = String::new();
        let switch_code = interface.get_switch_code();
        if !key.is_empty() && !switch_code.is_empty() {
            secure_tcp(&mut socket, &key)
                .await
                .map_err(|e| anyhow!("Failed to secure tcp: {}", e))?;
        } else if let Some(udp) = udp.1.as_ref() {
            let tm = Instant::now();
            loop {
                let port = *udp.lock().unwrap();
                if port > 0 {
                    break;
                }
                // await for 0.5 RTT
                if tm.elapsed() > rtt / 2 {
                    break;
                }
                hbb_common::sleep(0.001).await;
            }
        }
        // Stop UDP NAT test task if still running
        stop_udp_tx.map(|tx| tx.send(()));
        let mut msg_out = RendezvousMessage::new();
        // "Always relay" means no IPv6 punch either.
        let mut ipv6 = if crate::get_ipv6_punch_enabled() && !no_punch {
            if let Some((socket, addr)) = crate::get_ipv6_socket().await {
                (Some(socket), Some(addr))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        // b28: IPv6 P2P outcome in the release log (it was debug-only, so a
        // relayed session never said why IPv6 was not used).
        match ipv6.1.as_ref() {
            Some(a) => log::debug!("IPv6: offering {}", AddrMangle::decode(a)),
            None => log::info!(
                "IPv6: not offered ({})",
                if !crate::get_ipv6_punch_enabled() {
                    "option off"
                } else if relay_only {
                    "always relay"
                } else if no_punch {
                    "WebSocket or proxy"
                } else {
                    "no global IPv6 address"
                }
            ),
        }
        let udp_nat_port = udp.1.map(|x| *x.lock().unwrap()).unwrap_or(0);
        let punch_type = if udp_nat_port > 0 { "UDP" } else { "TCP" };
        // Doc 60: a UDP punch depends on how our NAT treats UDP, not TCP.
        let (my_nat_type, nat_type) = if udp_nat_port > 0 && !no_punch {
            let t = crate::qrd_nat::for_udp(my_nat_type);
            (t, NatType::from_i32(t).unwrap_or(nat_type))
        } else {
            (my_nat_type, nat_type)
        };
        msg_out.set_punch_hole_request(PunchHoleRequest {
            id: peer.to_owned(),
            token: token.to_owned(),
            nat_type: nat_type.into(),
            licence_key: key.to_owned(),
            conn_type: conn_type.into(),
            version: crate::VERSION.to_owned(),
            udp_port: udp_nat_port as _,
            // Not for a WebSocket or a proxy: the symmetric NAT type leads to a relay as well, and
            // the device then still offers its local addresses.
            // 使用 WebSocket 或代理时不置位：对称型 NAT 同样会走中继，而且被控端仍会给出内网地址。
            force_relay: relay_only,
            socket_addr_v6: ipv6.1.unwrap_or_default(),
            switch_code,
            // LOCAL FORK: from this the server tells whether the requester and the target are
            // bound to the same account; if so it sets same_account on the PunchHole it
            // forwards, and the target may skip the password. Not the same thing as `token`
            // above: that one is the Pro access token, which the open-source server never reads
            // and whose presence only triggers a KeyExchange handshake it cannot do.
            // 服务端用它判断请求方与目标是否绑定同一账号，是则在转发给被控端的 PunchHole 上置
            // same_account，被控端可以免密。注意这和上面的 `token` 不是一回事：那个是 Pro 的
            // access token，开源服务端根本不读，带上它反而会触发做不到的 KeyExchange 握手。
            // Filled per attempt below.
            account_token: String::new(),
            // b45 (doc 17 §2.4): our relay round trips; the server picks by both ends.
            #[cfg(not(target_os = "ios"))]
            qrd_relay_rtt: crate::qrd_relay_probe::punch_field(),
            ..Default::default()
        });
        for i in 1..=3 {
            // Rendezvous proof: a proof is single-use, so each attempt gets its own.
            if let Some(rendezvous_message::Union::PunchHoleRequest(ph)) = msg_out.union.as_mut() {
                ph.account_token = crate::hbbs_http::qrd_auth::rdv_credential(&peer);
            }
            log::info!(
                "#{} {} punch attempt with {}, id: {}",
                i,
                punch_type,
                my_addr,
                peer
            );
            socket.send(&msg_out).await?;
            // below timeout should not bigger than hbbs's connection timeout.
            if let Some(msg_in) = crate::get_next_nonkeyexchange_msg(
                &mut socket,
                Some(PUNCH_WAIT_MS[(i - 1) as usize]),
            )
            .await
            {
                interface
                    .get_lch()
                    .write()
                    .unwrap()
                    .qrd_ttff
                    .mark_rdv(i as u32);
                if let Some(tx) = progress_tx.take() {
                    let _ = tx.send(());
                }
                match msg_in.union {
                    Some(rendezvous_message::Union::PunchHoleResponse(ph)) => {
                        if ph.socket_addr.is_empty() {
                            if !ph.other_failure.is_empty() {
                                bail!(ph.other_failure);
                            }
                            match ph.failure.enum_value() {
                                Ok(punch_hole_response::Failure::ID_NOT_EXIST) => {
                                    bail!("ID does not exist");
                                }
                                Ok(punch_hole_response::Failure::OFFLINE) => {
                                    bail!("Remote desktop is offline");
                                }
                                Ok(punch_hole_response::Failure::LICENSE_MISMATCH) => {
                                    bail!("Key mismatch");
                                }
                                Ok(punch_hole_response::Failure::LICENSE_OVERUSE) => {
                                    bail!("Key overuse");
                                }
                                _ => bail!("other punch hole failure"),
                            }
                        } else {
                            peer_nat_type = ph.nat_type();
                            is_local = ph.is_local();
                            // legacy 1.9: private addresses the peer
                            // is also listening on (server-filtered, re-checked).
                            candidates = crate::qrd_candidates::from_response(
                                &ph.qrd_candidates,
                                &ph.qrd_candidate_secret,
                            );
                            candidate_secret = ph.qrd_candidate_secret.to_vec();
                            signed_id_pk = ph.pk.into();
                            relay_server = ph.relay_server;
                            #[cfg(not(target_os = "ios"))]
                            crate::qrd_relay_probe::set_alts(&peer, ph.qrd_relay_alts.to_vec());
                            peer_addr = AddrMangle::decode(&ph.socket_addr);
                            feedback = ph.feedback;
                            let s = udp.0.take();
                            if ph.is_udp && s.is_some() {
                                if let Some(s) = s {
                                    allow_err!(s.connect(peer_addr).await);
                                    udp.0 = Some(s);
                                }
                            }
                            let s = ipv6.0.take();
                            if !ph.socket_addr_v6.is_empty() && s.is_some() {
                                let addr = AddrMangle::decode(&ph.socket_addr_v6);
                                if addr.port() > 0 {
                                    if let Some(s) = s {
                                        log::debug!("IPv6: peer answered with {}", addr);
                                        allow_err!(s.connect(addr).await);
                                        ipv6.0 = Some(s);
                                    }
                                }
                            } else if s.is_some() {
                                log::info!("IPv6: peer answered without an IPv6 address");
                            }
                            // Peer addresses stay out of info lines (release default).
                            log::info!("{} hole punched for {}", punch_type, peer);
                            log::debug!("{} hole punched: {} = {}", punch_type, peer, peer_addr);
                            break;
                        }
                    }
                    Some(rendezvous_message::Union::RelayResponse(rr)) => {
                        log::info!(
                            "relay requested from peer, time used: {:?}, relay_server: {}",
                            start.elapsed(),
                            rr.relay_server
                        );
                        start = Instant::now();
                        let mut connect_futures = Vec::new();
                        // b28: IPv6 races the relay as a preferred path (like a
                        // private candidate): a relay that finishes first waits
                        // IPV6_GRACE_MS for it. Upstream let whichever finished
                        // first win, and the relay usually did.
                        let mut v6_future = None;
                        if let Some(s) = ipv6.0 {
                            let addr = AddrMangle::decode(&rr.socket_addr_v6);
                            if addr.port() > 0 {
                                log::debug!("IPv6: peer answered with {} (relay offered)", addr);
                                if s.connect(addr).await.is_ok() {
                                    v6_future = Some(
                                        with_addr(
                                            udp_nat_connect(s, "IPv6", CONNECT_TIMEOUT),
                                            Some(addr),
                                        )
                                        .boxed(),
                                    );
                                }
                            } else {
                                log::info!(
                                    "IPv6: peer answered without an IPv6 address (relay offered)"
                                );
                            }
                        }
                        signed_id_pk = rr.pk().into();
                        // legacy 1.9: a private path, if the peer
                        // offered one, races the relay. "Always relay": devices up to b81 offer
                        // one all the same, and it must not even be tried.
                        // “始终走中继”时，b81 及以前的被控端照样会给出内网地址，这里连尝试都不可以。
                        let rr_candidates = if relay_only {
                            Vec::new()
                        } else {
                            crate::qrd_candidates::from_response(
                                &rr.qrd_candidates,
                                &rr.qrd_candidate_secret,
                            )
                        };
                        if !rr_candidates.is_empty() {
                            log::debug!(
                                "relay offered with {} private candidate(s): {:?}",
                                rr_candidates.len(),
                                rr_candidates
                            );
                        }
                        let mut candidate_futures = Vec::new();
                        let has_v6 = v6_future.is_some();
                        if let Some(f) = v6_future {
                            candidate_futures.push(f);
                        }
                        for c in rr_candidates {
                            let secret = rr.qrd_candidate_secret.to_vec();
                            candidate_futures.push(
                                with_addr(crate::qrd_candidates::connect_best(c, secret), Some(c))
                                    .boxed(),
                            );
                        }
                        let fut = Self::create_relay(
                            &peer,
                            rr.uuid,
                            rr.relay_server,
                            &key,
                            conn_type,
                            my_addr.is_ipv4(),
                        );
                        connect_futures.push(
                            async move {
                                let (conn, kcp, typ) = fut.await?;
                                Ok((conn, kcp, if use_ws() { "WebSocket" } else { typ }, None))
                            }
                            .boxed(),
                        );
                        // Run all connection attempts concurrently; a private
                        // candidate is preferred over the relay (legacy 1.9).
                        let (conn, kcp, typ, first_addr) = match crate::qrd_candidates::choose_path(
                            candidate_futures,
                            connect_futures,
                            std::time::Duration::from_millis(if has_v6 {
                                IPV6_GRACE_MS
                            } else {
                                crate::qrd_candidates::PREFER_GRACE_MS
                            }),
                            &peer,
                        )
                        .await
                        {
                            Ok(conn) => (Ok(conn.0), conn.1, conn.2, conn.3),
                            Err(e) => (Err(e), None, "", None),
                        };
                        let mut conn = conn?;
                        feedback = rr.feedback;
                        log::info!("{:?} used to establish {typ} connection", start.elapsed());
                        let pk =
                            Self::secure_connection(&peer, signed_id_pk, &key, &mut conn).await?;
                        return Ok((
                            (
                                conn,
                                typ == "IPv6" || typ == "LAN" || typ == "LAN-UDP",
                                pk,
                                kcp,
                                typ,
                                first_addr,
                            ),
                            (feedback, rendezvous_server),
                            false,
                        ));
                    }
                    _ => {
                        log::error!("Unexpected protobuf msg received: {:?}", msg_in);
                    }
                }
            }
        }
        drop(socket);
        if peer_addr.port() == 0 {
            bail!(QRD_NO_SERVER);
        }
        let time_used = start.elapsed().as_millis() as u64;
        log::info!(
            "{} ms used to {} punch hole, relay_server: {}, {}",
            time_used,
            punch_type,
            relay_server,
            if is_local {
                "is_local: true".to_owned()
            } else {
                format!("nat_type: {:?}", peer_nat_type)
            }
        );
        Ok((
            Self::connect(
                my_addr,
                peer_addr,
                &peer,
                signed_id_pk,
                &relay_server,
                &rendezvous_server,
                time_used,
                peer_nat_type,
                my_nat_type,
                is_local,
                &key,
                &token,
                conn_type,
                interface,
                udp.0,
                ipv6.0,
                punch_type,
                candidates,
                candidate_secret,
            )
            .await?,
            (feedback, rendezvous_server),
            true,
        ))
    }

    /// Connect to the peer. With [`Interface::is_force_relay`] only the relay is used, and nothing
    /// is sent to the peer's own addresses.
    ///
    /// 连接对端。[`Interface::is_force_relay`] 为真时只用中继，不向对端自己的任何地址发包。
    async fn connect(
        local_addr: SocketAddr,
        peer: SocketAddr,
        peer_id: &str,
        signed_id_pk: Vec<u8>,
        relay_server: &str,
        rendezvous_server: &str,
        punch_time_used: u64,
        peer_nat_type: NatType,
        my_nat_type: i32,
        is_local: bool,
        key: &str,
        token: &str,
        conn_type: ConnType,
        interface: impl Interface,
        udp_socket_nat: Option<Arc<UdpSocket>>,
        udp_socket_v6: Option<Arc<UdpSocket>>,
        punch_type: &str,
        candidates: Vec<SocketAddr>,
        candidate_secret: Vec<u8>,
    ) -> ResultType<(
        Stream,
        bool,
        Option<Vec<u8>>,
        Option<KcpStream>,
        &'static str,
        Option<SocketAddr>,
    )> {
        let no_punch = interface.is_force_relay();
        let direct_failures = interface.get_lch().read().unwrap().direct_failures;
        let mut connect_timeout = 0;
        const MIN: u64 = 1000;
        if is_local {
            // QRD: a real LAN answers in milliseconds; when the server
            // misjudges "same LAN" (same public exit), fail over to the relay
            // sooner. Unreachable addresses are then skipped for 30 min.
            connect_timeout = LAN_DIRECT_TIMEOUT_MS;
        } else if peer_nat_type == NatType::SYMMETRIC {
            connect_timeout = MIN;
        } else {
            if relay_server.is_empty() {
                connect_timeout = CONNECT_TIMEOUT;
            } else {
                if peer_nat_type == NatType::ASYMMETRIC {
                    let mut my_nat_type = my_nat_type;
                    if my_nat_type == NatType::UNKNOWN_NAT as i32 {
                        my_nat_type = crate::get_nat_type(100).await;
                    }
                    if my_nat_type == NatType::ASYMMETRIC as i32 {
                        connect_timeout = CONNECT_TIMEOUT;
                        if direct_failures > 0 {
                            connect_timeout = punch_time_used * 6;
                        }
                    } else if my_nat_type == NatType::SYMMETRIC as i32 {
                        connect_timeout = MIN;
                    }
                }
                if connect_timeout == 0 {
                    let n = if direct_failures > 0 { 3 } else { 6 };
                    connect_timeout = punch_time_used * (n as u64);
                }
            }
            if connect_timeout < MIN {
                connect_timeout = MIN;
            }
        }
        log::info!("connect timeout: {} ms", connect_timeout);
        log::debug!("peer address: {}", peer);
        let start = std::time::Instant::now();
        // QRD: a LAN address that could not be reached recently is not
        // tried again; go to the relay straight away.
        // 最近连不上的局域网地址不再尝试，直接走中继。
        let lan_key = crate::qrd_candidates::lan_direct_key(peer_id, &peer);
        let skip_lan = is_local
            && !relay_server.is_empty()
            && !no_punch
            && match crate::qrd_candidates::lan_direct_failed_at(&lan_key, start) {
                Some(ago) => {
                    log::debug!(
                        "path: skipping the LAN address {} (unreachable {} s ago), relay",
                        peer.ip(),
                        ago.as_secs()
                    );
                    true
                }
                None => false,
            };

        let mut connect_futures = Vec::new();
        let fut = connect_tcp_local(peer, Some(local_addr), connect_timeout);
        connect_futures.push(
            async move {
                let conn = fut.await?;
                Ok((conn, None, "TCP", Some(peer)))
            }
            .boxed(),
        );
        // QRDesk 1.0 b32: on a multi-homed machine the address that reaches
        // the rendezvous server (the default route) may not reach the peer's
        // LAN address, while another interface does: a machine with a second
        // interface on the peer's subnet failed every LAN attempt bound to the
        // default interface and went through the relay. An unbound attempt
        // lets the OS pick the interface by route.
        if is_local && !local_addr.ip().is_unspecified() {
            let fut = connect_tcp_local(peer, None, connect_timeout);
            connect_futures.push(
                async move {
                    let conn = fut.await?;
                    Ok((conn, None, "TCP", Some(peer)))
                }
                .boxed(),
            );
        }
        if let Some(udp_socket_nat) = udp_socket_nat {
            let a = udp_socket_nat.peer_addr().ok();
            connect_futures.push(
                with_addr(udp_nat_connect(udp_socket_nat, "UDP", connect_timeout), a).boxed(),
            );
        }
        if let Some(udp_socket_v6) = udp_socket_v6 {
            let a = udp_socket_v6.peer_addr().ok();
            connect_futures.push(
                with_addr(udp_nat_connect(udp_socket_v6, "IPv6", connect_timeout), a).boxed(),
            );
        }
        // legacy 1.9: the peer's private addresses race the rest;
        // over a VPN or between exits of one network the first to answer is
        // usually one of these (no relay, no public detour).
        if !candidates.is_empty() {
            log::debug!(
                "trying {} private candidate(s): {:?}",
                candidates.len(),
                candidates
            );
        }
        for c in candidates {
            let secret = candidate_secret.clone();
            connect_futures
                .push(with_addr(crate::qrd_candidates::connect_best(c, secret), Some(c)).boxed());
        }
        // Run all connection attempts concurrently, return the first successful one.
        // None of them has begun yet: a future does nothing before it is polled.
        // 以上尝试都还没有开始：future 不被轮询就什么也不做。
        let (mut conn, mut kcp, mut typ, mut first_addr) = if no_punch {
            drop(connect_futures);
            log::info!("path: relay only");
            (Err(anyhow!("relay only")), None, "", None)
        } else if skip_lan {
            (
                Err(anyhow!("LAN address unreachable recently")),
                None,
                "",
                None,
            )
        } else {
            match select_ok(connect_futures).await {
                Ok(conn) => (Ok(conn.0 .0), conn.0 .1, conn.0 .2, conn.0 .3),
                Err(e) => (Err(e), None, "", None),
            }
        };
        if is_local && !skip_lan && !no_punch {
            crate::qrd_candidates::remember_lan_direct(&lan_key, conn.is_ok());
        }

        let mut direct = !conn.is_err();
        // The peer's first frame, when the relay fallback below already read
        // it to see that the relay paired us.
        let mut first_frame = None;
        if conn.is_err() {
            if !relay_server.is_empty() {
                let switch_code = interface.get_switch_code();
                // b45 (doc 17 §2.5): when the relay itself cannot be reached,
                // the fallbacks the server sent with the punch answer, in order.
                #[cfg(not(target_os = "ios"))]
                let alts = crate::qrd_relay_probe::take_alts(peer_id);
                #[cfg(target_os = "ios")]
                let alts: Vec<String> = Vec::new();
                let mut tries = std::iter::once(relay_server.to_owned())
                    .chain(alts)
                    .peekable();
                let mut res = Err(anyhow!("no relay"));
                // b50: the relay given up on last, reported with the next
                // request (server alarm 2016).
                let mut failed_relay = String::new();
                while let Some(rs) = tries.next() {
                    res = Self::request_relay(
                        peer_id,
                        rs.clone(),
                        rendezvous_server,
                        !signed_id_pk.is_empty(),
                        key,
                        token,
                        conn_type,
                        &switch_code,
                        &failed_relay,
                    )
                    .await;
                    let more = tries.peek().is_some();
                    match res {
                        Err(ref e) if more && e.to_string().starts_with(RELAY_UNREACHABLE) => {
                            log::warn!("relay {rs} failed ({e}), trying the next one");
                            failed_relay = rs;
                        }
                        // b50 (doc 17 §2.5): with a secure handshake the peer
                        // speaks first, so its first frame shows the relay
                        // paired us. None within 30 s: try the next relay.
                        Ok((mut c, k, t)) if more && !signed_id_pk.is_empty() => {
                            let why = match timeout(RELAY_PAIR_TIMEOUT_MS, c.next()).await {
                                Ok(Some(Ok(bytes))) => {
                                    first_frame = Some(bytes);
                                    res = Ok((c, k, t));
                                    break;
                                }
                                Err(_) => "no pairing within 30 s".to_owned(),
                                Ok(None) => "closed before pairing".to_owned(),
                                Ok(Some(Err(e))) => format!("read error before pairing: {e}"),
                            };
                            log::warn!("relay {rs}: {why}, trying the next one");
                            res = Err(anyhow!("{RELAY_UNREACHABLE}: {why}"));
                            failed_relay = rs;
                        }
                        _ => break,
                    }
                }
                match res {
                    Ok((c, k, t)) => {
                        conn = Ok(c);
                        kcp = k;
                        typ = t;
                        first_addr = None;
                    }
                    Err(e) => {
                        // this direct is mainly used by on_establish_connection_error, so we update it here before bail
                        interface.update_direct(Some(false));
                        bail!("Failed to connect via relay server: {}", e);
                    }
                }
                direct = false;
            } else if no_punch {
                interface.update_direct(Some(false));
                bail!("Failed to connect via relay server: no relay server");
            } else {
                bail!("Failed to make direct connection to remote desktop");
            }
        }
        let mut conn = conn?;
        log::info!(
            "{:?} used to establish {typ} connection with {} punch",
            start.elapsed(),
            punch_type
        );
        let res =
            Self::secure_connection_with(peer_id, signed_id_pk, key, &mut conn, first_frame).await;
        let pk: Option<Vec<u8>> = match res {
            Ok(pk) => pk,
            Err(e) => {
                // this direct is mainly used by on_establish_connection_error, so we update it here before bail
                interface.update_direct(Some(direct));
                bail!(e);
            }
        };
        log::debug!("{} punch secure_connection ok", punch_type);
        Ok((conn, direct, pk, kcp, typ, first_addr))
    }

    /// Establish secure connection with the server.
    async fn secure_connection(
        peer_id: &str,
        signed_id_pk: Vec<u8>,
        key: &str,
        conn: &mut Stream,
    ) -> ResultType<Option<Vec<u8>>> {
        Self::secure_connection_with(peer_id, signed_id_pk, key, conn, None).await
    }

    /// [`Self::secure_connection`]; `first`: the peer's first frame, if the
    /// caller has already read it from `conn`.
    ///
    /// The controller's half of the handshake. Returns the peer's key as signed by the ID
    /// server, or `None` without a valid one. Success does *not* mean encrypted: a peer that
    /// signs with another key, or an answer that makes no sense, leaves the stream in plaintext
    /// (upstream behaviour). The caller must look at `Stream::is_secured` and ask the user, see
    /// [`confirm_insecure_connection`].
    ///
    /// 握手的控制端一半。返回由 ID 服务器签名的对端公钥，没有有效签名则为 `None`。返回成功**不
    /// 等于**已加密：对端用别的密钥签名，或应答不合规时，连接保持明文（上游行为）。调用者必须查
    /// 看 `Stream::is_secured` 并询问用户，见 [`confirm_insecure_connection`]。
    async fn secure_connection_with(
        peer_id: &str,
        signed_id_pk: Vec<u8>,
        key: &str,
        conn: &mut Stream,
        first: Option<bytes::BytesMut>,
    ) -> ResultType<Option<Vec<u8>>> {
        let rs_pk = get_rs_pk(if key.is_empty() {
            config::RS_PUB_KEY
        } else {
            key
        });
        let mut sign_pk = None;
        let mut option_pk = None;
        if !signed_id_pk.is_empty() {
            if let Some(rs_pk) = rs_pk {
                if let Ok((id, pk)) = decode_id_pk(&signed_id_pk, &rs_pk) {
                    if id == peer_id {
                        crate::qrd_lan::note_server_key(&id, &pk);
                        sign_pk = Some(sign::PublicKey(pk));
                        option_pk = Some(pk.to_vec());
                    }
                }
            }
            if sign_pk.is_none() {
                log::error!("Handshake failed: invalid public key from rendezvous server");
            }
        }
        let sign_pk = match sign_pk {
            Some(v) => v,
            None => {
                // send an empty message out in case server is setting up secure and waiting for first message
                conn.send(&Message::new()).await?;
                return Ok(option_pk);
            }
        };
        let first = match first {
            Some(bytes) => Some(Ok(bytes)),
            None => timeout(READ_TIMEOUT, conn.next()).await?,
        };
        match first {
            Some(res) => {
                let bytes = res?;
                if let Ok(msg_in) = Message::parse_from_bytes(&bytes) {
                    if let Some(message::Union::SignedId(si)) = msg_in.union {
                        if let Ok((id, their_pk_b, offered)) =
                            crate::common::decode_id_pk_enc(&si.id, &sign_pk)
                        {
                            if id == peer_id {
                                let (answer, enc) =
                                    crate::common::qrd_session_key(&si.id, their_pk_b, offered)?;
                                let mut msg_out = Message::new();
                                msg_out.set_public_key(answer);
                                timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
                                conn.set_encrypt(enc);
                            } else {
                                log::error!("Handshake failed: sign failure");
                                conn.send(&Message::new()).await?;
                            }
                        } else {
                            // fall back to non-secure connection in case pk mismatch
                            log::info!("pk mismatch, fall back to non-secure");
                            let mut msg_out = Message::new();
                            msg_out.set_public_key(PublicKey::new());
                            conn.send(&msg_out).await?;
                        }
                    } else {
                        log::error!("Handshake failed: invalid message type");
                        conn.send(&Message::new()).await?;
                    }
                } else {
                    log::error!("Handshake failed: invalid message format");
                    conn.send(&Message::new()).await?;
                }
            }
            None => {
                bail!("Reset by the peer");
            }
        }
        Ok(option_pk)
    }

    /// Request a relay connection to the server. An error starting with
    /// [`RELAY_UNREACHABLE`] means the relay itself could not be reached.
    async fn request_relay(
        peer: &str,
        relay_server: String,
        rendezvous_server: &str,
        secure: bool,
        key: &str,
        token: &str,
        conn_type: ConnType,
        switch_code: &str,
        failed_relay: &str,
    ) -> ResultType<(Stream, Option<KcpStream>, &'static str)> {
        let mut succeed = false;
        let mut uuid = "".to_owned();
        let mut ipv4 = true;

        for i in 1..=3 {
            // use different socket due to current hbbs implementation requiring different nat address for each attempt
            let mut socket = connect_tcp(rendezvous_server, CONNECT_TIMEOUT)
                .await
                .with_context(|| "Failed to connect to rendezvous server")?;

            if !key.is_empty() && (!token.is_empty() || !switch_code.is_empty()) {
                secure_tcp(&mut socket, key).await?;
            }

            ipv4 = socket.local_addr().is_ipv4();
            let mut msg_out = RendezvousMessage::new();
            uuid = Uuid::new_v4().to_string();
            log::info!(
                "#{} request relay attempt, id: {}, uuid: {}, relay_server: {}, secure: {}",
                i,
                peer,
                uuid,
                relay_server,
                secure,
            );
            msg_out.set_request_relay(RequestRelay {
                id: peer.to_owned(),
                token: token.to_owned(),
                uuid: uuid.clone(),
                relay_server: relay_server.clone(),
                secure,
                switch_code: switch_code.to_owned(),
                // As above: the same-account decision must also hold when punching failed and
                // the relay is used.
                // 见上：打洞失败改走中继时，同账号判定同样要成立。
                account_token: crate::hbbs_http::qrd_auth::rdv_credential(peer),
                // Doc 29 (29c): from b48 the key goes with this request too,
                // so the server can later refuse ones without it.
                licence_key: key.to_owned(),
                // b50 (doc 17 §2.5): the relay that just failed, for the
                // server's alarm; servers before b50 ignore it.
                qrd_failed_relay: failed_relay.to_owned(),
                ..Default::default()
            });
            socket.send(&msg_out).await?;

            if let Some(msg_in) =
                crate::get_next_nonkeyexchange_msg(&mut socket, Some(CONNECT_TIMEOUT)).await
            {
                if let Some(rendezvous_message::Union::RelayResponse(rs)) = msg_in.union {
                    if !rs.refuse_reason.is_empty() {
                        bail!(rs.refuse_reason);
                    }
                    succeed = true;
                    break;
                }
            }
        }
        if !succeed {
            bail!("Timeout");
        }
        Self::create_relay(peer, uuid, relay_server, key, conn_type, ipv4)
            .await
            .map_err(|e| anyhow!("{RELAY_UNREACHABLE}: {e}"))
    }

    /// Create a relay connection to the server.
    async fn create_relay(
        peer: &str,
        uuid: String,
        relay_server: String,
        key: &str,
        conn_type: ConnType,
        ipv4: bool,
    ) -> ResultType<(Stream, Option<KcpStream>, &'static str)> {
        let target = ipv4_to_ipv6(check_port(relay_server, RELAY_PORT), ipv4);
        let tcp_target = target.clone();
        // legacy 1.9: KCP to the relay if it answers over UDP; nothing is
        // sent until the transport is chosen.
        let (mut conn, kcp, typ) = crate::qrd_relay::connect_best(&target, async move {
            connect_tcp(tcp_target, CONNECT_TIMEOUT)
                .await
                .with_context(|| "Failed to connect to relay server")
        })
        .await?;
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_request_relay(RequestRelay {
            licence_key: key.to_owned(),
            id: peer.to_owned(),
            uuid,
            conn_type: conn_type.into(),
            ..Default::default()
        });
        conn.send(&msg_out).await?;
        Ok((conn, kcp, typ))
    }

    #[inline]
    #[cfg(feature = "flutter")]
    #[cfg(not(target_os = "ios"))]
    pub fn set_is_text_clipboard_required(b: bool) {
        CLIPBOARD_STATE.lock().unwrap().is_text_required = b;
    }

    #[inline]
    #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
    pub fn set_is_file_clipboard_required(b: bool) {
        CLIPBOARD_STATE.lock().unwrap().is_file_required = b;
    }

    #[cfg(not(target_os = "ios"))]
    fn try_stop_clipboard() {
        // Disconnected Flutter sessions may keep UI handlers alive, so only connected sessions
        // should block clipboard cleanup.
        #[cfg(feature = "flutter")]
        if crate::flutter::sessions::has_connected_sessions_running(ConnType::DEFAULT_CONN) {
            return;
        }
        #[cfg(target_os = "android")]
        {
            CLIPBOARD_STATE.lock().unwrap().running = false;
        }
        // In this order, see `subscribe_if`; and the lock is held for none of the rest, as the
        // switches in the window need it too.
        #[cfg(not(target_os = "android"))]
        {
            let round = {
                let mut state = CLIPBOARD_STATE.lock().unwrap();
                std::mem::take(&mut state.running).then_some(state.round)
            };
            if let Some(round) = round {
                clipboard_listener::unsubscribe(&Self::clipboard_name(round));
            }
        }
        #[cfg(all(feature = "unix-file-copy-paste", target_os = "linux"))]
        if let Err(e) = crate::clipboard::try_empty_clipboard_files_sync(
            crate::clipboard::ClipboardSide::Client,
            0,
        ) {
            log::error!("Failed to empty client clipboard files: {}", e);
        }
        #[cfg(all(feature = "unix-file-copy-paste", target_os = "linux"))]
        clipboard::platform::unix::fuse::uninit_fuse_context(true);
    }

    // `try_start_clipboard` is called by all session when connection is established. (When handling peer info).
    // This function only create one thread with a loop, the loop is shared by all sessions.
    // After all sessions are end, the loop exists.
    //
    // If clipboard update is detected, the text will be sent to all sessions by `send_clipboard_msg`.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn try_start_clipboard(
        _client_clip_ctx: Option<ClientClipboardContext>,
    ) -> Option<UnboundedReceiver<()>> {
        let round = {
            let mut state = CLIPBOARD_STATE.lock().unwrap();
            if state.running {
                return None;
            }
            state.running = true;
            state.round += 1;
            state.round
        };
        let (tx_started, rx_started) = unbounded_channel();
        std::thread::spawn(move || {
            log::info!("Start client clipboard loop {round}");
            let handler = ClientClipboardHandler {
                round,
                ctx: None,
                #[cfg(not(feature = "flutter"))]
                client_clip_ctx: _client_clip_ctx,
                watched: Default::default(),
                there: Default::default(),
            };
            Self::run_clipboard_loop(round, tx_started, handler);
            log::info!("Stop client clipboard loop {round}");
            let mut state = CLIPBOARD_STATE.lock().unwrap();
            if state.is_current(round) {
                state.running = false;
            }
        });
        Some(rx_started)
    }

    /// Each loop has a name of its own, so that no loop can take the place of another one or
    /// unsubscribe it.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn clipboard_name(round: u64) -> String {
        format!("{}-{round}", Self::CLIENT_CLIPBOARD_NAME)
    }

    /// Until the round is over. On Linux the listener is started again when it stops, or when it
    /// cannot be started; elsewhere that is the end.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn run_clipboard_loop(
        round: u64,
        tx_started: UnboundedSender<()>,
        mut handler: ClientClipboardHandler,
    ) {
        // The session waits for the first try, a moment.
        let mut tx_started = Some(tx_started);
        let mut retry = Retry::default();
        let mut backoff = Backoff::default();
        let mut has_failed = false;
        loop {
            let started = std::time::Instant::now();
            let subscribed = Self::subscribe_round(round);
            if let (true, Some(tx)) = (subscribed.is_ok(), tx_started.take()) {
                tx.send(()).ok();
            }
            match subscribed {
                Ok(None) => return,
                Ok(Some((rx, run))) => {
                    if std::mem::take(&mut has_failed) {
                        log::info!("Clipboard listener: works again");
                    }
                    let is_over = Self::watch_clipboard(&rx, &mut handler, &mut retry);
                    LOCAL_COPY.stop(run);
                    if is_over || cfg!(not(target_os = "linux")) {
                        clipboard_listener::unsubscribe(&Self::clipboard_name(round));
                        return;
                    }
                    if started.elapsed() > Duration::from_secs(30) {
                        backoff.reset();
                    }
                }
                Err(e) => {
                    // Once: without an X server this goes on for the whole session.
                    if !std::mem::replace(&mut has_failed, true) {
                        log::error!("Failed to subscribe clipboard listener: {}", e);
                    }
                    if cfg!(not(target_os = "linux")) {
                        return;
                    }
                }
            }
            let until = started + backoff.next();
            while std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(100));
                if !CLIPBOARD_STATE.lock().unwrap().is_current(round) {
                    return;
                }
            }
        }
    }

    /// `Ok(None)`: the round is over.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn subscribe_round(round: u64) -> ResultType<Option<(mpsc::Receiver<Notice<There>>, u64)>> {
        let (tx, rx) = mpsc::channel();
        let wake = tx.clone();
        let tell = move |result| {
            tx.send((result, Some(who_is_there()))).ok();
        };
        // Not with the lock held: this may take seconds.
        let is_wanted = || CLIPBOARD_STATE.lock().unwrap().is_current(round);
        if !clipboard_listener::subscribe_if(Self::clipboard_name(round), tell, is_wanted)? {
            return Ok(None);
        }
        // From here on input waits for this loop, and not for that of a later round.
        let state = CLIPBOARD_STATE.lock().unwrap();
        Ok(state.is_current(round).then(|| {
            // Input asks for it: the locks that the caller holds are not known here.
            let run = LOCAL_COPY.start(move |result| drop(wake.send((result, None))));
            (rx, run)
        }))
    }

    /// Returns true when it was told to stop, false when the listener stopped by itself.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn watch_clipboard(
        rx: &mpsc::Receiver<Notice<There>>,
        handler: &mut ClientClipboardHandler,
        retry: &mut Retry,
    ) -> bool {
        #[cfg(target_os = "linux")]
        handler.first_look(retry);
        #[allow(unused_mut)]
        let mut put_back = None;
        while CLIPBOARD_STATE.lock().unwrap().is_current(handler.round) {
            let result = match put_back.take() {
                Some(result) => Ok(result),
                None => rx.recv_timeout(retry.wait(
                    std::time::Instant::now(),
                    Duration::from_millis(CLIPBOARD_INTERVAL),
                )),
            };
            match result {
                #[allow(unused_mut)]
                Ok((CallbackResult::Next, mut who)) => {
                    #[cfg(target_os = "linux")]
                    {
                        put_back = crate::qrd_clip_read::next_of(rx, &mut who);
                    }
                    // Input may wait for it (doc 63 item 3).
                    if LOCAL_COPY.begin().is_some() {
                        #[cfg(target_os = "macos")]
                        let there = crate::platform::macos::clipboard_settled();
                        #[cfg(not(target_os = "macos"))]
                        let there = true;
                        // Anew: it may have changed again while it settled.
                        if let Some(reading) = LOCAL_COPY.begin() {
                            retry.reset();
                            handler.watched.changed();
                            handler.there = who.unwrap_or_else(who_is_there);
                            handler.check_clipboard(retry);
                            LOCAL_COPY.finish(reading, there);
                        }
                    }
                }
                Ok((CallbackResult::Stop, _)) => {
                    log::debug!("Clipboard listener stopped");
                    return true;
                }
                Ok((CallbackResult::StopWithError(err), there)) => {
                    log::error!("Clipboard listener stopped with error: {}", err);
                    handler.listener_stopped(there.unwrap_or_else(who_is_there));
                    return false;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if retry.is_due(std::time::Instant::now()) {
                        handler.check_clipboard(retry);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    log::error!("Clipboard listener disconnected");
                    return true;
                }
            }
        }
        true
    }

    #[cfg(target_os = "android")]
    fn try_start_clipboard(_p: Option<()>) -> Option<UnboundedReceiver<()>> {
        let mut clipboard_lock = CLIPBOARD_STATE.lock().unwrap();
        if clipboard_lock.running {
            return None;
        }
        clipboard_lock.running = true;

        log::info!("Start client clipboard loop");
        std::thread::spawn(move || {
            loop {
                if !CLIPBOARD_STATE.lock().unwrap().running {
                    break;
                }
                if !CLIPBOARD_STATE.lock().unwrap().is_text_required {
                    std::thread::sleep(Duration::from_millis(CLIPBOARD_INTERVAL));
                    continue;
                }

                if let Some(msg) = crate::clipboard::get_clipboards_msg(true) {
                    crate::flutter::send_clipboard_msg(msg, false);
                }

                std::thread::sleep(Duration::from_millis(CLIPBOARD_INTERVAL));
            }
            log::info!("Stop client clipboard loop");
            CLIPBOARD_STATE.lock().unwrap().running = false;
        });

        None
    }
}

#[cfg(not(target_os = "ios"))]
impl ClipboardState {
    fn new() -> Self {
        Self {
            #[cfg(feature = "flutter")]
            is_text_required: true,
            #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
            is_file_required: true,
            running: false,
            #[cfg(not(target_os = "android"))]
            round: 0,
        }
    }
}

/// Sessions, see `sessions::clipboard_takers`. Without Flutter a program has one session only.
#[cfg(all(
    feature = "flutter",
    not(any(target_os = "android", target_os = "ios"))
))]
type There = std::collections::HashSet<u64>;
#[cfg(all(
    not(feature = "flutter"),
    not(any(target_os = "android", target_os = "ios"))
))]
type There = ();

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn who_is_there() -> There {
    #[cfg(feature = "flutter")]
    return crate::flutter::sessions::clipboard_takers()
        .into_iter()
        .map(|(number, _)| number)
        .collect();
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct ClientClipboardHandler {
    round: u64,
    ctx: Option<crate::clipboard::ClipboardContext>,
    watched: Watched,
    /// The sessions that were connected when the listener reported the change, or when it stopped.
    /// Only they may get what was copied then: a later one had not begun.
    ///
    /// 监听报告变化时，或者停下时已连接的会话。那时复制的内容只能发给它们：后来的会话那时还没有开始。
    there: There,
    #[cfg(not(feature = "flutter"))]
    client_clip_ctx: Option<ClientClipboardContext>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl ClientClipboardHandler {
    fn is_text_required(&self) -> bool {
        #[cfg(feature = "flutter")]
        {
            CLIPBOARD_STATE.lock().unwrap().is_text_required
        }
        #[cfg(not(feature = "flutter"))]
        {
            self.client_clip_ctx
                .as_ref()
                .map(|ctx| ctx.cfg.is_text_clipboard_required())
                .unwrap_or(false)
        }
    }

    #[cfg(feature = "unix-file-copy-paste")]
    fn is_file_required(&self) -> bool {
        #[cfg(feature = "flutter")]
        {
            CLIPBOARD_STATE.lock().unwrap().is_file_required
        }
        #[cfg(not(feature = "flutter"))]
        {
            self.client_clip_ctx
                .as_ref()
                .map(|ctx| ctx.cfg.is_file_clipboard_required())
                .unwrap_or(false)
        }
    }

    /// The listener runs (again), see [`Watched`]: the retries start anew, and what was copied
    /// while nobody listened belongs to whoever was there then — only the new is offered.
    ///
    /// 监听（重新）开始运行，见 [`Watched`]：重试重新计起；没人监听期间复制的内容只归当时在场者——
    /// 只送出新的内容。
    #[cfg(target_os = "linux")]
    fn first_look(&mut self, retry: &mut Retry) {
        self.watched.started();
        retry.reset();
        if self.watched.is_catching_up() {
            // Input may paste what was copied since then.
            LOCAL_COPY.noticed();
        }
        let reading = LOCAL_COPY.begin();
        self.check_clipboard(retry);
        if let Some(reading) = reading {
            LOCAL_COPY.finish(reading, true);
        }
    }

    fn listener_stopped(&mut self, there: There) {
        // What was missed before is still missed by the same ones only.
        if !self.watched.is_catching_up() {
            self.there = there;
        }
    }

    /// True: files were copied, and they are dealt with — sent over, or known to be our own
    /// from an earlier round. False: there are none to send, or the other side wants no files.
    ///
    /// 返回真：有文件被复制且已处理——要么已发往对端，要么认出是本端先前设的。返回假：没有可发的
    /// 文件，或对端不要文件（此时调用方继续查文本剪贴板）。
    #[cfg(feature = "unix-file-copy-paste")]
    fn check_files(&mut self) -> bool {
        let urls = check_clipboard_files(&mut self.ctx, ClipboardSide::Client, false);
        let Some(urls) = urls.filter(|urls| !urls.is_empty()) else {
            return false;
        };
        #[cfg(target_os = "macos")]
        if crate::clipboard::is_file_url_set_by_rustdesk(&urls) {
            return true;
        }
        if !self.is_file_required() {
            return false;
        }
        match clipboard::platform::unix::serv_files::sync_files(&urls) {
            Ok(()) => {
                let msg = crate::clipboard_file::clip_2_msg(unix_file_clip::get_format_list());
                self.send_msg(msg, true);
            }
            Err(e) => {
                log::error!("Failed to sync clipboard files: {}", e);
            }
        }
        true
    }

    fn check_clipboard(&mut self, retry: &mut Retry) {
        if !CLIPBOARD_STATE.lock().unwrap().is_current(self.round) {
            return;
        }
        // Files that were there before, or were copied while nobody listened, are not offered.
        #[cfg(feature = "unix-file-copy-paste")]
        if self.watched.is_change() && self.check_files() {
            return;
        }

        let until = retry.until(std::time::Instant::now());
        let msg = match check_clipboard(&mut self.ctx, ClipboardSide::Client, false, until) {
            Ok(msg) => {
                retry.reset();
                if !self.watched.may_send(msg.as_ref()) {
                    if self.watched.is_catching_up() {
                        log::info!("Clipboard not sent: not known to be all new since the listener stopped");
                    }
                    self.watched.done();
                    return;
                }
                msg
            }
            Err(e) => {
                log::error!("Failed to get clipboard content. {}", e);
                // Returns while another try is coming (`failed` answered Some: the pause
                // before it). When the last try failed it answers None and the branch falls
                // through to the settling below — `failed()`/`done()` are reached, so the
                // watch never stays in CatchUp after the retries ran out (doc 90 F4 was a
                // misreading of this polarity; re-verified for doc 92 A2 before coding).
                // 还有下一次尝试时（`failed` 返回 Some：距下次的间隔）在这里返回等待；
                // 最后一次尝试失败时它返回 None，分支落入下面的收尾——`failed()`/`done()`
                // 会被调到，重试耗尽后 watch 不会停在 CatchUp（文档 90 F4 把这个极性读反了；
                // 文档 92 A2 编码前复核确认）。
                if !cfg!(target_os = "linux") || retry.failed(std::time::Instant::now()).is_some() {
                    return;
                }
                log::error!("Clipboard not sent, or only a part: it could not be read");
                let is_change = self.watched.is_change();
                self.watched.failed();
                let part = part_of(e).filter(|_| is_change);
                if let Some(part) = &part {
                    crate::clipboard::remember_clipboards(part);
                }
                part
            }
        };
        self.watched.done();
        let msg = msg.filter(|_| self.is_text_required());
        if cfg!(target_os = "linux") {
            match &msg {
                Some(msg) => log::info!("Clipboard sent: {}", describe(msg)),
                None => log::info!("Clipboard not sent: empty, not copied here or off"),
            }
        }
        let Some(msg) = msg else {
            return;
        };
        self.send_msg(msg, false);
    }

    #[inline]
    #[cfg(feature = "flutter")]
    fn send_msg(&self, msg: Message, _is_file: bool) {
        crate::flutter::send_clipboard_msg_to_takers(msg, _is_file, &self.there);
    }

    #[cfg(not(feature = "flutter"))]
    fn send_msg(&self, msg: Message, _is_file: bool) {
        if let Some(ctx) = &self.client_clip_ctx {
            #[cfg(feature = "unix-file-copy-paste")]
            if _is_file {
                if ctx.is_file_supported {
                    let _ = ctx.tx.send(Data::Message(msg));
                }
                return;
            }

            let pi = ctx.cfg.lc.read().unwrap().peer_info.clone();
            if let Some(pi) = pi.as_ref() {
                if let Some(message::Union::MultiClipboards(multi_clipboards)) = &msg.union {
                    if let Some(msg_out) = crate::clipboard::get_msg_if_not_support_multi_clip(
                        &pi.version,
                        &pi.platform,
                        multi_clipboards,
                    ) {
                        let _ = ctx.tx.send(Data::Message(msg_out));
                        return;
                    }
                }
            }
            let _ = ctx.tx.send(Data::Message(msg));
        }
    }
}

/// Audio handler for the [`Client`].
#[derive(Default)]
pub struct AudioHandler {
    audio_decoder: Option<(AudioDecoder, Vec<f32>)>,
    #[cfg(target_os = "linux")]
    simple: Option<psimple::Simple>,
    #[cfg(not(target_os = "linux"))]
    audio_buffer: AudioBuffer,
    sample_rate: (u32, u32),
    #[cfg(not(target_os = "linux"))]
    audio_stream: Option<Box<dyn StreamTrait>>,
    channels: u16,
    #[cfg(not(target_os = "linux"))]
    device_channel: u16,
    #[cfg(not(target_os = "linux"))]
    ready: Arc<std::sync::Mutex<bool>>,
    /// What is played now, to start the output again without a word from the host.
    #[cfg(not(target_os = "linux"))]
    format: Option<AudioFormat>,
    #[cfg(not(target_os = "linux"))]
    output_signals: Arc<Signals>,
    #[cfg(not(target_os = "linux"))]
    player: Player<OutputId>,
}

/// Tells one output device from another. On phones the system moves the sound itself.
#[cfg(any(windows, target_os = "macos"))]
struct OutputId(Device);
#[cfg(any(target_os = "android", target_os = "ios"))]
type OutputId = ();

#[cfg(any(windows, target_os = "macos"))]
impl PartialEq for OutputId {
    fn eq(&self, other: &Self) -> bool {
        use cpal::platform::DeviceInner::*;
        match (self.0.as_inner(), other.0.as_inner()) {
            #[cfg(windows)]
            (Wasapi(a), Wasapi(b)) => a == b,
            #[cfg(target_os = "macos")]
            (CoreAudio(a), CoreAudio(b)) => a == b,
            #[allow(unreachable_patterns)]
            _ => false,
        }
    }
}

/// How often the output is looked after.
#[cfg(not(target_os = "linux"))]
const OUTPUT_CHECK: Duration = Duration::from_millis(500);

#[cfg(not(target_os = "linux"))]
struct AudioBuffer(
    pub Arc<std::sync::Mutex<ringbuf::HeapRb<f32>>>,
    usize,
    [usize; 30],
);

#[cfg(not(target_os = "linux"))]
impl Default for AudioBuffer {
    fn default() -> Self {
        Self(
            Arc::new(std::sync::Mutex::new(
                ringbuf::HeapRb::<f32>::new(48000 * 2 * AUDIO_BUFFER_MS / 1000), // 48000hz, 2 channel
            )),
            48000 * 2,
            [0; 30],
        )
    }
}

#[cfg(not(target_os = "linux"))]
impl AudioBuffer {
    pub fn resize(&mut self, sample_rate: usize, channels: usize) {
        let capacity = sample_rate * channels * AUDIO_BUFFER_MS / 1000;
        let old_capacity = self.0.lock().unwrap().capacity();
        if capacity != old_capacity {
            *self.0.lock().unwrap() = ringbuf::HeapRb::<f32>::new(capacity);
            self.1 = sample_rate * channels;
            log::info!("Audio buffer resized from {old_capacity} to {capacity}");
        }
    }

    fn try_shrink(&mut self, having: usize) {
        extern crate chrono;
        use chrono::prelude::*;

        let mut i = (having * 10) / self.1;
        if i > 29 {
            i = 29;
        }
        self.2[i] += 1;

        #[allow(non_upper_case_globals)]
        static mut tms: i64 = 0;
        let dt = Local::now().timestamp_millis();
        unsafe {
            if tms == 0 {
                tms = dt;
                return;
            } else if dt < tms + 12000 {
                return;
            }
            tms = dt;
        }

        // the safer water mark to drop
        let mut zero = 0;
        // the water mark taking most of time
        let mut max = 0;
        for i in 0..30 {
            if self.2[i] == 0 && zero == i {
                zero += 1;
            }

            if self.2[i] > self.2[max] {
                self.2[max] = 0;
                max = i;
            } else {
                self.2[i] = 0;
            }
        }
        zero = zero * 2 / 3;

        // how many data can be dropped:
        // 1. will not drop if buffered data is less than 600ms
        // 2. choose based on min(zero, max)
        const N: usize = 4;
        self.2[max] = 0;
        if max < 6 {
            return;
        } else if max > zero * N {
            max = zero * N;
        }

        let mut lock = self.0.lock().unwrap();
        let cap = lock.capacity();
        let having = lock.occupied_len();
        let skip = (cap * max / (30 * N) + 1) & (!1);
        if (having > skip * 3) && (skip > 0) {
            lock.skip(skip);
            log::info!("skip {skip}, based {max} {zero}");
        }
    }

    /// append pcm to audio buffer, if buffered data
    /// exceeds AUDIO_BUFFER_MS,  only AUDIO_BUFFER_MS
    /// will be kept.
    fn append_pcm2(&self, buffer: &[f32]) -> usize {
        let mut lock = self.0.lock().unwrap();
        let cap = lock.capacity();
        if buffer.len() > cap {
            lock.push_slice_overwrite(buffer);
            return cap;
        }

        let having = lock.occupied_len() + buffer.len();
        if having > cap {
            lock.skip(having - cap);
        }
        lock.push_slice_overwrite(buffer);
        lock.occupied_len()
    }

    /// append pcm to audio buffer, trying to drop data
    /// when data is too much (per 12 seconds) based
    /// statistics.
    pub fn append_pcm(&mut self, buffer: &[f32]) {
        let having = self.append_pcm2(buffer);
        self.try_shrink(having);
    }
}

impl AudioHandler {
    #[cfg(target_os = "linux")]
    fn start_audio(&mut self, format0: AudioFormat) -> ResultType<()> {
        use psimple::Simple;
        use pulse::sample::{Format, Spec};
        use pulse::stream::Direction;

        let spec = Spec {
            format: Format::F32le,
            channels: format0.channels as _,
            rate: format0.sample_rate as _,
        };
        if !spec.is_valid() {
            bail!("Invalid audio format");
        }

        self.simple = Some(Simple::new(
            None,                   // Use the default server
            &crate::get_app_name(), // Our application’s name
            Direction::Playback,    // We want a playback stream
            None,                   // Use the default device
            "playback",             // Description of our stream
            &spec,                  // Our sample format
            None,                   // Use default channel map
            None,                   // Use default buffering attributes
        )?);
        self.sample_rate = (format0.sample_rate, format0.sample_rate);
        Ok(())
    }

    /// Start the audio playback.
    #[cfg(not(target_os = "linux"))]
    fn start_audio(&mut self, format0: AudioFormat) -> ResultType<()> {
        // The old stream goes first, and each has its own buffer and flags: nothing that waited for
        // the old one is played late, and a late callback of it does not count.
        self.audio_stream = None;
        self.audio_buffer = Default::default();
        self.ready = Default::default();
        self.output_signals = Default::default();
        let device = AUDIO_HOST
            .default_output_device()
            .with_context(|| "Failed to get default output device")?;
        log::info!("Using the default output device");
        let config = device.default_output_config().map_err(|e| anyhow!(e))?;
        let sample_format = config.sample_format();
        log::info!("Default output format: {:?}", config);
        log::info!("Remote input format: {:?}", format0);
        #[allow(unused_mut)]
        let mut config: StreamConfig = config.into();
        #[cfg(not(target_os = "ios"))]
        {
            // this makes ios audio output not work
            config.buffer_size = cpal::BufferSize::Fixed(64);
        }

        self.sample_rate = (format0.sample_rate, config.sample_rate.0);
        let mut build_output_stream = |config: StreamConfig| match sample_format {
            cpal::SampleFormat::I8 => self.build_output_stream::<i8>(&config, &device),
            cpal::SampleFormat::I16 => self.build_output_stream::<i16>(&config, &device),
            cpal::SampleFormat::I32 => self.build_output_stream::<i32>(&config, &device),
            cpal::SampleFormat::I64 => self.build_output_stream::<i64>(&config, &device),
            cpal::SampleFormat::U8 => self.build_output_stream::<u8>(&config, &device),
            cpal::SampleFormat::U16 => self.build_output_stream::<u16>(&config, &device),
            cpal::SampleFormat::U32 => self.build_output_stream::<u32>(&config, &device),
            cpal::SampleFormat::U64 => self.build_output_stream::<u64>(&config, &device),
            cpal::SampleFormat::F32 => self.build_output_stream::<f32>(&config, &device),
            cpal::SampleFormat::F64 => self.build_output_stream::<f64>(&config, &device),
            f => bail!("unsupported audio format: {:?}", f),
        };
        if config.channels > format0.channels as _ {
            let no_rechannel_config = StreamConfig {
                channels: format0.channels as _,
                ..config.clone()
            };
            if let Err(_) = build_output_stream(no_rechannel_config) {
                build_output_stream(config)?;
            }
        } else {
            build_output_stream(config)?;
        }

        #[cfg(any(windows, target_os = "macos"))]
        self.player
            .started(std::time::Instant::now(), OutputId(device));
        #[cfg(any(target_os = "android", target_os = "ios"))]
        self.player.started(std::time::Instant::now(), ());
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn try_output(&mut self, format: AudioFormat) {
        if let Err(e) = self.start_audio(format) {
            self.audio_stream = None;
            self.player.failed(std::time::Instant::now());
            log::warn!("the sound output did not start, trying again later: {e}");
        }
    }

    /// Starts the output again after an error, or when the default output is another device. Call
    /// it about every `OUTPUT_CHECK` on the thread that plays.
    ///
    /// 播放出错，或默认播放设备变化时，重新开始播放。约每隔 `OUTPUT_CHECK` 在播放线程上调用一次。
    #[cfg(not(target_os = "linux"))]
    fn check_output(&mut self, now: std::time::Instant) {
        let Some(format) = self.format.clone() else {
            return;
        };
        // On phones the system moves the sound itself, and may stop asking for it while the app is
        // in the background.
        #[cfg(any(windows, target_os = "macos"))]
        let act = self.player.check(now, &self.output_signals, true, || {
            AUDIO_HOST.default_output_device().map(OutputId)
        });
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let act = self.player.check(now, &self.output_signals, false, || None);
        if act.forget {
            let mut lock = self.audio_buffer.0.lock().unwrap();
            let old = lock.occupied_len();
            lock.skip(old);
        }
        if act.start {
            self.try_output(format);
        }
    }

    /// Handle audio format and create an audio decoder.
    pub fn handle_format(&mut self, f: AudioFormat) {
        if !is_supported_audio_channel_count(f.channels) {
            log::error!("Unsupported audio channel count: {}", f.channels);
            return;
        }
        match AudioDecoder::new(f.sample_rate, if f.channels > 1 { Stereo } else { Mono }) {
            Ok(d) => {
                let buffer = vec![0.; f.sample_rate as usize * f.channels as usize];
                self.audio_decoder = Some((d, buffer));
                self.channels = f.channels as _;
                #[cfg(target_os = "linux")]
                allow_err!(self.start_audio(f));
                #[cfg(not(target_os = "linux"))]
                {
                    self.format = Some(f.clone());
                    self.try_output(f);
                }
            }
            Err(err) => {
                log::error!("Failed to create audio decoder: {}", err);
            }
        }
    }

    /// Handle audio frame and play it.
    #[inline]
    pub fn handle_frame(&mut self, frame: AudioFrame) {
        #[cfg(not(target_os = "linux"))]
        if !self.player.plays()
            || self.audio_stream.is_none()
            || !self.ready.lock().unwrap().clone()
        {
            return;
        }
        #[cfg(target_os = "linux")]
        if self.simple.is_none() {
            log::debug!("PulseAudio simple binding does not exists");
            return;
        }
        self.audio_decoder.as_mut().map(|(d, buffer)| {
            if let Ok(n) = d.decode_float(&frame.data, buffer, false) {
                let channels = self.channels;
                let n = n * (channels as usize);
                #[cfg(not(target_os = "linux"))]
                {
                    let sample_rate0 = self.sample_rate.0;
                    let sample_rate = self.sample_rate.1;
                    let mut buffer = buffer[0..n].to_owned();
                    if sample_rate != sample_rate0 {
                        buffer = crate::audio_resample(
                            &buffer[0..n],
                            sample_rate0,
                            sample_rate,
                            channels,
                        );
                    }
                    if self.channels != self.device_channel {
                        buffer = crate::audio_rechannel(
                            buffer,
                            sample_rate,
                            sample_rate,
                            self.channels,
                            self.device_channel,
                        );
                    }
                    self.audio_buffer.append_pcm(&buffer);
                }
                #[cfg(target_os = "linux")]
                {
                    let data_u8 =
                        unsafe { std::slice::from_raw_parts::<u8>(buffer.as_ptr() as _, n * 4) };
                    self.simple.as_mut().map(|x| x.write(data_u8));
                }
            }
        });
    }

    /// Build audio output stream for current device.
    #[cfg(not(target_os = "linux"))]
    fn build_output_stream<T: cpal::Sample + cpal::SizedSample + cpal::FromSample<f32>>(
        &mut self,
        config: &StreamConfig,
        device: &Device,
    ) -> ResultType<()> {
        self.device_channel = config.channels;
        let signals = self.output_signals.clone();
        let report = signals.clone();
        let err_fn = move |err: cpal::StreamError| {
            // On Apple systems an error may concern one callback only. If the sound really stops,
            // the callbacks stop too, and `check_output` sees that.
            let for_good = cfg!(any(windows, target_os = "android"))
                || matches!(err, cpal::StreamError::DeviceNotAvailable);
            report.failed(&err, for_good);
        };
        self.audio_buffer
            .resize(config.sample_rate.0 as _, config.channels as _);
        let audio_buffer = self.audio_buffer.0.clone();
        let ready = self.ready.clone();
        let timeout = None;
        let stream = device.build_output_stream(
            config,
            move |data: &mut [T], info: &cpal::OutputCallbackInfo| {
                signals.called();
                if !*ready.lock().unwrap() {
                    *ready.lock().unwrap() = true;
                }

                let mut n = data.len();
                let mut lock = audio_buffer.lock().unwrap();
                let mut having = lock.occupied_len();
                // android two timestamps, one from zero, another not
                #[cfg(not(target_os = "android"))]
                if having < n {
                    let tms = info.timestamp();
                    let how_long = tms
                        .playback
                        .duration_since(&tms.callback)
                        .unwrap_or(Duration::from_millis(0));

                    // must long enough to fight back scheuler delay
                    if how_long > Duration::from_millis(6) && how_long < Duration::from_millis(3000)
                    {
                        drop(lock);
                        std::thread::sleep(how_long.div_f32(1.2));
                        lock = audio_buffer.lock().unwrap();
                        having = lock.occupied_len();
                    }

                    if having < n {
                        n = having;
                    }
                }
                #[cfg(target_os = "android")]
                if having < n {
                    n = having;
                }
                let mut elems = vec![0.0f32; n];
                if n > 0 {
                    lock.pop_slice(&mut elems);
                }
                drop(lock);

                let mut input = elems.into_iter();
                for sample in data.iter_mut() {
                    *sample = match input.next() {
                        Some(x) => T::from_sample(x),
                        _ => T::from_sample(0.),
                    };
                }
            },
            err_fn,
            timeout,
        )?;
        stream.play()?;
        self.audio_stream = Some(Box::new(stream));
        Ok(())
    }
}

fn is_supported_audio_channel_count(channels: u32) -> bool {
    (1..=2).contains(&channels)
}

#[cfg(test)]
mod audio_format_tests {
    use super::is_supported_audio_channel_count;

    #[test]
    fn only_mono_and_stereo_are_supported() {
        assert!(is_supported_audio_channel_count(1));
        assert!(is_supported_audio_channel_count(2));
        assert!(!is_supported_audio_channel_count(0));
        assert!(!is_supported_audio_channel_count(u32::MAX));
    }
}

/// Video handler for the [`Client`].
pub struct VideoHandler {
    decoder: Decoder,
    pub rgb: ImageRgb,
    pub texture: ImageTexture,
    recorder: Arc<Mutex<Option<Recorder>>>,
    record: bool,
    _display: usize, // useful for debug
    fail_counter: usize,
    first_frame: bool,
}

impl VideoHandler {
    #[cfg(feature = "flutter")]
    pub fn get_adapter_luid() -> Option<i64> {
        crate::flutter::get_adapter_luid()
    }

    #[cfg(not(feature = "flutter"))]
    pub fn get_adapter_luid() -> Option<i64> {
        None
    }

    /// Create a new video handler.
    pub fn new(format: CodecFormat, _display: usize) -> Self {
        let luid = Self::get_adapter_luid();
        log::info!("new video handler for display #{_display}, format: {format:?}, luid: {luid:?}");
        let rgba_format =
            if cfg!(feature = "flutter") && (cfg!(windows) || cfg!(target_os = "linux")) {
                ImageFormat::ABGR
            } else {
                ImageFormat::ARGB
            };
        VideoHandler {
            decoder: Decoder::new(format, luid),
            rgb: ImageRgb::new(rgba_format, crate::get_dst_align_rgba()),
            texture: Default::default(),
            recorder: Default::default(),
            record: false,
            _display,
            fail_counter: 0,
            first_frame: true,
        }
    }

    /// Handle a new video frame.
    #[inline]
    pub fn handle_frame(
        &mut self,
        vf: VideoFrame,
        pixelbuffer: &mut bool,
        chroma: &mut Option<Chroma>,
    ) -> ResultType<bool> {
        let format = CodecFormat::from(&vf);
        if format != self.decoder.format() {
            self.reset(Some(format));
        }
        match &vf.union {
            Some(frame) => {
                let res = self.decoder.handle_video_frame(
                    frame,
                    &mut self.rgb,
                    &mut self.texture,
                    pixelbuffer,
                    chroma,
                );
                if res.as_ref().is_ok_and(|x| *x) {
                    self.fail_counter = 0;
                } else {
                    if self.fail_counter < usize::MAX {
                        if self.first_frame && self.fail_counter < MAX_DECODE_FAIL_COUNTER {
                            log::error!("decode first frame failed");
                            self.fail_counter = MAX_DECODE_FAIL_COUNTER;
                        } else {
                            self.fail_counter += 1;
                        }
                        log::error!(
                            "Failed to handle video frame, fail counter: {}",
                            self.fail_counter
                        );
                    }
                }
                self.first_frame = false;
                if self.record {
                    self.recorder.lock().unwrap().as_mut().map(|r| {
                        let (w, h) = if *pixelbuffer {
                            (self.rgb.w, self.rgb.h)
                        } else {
                            (self.texture.w, self.texture.h)
                        };
                        r.write_frame(frame, w, h).ok();
                    });
                }
                res
            }
            _ => Ok(false),
        }
    }

    /// Reset the decoder, change format if it is Some
    pub fn reset(&mut self, format: Option<CodecFormat>) {
        log::info!(
            "reset video handler for display #{}, format: {format:?}",
            self._display
        );
        #[cfg(target_os = "macos")]
        self.rgb.set_align(crate::get_dst_align_rgba());
        let luid = Self::get_adapter_luid();
        let format = format.unwrap_or(self.decoder.format());
        self.decoder = Decoder::new(format, luid);
        self.fail_counter = 0;
        self.first_frame = true;
    }

    /// Start or stop screen record.
    pub fn record_screen(&mut self, start: bool, id: String, display_idx: usize, camera: bool) {
        self.record = false;
        if start {
            self.recorder = Recorder::new(RecorderContext {
                server: false,
                id,
                dir: crate::ui_interface::video_save_directory(false),
                display_idx,
                camera,
                tx: None,
            })
            .map_or(Default::default(), |r| Arc::new(Mutex::new(Some(r))));
        } else {
            self.recorder = Default::default();
        }

        self.record = start;
    }
}

// The source of sent password
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PasswordSource {
    PersonalAb(Vec<u8>),
    SharedAb(String),
    Undefined,
}

impl Default for PasswordSource {
    fn default() -> Self {
        PasswordSource::Undefined
    }
}

impl PasswordSource {
    // Whether the password is personal ab password
    pub fn is_personal_ab(&self, password: &[u8]) -> bool {
        if password.is_empty() {
            return false;
        }
        match self {
            PasswordSource::PersonalAb(p) => p == password,
            _ => false,
        }
    }

    // Whether the password is shared ab password
    pub fn is_shared_ab(&self, password: &[u8], hash: &Hash) -> bool {
        if password.is_empty() {
            return false;
        }
        match self {
            PasswordSource::SharedAb(p) => Self::equal(p, password, hash),
            _ => false,
        }
    }

    //  Whether the password equals to the connected password
    fn equal(password: &str, connected_password: &[u8], hash: &Hash) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(password);
        hasher.update(&hash.salt);
        let res = hasher.finalize();
        connected_password[..] == res[..]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ConnToken {
    password: Vec<u8>,
    password_source: PasswordSource,
    session_id: u64,
    /// `LoginConfigHandler::qrd_wiped` of the session it comes from.
    #[serde(default)]
    qrd_wiped: String,
}

/// 1.9 b107: per-peer toggle "keep resolution": the host must not lower its
/// capture resolution on a slow link (it lowers the frame rate instead).
pub const QRD_KEEP_RESOLUTION: &str = "qrd-keep-resolution";

/// How long each of the three punch attempts waits for the rendezvous
/// server's answer. QRDesk 1.0 b7: was 3 s, 6 s, 9 s (i * 3000); a lost
/// request cost 3 or 9 s before the retry. A healthy answer takes ~50 ms.
/// The total stays below hbbs's connection timeout.
const PUNCH_WAIT_MS: [u64; 3] = [1000, 2000, 4000];
/// b28: how long a relay that is ready first waits for the IPv6 path (UDP
/// punch plus KCP handshake, a few round trips).
const IPV6_GRACE_MS: u64 = 1200;

/// QRD: how long the UDP-punch attempt runs alone before the plain TCP
/// attempt joins it (see `_start`). A punch reply takes 50-170 ms here.
const SECOND_ATTEMPT_DELAY_MS: u64 = 1000;
/// QRDesk S6b (doc 17 §3.3): how long the primary ID server gets before a
/// connection tries the backups (only when backups are configured).
const QRD_PRIMARY_TIMEOUT: u64 = 3_000;
/// QRD: direct-connect timeout when the server says the peer is on our LAN.
const LAN_DIRECT_TIMEOUT_MS: u64 = 500;
// The LAN attempt must give up (and go to the relay) before the TCP timer.
const _: () = assert!(LAN_DIRECT_TIMEOUT_MS < SECOND_ATTEMPT_DELAY_MS);

/// What the server says when the device did not answer it in time (doc 70 item 3). Word for word
/// `SILENT` and `BUSY` in the server's `noanswer.rs`; the connection window knows them as well, and
/// they are keys in every language (`qrd_server_sentences_are_the_servers` compares them).
///
/// 对方没有及时回应时服务端说的话（文档 70 第 3 项），与服务端 `noanswer.rs` 的 `SILENT`、`BUSY` 逐字相同；
/// 连接窗口也认这两句，各语言文件以它们为键（`qrd_server_sentences_are_the_servers` 会核对）。改一处就要全改。
pub(crate) const QRD_NO_ANSWER: [&str; 2] = [
    "The device did not answer. It may be asleep or offline.",
    "The device is registered but did not answer. It may be busy; if this goes on, treat it as offline.",
];

/// The ID server cannot be reached or does not answer. The session window knows these words, with
/// what [`qrd_try_later`] adds (`qrdConnectFailOf`), and the language files have them as a key.
const QRD_NO_SERVER: &str = "Failed to connect via rendezvous server";

/// What to say when the connection to the ID server failed with `err`: that it cannot be
/// reached. But an error that the session window retries by itself keeps its own words: with
/// "Failed" in them it would stop there and wait for the user. On Windows that is every failed
/// name lookup, as after a wake or while the network is down.
///
/// 连不上 ID 服务器时给会话窗口的原文。本来会自动重连的错误保留原文：换成 “Failed …” 就不再自动
/// 重连，要等用户来点。Windows 上域名解析失败都属于这种，刚唤醒或断网时就会遇到。
fn qrd_no_server(err: hbb_common::anyhow::Error) -> hbb_common::anyhow::Error {
    if check_if_retry("error", "Connection Error", &err.to_string(), false) {
        err
    } else {
        anyhow!(QRD_NO_SERVER)
    }
}

/// What the session window gets for a failed connection: "Failed ..." with a request to try later,
/// anything else as it is.
fn qrd_try_later(err: hbb_common::anyhow::Error) -> hbb_common::anyhow::Error {
    let text = err.to_string();
    if text.starts_with("Failed") {
        anyhow!("{text}: Please try later")
    } else {
        err
    }
}

/// QRD: connect errors that a second attempt would only repeat.
fn is_final_connect_error(e: &str) -> bool {
    [
        "ID does not exist",
        "Remote desktop is offline",
        "Key mismatch",
        "Key overuse",
        "Incoming only mode",
        "No ID server configured",
    ]
    .iter()
    .chain(&QRD_NO_ANSWER)
    .any(|m| e.contains(m))
}

#[cfg(test)]
mod qrd_final_error_tests {
    use super::{
        check_if_retry, is_final_connect_error, qrd_no_server, qrd_try_later, QRD_NO_SERVER,
    };
    use hbb_common::{
        anyhow::{anyhow, Context, Error},
        tokio,
    };

    /// Every way `FramedStream::new` can fail, as the session window gets it. What it used to
    /// retry by itself it still retries; the rest says that the server cannot be reached.
    #[test]
    fn qrd_server_errors_that_were_retried_still_are() {
        let got = |e: &str| qrd_try_later(qrd_no_server(anyhow!(e.to_owned()))).to_string();
        let retried = |e: &str| check_if_retry("error", "Connection Error", e, false);
        for e in [
            // Windows, name lookup: 11001 to 11004, in the words of the system's language.
            "No such host is known. (os error 11001)",
            "不知道这样的主机。 (os error 11001)",
            "This is usually a temporary error during hostname resolution and means that the local server did not receive a response from an authoritative server. (os error 11002)",
            "A non-recoverable error occurred during a database lookup. (os error 11003)",
            "The requested name is valid, but no data of the requested type was found. (os error 11004)",
            "A socket operation encountered a dead network. (os error 10050)",
            "A socket operation was attempted to an unreachable network. (os error 10051)",
            // macOS and Linux, when the lookup fails on a system call (EAI_SYSTEM).
            "Network is down (os error 50)",
            "Network is unreachable (os error 101)",
            "Connection refused (os error 111)",
            "Too many open files (os error 24)",
            // The connection was made, and gone before its own address was read.
            "Invalid argument (os error 22)",
            "Socket is not connected (os error 57)",
            // A server name that is not one.
            "invalid socket address",
            "invalid port value",
        ] {
            assert!(retried(e), "{e}");
            assert_eq!(got(e), e);
        }
        for e in [
            "Failed to connect to id.example.com:21116",
            "failed to lookup address information: nodename nor servname provided, or not known",
            "failed to lookup address information: Temporary failure in name resolution",
            "background task failed",
        ] {
            assert!(!retried(e), "{e}");
            assert_eq!(got(e), format!("{QRD_NO_SERVER}: Please try later"));
        }
    }

    /// What this system really says for a name that does not exist (reserved, RFC 6761).
    #[tokio::test]
    async fn qrd_server_name_not_found_here() {
        let e = hbb_common::tcp::FramedStream::new("qrd-test.invalid:21116", None, 3_000)
            .await
            .err()
            .expect("no such host");
        let was = e.to_string();
        let retried = check_if_retry("error", "Connection Error", &was, false);
        assert_eq!(retried, cfg!(windows), "{was}");
        let now = qrd_no_server(e).to_string();
        assert_eq!(now, if retried { was.as_str() } else { QRD_NO_SERVER });
    }

    /// The same words are in client/flutter/test/qrd_connect_failed_test.dart.
    #[test]
    fn qrd_words_the_session_window_gets() {
        let got = |e: Error| qrd_try_later(e).to_string();
        assert_eq!(
            got(anyhow!(QRD_NO_SERVER)),
            "Failed to connect via rendezvous server: Please try later"
        );
        for e in [
            "The device did not answer. It may be asleep or offline.",
            "The device is registered but did not answer. It may be busy; if this goes on, treat it as offline.",
            "Remote desktop is offline",
            "ID does not exist",
            "Key mismatch",
        ] {
            assert_eq!(got(anyhow!(e)), e);
        }
        // The outermost words count.
        let inner = || Err::<(), _>(anyhow!("Failed to connect"));
        assert_eq!(got(inner().context("Timeout").unwrap_err()), "Timeout");
    }

    #[test]
    fn qrd_no_second_attempt_when_the_device_did_not_answer() {
        // Written out, not taken from the constant: the server sends exactly these words.
        for e in [
            "The device did not answer. It may be asleep or offline.",
            "The device is registered but did not answer. It may be busy; if this goes on, treat it as offline.",
            "Remote desktop is offline",
        ] {
            assert!(is_final_connect_error(e), "{e}");
        }
        for e in [
            "",
            "Failed to connect via relay server",
            "deadline has elapsed",
        ] {
            assert!(!is_final_connect_error(e), "{e}");
        }
    }
}

/// Peer option marking that the legacy keyboard mode saved before build 15
/// was checked once.
const QRD_KBD_CHECKED: &str = "qrd-kbd-map-checked";

/// One-time move of a peer's saved keyboard mode from legacy to map when the
/// peer supports map (see the caller). Returns whether the mode changed. After
/// the first call the peer is marked, so legacy chosen later is respected.
fn qrd_upgrade_stale_legacy(config: &mut PeerConfig, map_supported: bool) -> bool {
    if !map_supported || config.options.contains_key(QRD_KBD_CHECKED) {
        return false;
    }
    config
        .options
        .insert(QRD_KBD_CHECKED.to_owned(), "Y".to_owned());
    if config.keyboard_mode == KeyboardMode::Legacy.to_string() {
        config.keyboard_mode = KeyboardMode::Map.to_string();
        return true;
    }
    false
}

#[cfg(test)]
mod qrd_conn_request_tests {
    use super::*;

    fn apply(lc: &mut LoginConfigHandler, json: &str) {
        lc.qrd_apply_request(serde_json::from_str(json).unwrap());
    }

    fn ended() -> LoginConfigHandler {
        LoginConfigHandler {
            password: vec![1, 2, 3],
            session_id: 7,
            ..Default::default()
        }
    }

    #[test]
    fn nothing_given_changes_nothing() {
        let mut lc = ended();
        lc.shared_password = Some("unused".to_owned());
        apply(&mut lc, "{}");
        assert_eq!(lc.password, vec![1, 2, 3]);
        assert_eq!(lc.session_id, 7);
        assert_eq!(lc.shared_password.as_deref(), Some("unused"));
        assert!(lc.qrd_request_password.is_none() && lc.switch_uuid.is_none());
    }

    #[test]
    fn a_password_replaces_the_other_kind() {
        let mut lc = ended();
        apply(&mut lc, r#"{"password":"a","isSharedPassword":true}"#);
        assert_eq!(lc.shared_password.as_deref(), Some("a"));
        assert!(lc.qrd_request_password.is_none());
        apply(&mut lc, r#"{"password":"b"}"#);
        assert_eq!(lc.qrd_request_password.as_deref(), Some("b"));
        assert!(lc.shared_password.is_none());
    }

    #[test]
    fn token_and_switch_code_are_taken() {
        let mut lc = ended();
        let token = serde_json::to_string(&ConnToken {
            password: vec![9],
            password_source: Default::default(),
            session_id: 42,
            qrd_wiped: String::new(),
        })
        .unwrap();
        let req = serde_json::json!({"connToken": token, "switch_uuid": "code"}).to_string();
        apply(&mut lc, &req);
        assert_eq!((lc.password.clone(), lc.session_id), (vec![9], 42));
        assert_eq!(lc.switch_uuid.as_deref(), Some("code"));
        // An unreadable token is as good as none.
        apply(&mut lc, r#"{"connToken":"x"}"#);
        assert_eq!(lc.session_id, 42);
    }
}

#[cfg(test)]
mod qrd_keyboard_mode_tests {
    use super::*;

    fn peer(mode: &str) -> PeerConfig {
        PeerConfig {
            keyboard_mode: mode.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn qrd_stale_legacy_moves_to_map_once() {
        let mut c = peer("legacy");
        assert!(qrd_upgrade_stale_legacy(&mut c, true));
        assert_eq!(c.keyboard_mode, "map");
        // the user picks legacy again: kept
        c.keyboard_mode = "legacy".to_owned();
        assert!(!qrd_upgrade_stale_legacy(&mut c, true));
        assert_eq!(c.keyboard_mode, "legacy");
    }

    #[test]
    fn qrd_stale_legacy_kept_when_map_unsupported_or_other_mode() {
        let mut c = peer("legacy");
        assert!(!qrd_upgrade_stale_legacy(&mut c, false));
        assert_eq!(c.keyboard_mode, "legacy");
        assert!(!c.options.contains_key(QRD_KBD_CHECKED));
        let mut t = peer("translate");
        assert!(!qrd_upgrade_stale_legacy(&mut t, true));
        assert_eq!(t.keyboard_mode, "translate");
        assert!(t.options.contains_key(QRD_KBD_CHECKED));
    }
}

/// Login config handler for [`Client`].
#[derive(Default)]
pub struct LoginConfigHandler {
    id: String,
    pub conn_type: ConnType,
    pub is_terminal_admin: bool,
    hash: Hash,
    password: Vec<u8>, // remember password for reconnect
    pub remember: bool,
    config: PeerConfig,
    pub port_forward: (String, i32),
    pub version: i64,
    features: Option<Features>,
    pub session_id: u64, // used for local <-> server communication
    pub supported_encoding: SupportedEncoding,
    restarting_remote_device: bool,
    /// Doc 36 A.17: when to show the password box if the login has not finished by then.
    /// Signed in, the target may let us in by account; asking at once only flashes a box.
    pub qrd_password_prompt_at: Option<Instant>,
    // Start time of the restart grace window. On Windows the peer may briefly
    // reconnect before the real reboot disconnect.
    restart_remote_device_at: Option<Instant>,
    /// 1.0 b63 (doc 52): the hand-over ticket a macOS host gave us when a login
    /// ended its login-window side, and when; sent with the reconnect's login.
    ///
    /// macOS 被控端因有人登录而换进程时给的交接票据及收到的时间，随重连的登录一起发出，登录成功
    /// 即清掉。
    pub qrd_handover: Option<(Vec<u8>, Instant)>,
    /// legacy 1.8 (FileVault restart): "" | "pending" | "accepted" | "failed:<code>",
    /// polled by the restart dialog.
    pub qrd_auth_restart_state: String,
    /// The wish for this device; ask [`Self::qrd_relay_only`].
    ///
    /// 对这台设备的要求；判断时用 [`Self::qrd_relay_only`]。
    pub qrd_relay_wish: qrd_relay_wish::RelayWish,
    pub direct: Option<bool>,
    pub received: bool,
    switch_uuid: Option<String>,
    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    switch_back_allowed: bool,
    pub save_ab_password_to_recent: bool, // true: connected with ab password
    pub other_server: Option<(String, String, String)>,
    pub custom_fps: Arc<Mutex<Option<usize>>>,
    pub last_auto_fps: Option<usize>,
    /// 1.9 b107: size of the frames actually received per display (smaller
    /// than the display while the host lowers its capture resolution); shown
    /// in the quality monitor and the resolution menu.
    pub qrd_frame_size: HashMap<usize, (usize, usize)>,
    /// Smoothed local decode time per display, in
    /// microseconds; shown in the session's data bar.
    pub qrd_decode_us: HashMap<usize, u32>,
    /// The host's average encode time per display, microseconds
    /// (`Misc.qrd_encode_ms`, about once a second); shown next to decode.
    pub qrd_encode_us: HashMap<usize, u32>,
    /// The host's latest `Misc.qrd_quality_event` as
    /// "seq|kind|reason|value" (value: fps, WxH or kbps), and its counter.
    pub qrd_host_event: Option<String>,
    pub qrd_host_event_seq: u32,
    /// Sizes that the host said its graphics card is the reason for, the latest last. The event has no
    /// display, so the viewer goes by the size of the picture.
    ///
    /// 被控端说过“因为显卡编不动”的画面尺寸，最新的在最后。事件里没有显示器编号，所以控制端按画面尺寸来对。
    pub qrd_card_sizes: Vec<(u32, u32)>,
    /// Doc 38 A: the figures of the diagnostics panel.
    pub qrd_diag: Arc<crate::qrd_diag::Diag>,
    /// Doc 38 B: between this session and the hub for AI assistants.
    pub qrd_agent: Arc<crate::qrd_mcp::link::Link>,
    /// Doc 70 item 1: who types the OS password of this host.
    pub qrd_os_password: QrdOsPasswordState,
    /// QRDesk 1.0 b7: connect-to-first-picture timeline of this round.
    pub qrd_ttff: crate::qrd_ttff::Ttff,
    /// 1.9 b108: last `qrd_view_size` sent (0 = never).
    pub qrd_view_size: i32,
    /// What each window of this connection said, see there.
    pub qrd_view_sizes: qrd_view_size::ViewSizes,
    /// QRDesk 1.0 b10: the window's canvas in physical pixels when the
    /// session started (`w << 16 | h`, 0 = unknown). Sent at login instead of
    /// `qrd_view_size` while that is still unknown, so a macOS host encodes
    /// the first frame at the window's size instead of native resolution.
    pub qrd_view_hint: i32,
    pub adapter_luid: Option<i64>,
    pub mark_unsupported: Vec<CodecFormat>,
    pub selected_windows_session_id: Option<u32>,
    pub peer_info: Option<PeerInfo>,
    password_source: PasswordSource, // where the sent password comes from
    shared_password: Option<String>, // Store the shared password
    /// The password of a connect request that reuses this ended session; used
    /// for the next login only. See `qrd_apply_request`.
    ///
    /// 再次“连接”已结束的会话时随请求给的密码，只用于下一次登录。
    qrd_request_password: Option<String>,
    pub enable_trusted_devices: bool,
    pub record_state: bool,
    pub record_permission: bool,
    /// Doc 30 (b50): this round came up over the encrypted LAN port: the
    /// device's key, its pin state and H(handshake) for the login proof.
    ///
    /// 本轮走的是局域网加密端口：设备公钥、它的绑定状态，以及登录证明要用的握手散列。
    pub qrd_lan: Option<crate::qrd_lan::LanSession>,
    /// Doc 72 §2: whether the device of this connection has the key known for it.
    ///
    /// 文档 72 §2：本次连接的设备，公钥是否与记录一致。
    pub qrd_identity: qrd_identity::Identity,
    /// The other key the user has agreed to in this session, and whether it was compared.
    qrd_identity_agreed: Option<(String, bool)>,
    /// Which change of the key the secrets held here are from (`qrd_identity::WIPED`).
    qrd_wiped: String,
    /// `remember` says nothing about the file: that could not be read when it was set.
    ///
    /// `remember` 不反映文件内容：设置它的时候文件读不出来。
    qrd_unread: bool,
    /// The password the session was opened with was for the device as it was.
    ///
    /// 打开会话时给的密码是给原来那台设备的，不再使用。
    qrd_preset_void: bool,
    qrd_told: qrd_identity::Told,
    /// Doc 75b §4.4: "view only" as chosen for this session; None: as saved. Never saved.
    ///
    /// 文档 75b §4.4：本次会话选的“仅观看”；None 表示按保存的选项。绝不存盘。
    qrd_view_only_once: Option<bool>,
    /// See `qrd_note_watching`.
    qrd_no_auto_login: bool,
    /// Doc 89e §2.2: this session is for dropped files, and these it has not finished.
    qrd_drop_jobs: Option<qrd_drop::DropJobs>,
}

/// What a connect request says about logging in, as `newSession` in
/// multi_window_manager.dart sends it.
///
/// 连接请求里与登录有关的部分，由 multi_window_manager.dart 的 `newSession` 发来。
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ConnRequest {
    password: String,
    #[serde(rename = "isSharedPassword")]
    is_shared_password: bool,
    #[serde(rename = "connToken")]
    conn_token: Option<String>,
    switch_uuid: Option<String>,
    /// "Watch": see `qrd_start_watching`.
    #[serde(rename = "viewOnly")]
    view_only: bool,
}

impl Deref for LoginConfigHandler {
    type Target = PeerConfig;

    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

impl LoginConfigHandler {
    /// Initialize the login config handler.
    ///
    /// # Arguments
    ///
    /// * `id` - id of peer
    /// * `conn_type` - Connection type enum.
    pub fn initialize(
        &mut self,
        id: String,
        conn_type: ConnType,
        switch_uuid: Option<String>,
        mut force_relay: bool,
        adapter_luid: Option<i64>,
        shared_password: Option<String>,
        conn_token: Option<String>,
    ) {
        let mut id = id;
        if id.contains("@") {
            let mut v = id.split("@");
            let raw_id: &str = v.next().unwrap_or_default();
            let mut server_key = v.next().unwrap_or_default().split('?');
            let server = server_key.next().unwrap_or_default();
            let args = server_key.next().unwrap_or_default();
            let key = if server == PUBLIC_SERVER {
                config::RS_PUB_KEY.to_owned()
            } else {
                let mut args_map: HashMap<String, &str> = HashMap::new();
                for arg in args.split('&') {
                    if let Some(kv) = arg.find('=') {
                        let k = arg[0..kv].to_lowercase();
                        let v = &arg[kv + 1..];
                        args_map.insert(k, v);
                    }
                }
                let key = args_map.remove("key").unwrap_or_default();
                key.to_owned()
            };

            // here we can check <id>/r@server
            let real_id = crate::ui_interface::handle_relay_id(raw_id).to_string();
            if real_id != raw_id {
                force_relay = true;
            }
            self.other_server = Some((real_id.clone(), server.to_owned(), key));
            id = format!("{real_id}@{server}");
        } else {
            let real_id = crate::ui_interface::handle_relay_id(&id);
            if real_id != id {
                force_relay = true;
                id = real_id.to_owned();
            }
        }

        self.id = id;
        self.conn_type = conn_type;
        let config = self.load_config();
        self.remember = !config.password.is_empty();
        self.qrd_unread = config.qrd_unread;
        self.config = config;
        self.qrd_config_loaded();

        let conn_token = conn_token
            .map(|x| serde_json::from_str::<ConnToken>(&x).ok())
            .flatten();
        let mut sid = 0;
        if let Some(token) = conn_token {
            sid = token.session_id;
            if token.qrd_wiped == self.qrd_wiped {
                self.password = token.password; // use as last password
                self.password_source = token.password_source;
            }
        }
        if sid == 0 {
            sid = rand::random();
            if sid == 0 {
                // you won the lottery
                sid = 1;
            }
        }
        self.session_id = sid;
        self.supported_encoding = Default::default();
        self.clear_restarting_remote_device();
        self.qrd_relay_wish = qrd_relay_wish::RelayWish::new(
            &self.config.options,
            self.config.qrd_unread,
            force_relay,
        );
        if let Some((real_id, server, key)) = &self.other_server {
            let other_server_key = self.get_option("other-server-key");
            if !other_server_key.is_empty() && key.is_empty() {
                self.other_server = Some((real_id.to_owned(), server.to_owned(), other_server_key));
            }
        }

        self.direct = None;
        self.received = false;
        #[cfg(feature = "flutter")]
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            self.switch_back_allowed = false;
        }
        self.switch_uuid = switch_uuid;
        self.adapter_luid = adapter_luid;
        self.selected_windows_session_id = None;
        self.shared_password = shared_password;
        self.record_state = false;
        self.record_permission = true;

        self.set_terminal_admin_from_env();
    }

    fn set_terminal_admin_from_env(&mut self) {
        // `std::env::remove_var("IS_TERMINAL_ADMIN");` is called in `session_add_sync()` - `flutter_ffi.rs`.
        self.is_terminal_admin = self.conn_type == ConnType::TERMINAL
            && std::env::var("IS_TERMINAL_ADMIN").map_or(false, |v| v == "Y");
    }

    /// Take over the login part of a new connect request for this session,
    /// which must be over; the caller reconnects next. What the request does not
    /// give stays as it was, as with "Retry". A password it does give goes
    /// before the one that logged in last time.
    ///
    /// 会话已结束、用户又点“连接”时，把新请求里与登录有关的内容用到本会话，随后由调用者重连。
    /// 请求没给的保持原样，与“重试”一致；请求给了密码时，它优先于上次登录用的密码。
    pub fn qrd_apply_request(&mut self, req: ConnRequest) {
        self.qrd_identity_agreed = None;
        self.qrd_view_only_once = None;
        self.qrd_no_auto_login = false;
        if req.view_only {
            self.qrd_start_watching();
        }
        if let Some(token) = req
            .conn_token
            .and_then(|t| serde_json::from_str::<ConnToken>(&t).ok())
        {
            if token.session_id != 0 {
                self.session_id = token.session_id;
            }
            // Not a password from before the device's key changed.
            if token.qrd_wiped == self.qrd_wiped {
                self.password = token.password;
                self.password_source = token.password_source;
            }
        }
        if !req.password.is_empty() {
            self.qrd_request_password = None;
            self.shared_password = None;
            if req.is_shared_password {
                self.shared_password = Some(req.password);
            } else {
                self.qrd_request_password = Some(req.password);
            }
        }
        if req.switch_uuid.is_some() {
            self.switch_uuid = req.switch_uuid;
        }
        self.set_terminal_admin_from_env();
    }

    /// The salt and challenge the next login is answered with.
    ///
    /// 下一次登录所用的盐和挑战。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn qrd_set_hash(&mut self, hash: Hash) {
        self.hash = hash;
    }

    /// The user typed a password: it replaces the ones the session was opened
    /// with, which would otherwise be tried on a later connection.
    ///
    /// 用户输入了密码，它取代打开会话时给的密码，否则那些密码会在以后的连接上再用一次。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn qrd_forget_given_passwords(&mut self) {
        self.qrd_request_password = None;
        self.shared_password = None;
    }

    /// The user gave a password with "Connect", and it has not been tried yet.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn qrd_password_given(&self) -> bool {
        self.qrd_request_password.is_some() || self.shared_password.is_some()
    }

    /// Whether the last login went out with a password.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn qrd_sent_password(&self) -> bool {
        !self.password.is_empty()
    }

    #[cfg(test)]
    pub fn qrd_set_password(&mut self, password: &[u8]) {
        self.password = password.to_vec();
    }

    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn allow_switch_back_once(&mut self) {
        self.switch_back_allowed = true;
    }

    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn consume_switch_back_permission(&mut self) -> bool {
        if self.switch_back_allowed {
            self.switch_back_allowed = false;
            true
        } else {
            false
        }
    }

    /// The OS password to use without being asked, right after a login; empty if there is none or the
    /// user does not want that. It must only go to `qrd_send_os_password`: whether the host is locked
    /// at all is not known here.
    ///
    /// 登录后无需询问就使用的系统密码；没有或用户没开启时为空。它只能交给 `qrd_send_os_password`：对方是否锁着
    /// 屏，这里并不知道。
    pub fn should_auto_login(&self) -> String {
        if self.qrd_identity.untrusted() {
            return "".to_owned();
        }
        // Whoever only watches does not unlock the host.
        // 仅观看时不替用户解锁对方。
        if self.qrd_view_only() || self.qrd_no_auto_login {
            return "".to_owned();
        }
        let l = self.lock_after_session_end.v;
        let a = !self.get_option("auto-login").is_empty();
        let p = self.get_option("os-password");
        if !p.is_empty() && l && a {
            p
        } else {
            "".to_owned()
        }
    }

    /// Load [`PeerConfig`].
    pub fn load_config(&self) -> PeerConfig {
        debug_assert!(self.id.len() > 0);
        PeerConfig::load(&self.id)
    }

    /// Save a [`PeerConfig`] into the handler. The session takes over the rest of it, but its own
    /// switches stay: the host was told those. To change one setting use `qrd_save_one`.
    ///
    /// 会话接收其余内容，但自己的开关保持不变，因为告诉被控端的是那些值。只改一项设置时用
    /// `qrd_save_one`。
    ///
    /// # Arguments
    ///
    /// * `config` - [`PeerConfig`] to save.
    pub fn save_config(&mut self, config: PeerConfig) {
        config.store(&self.id);
        let mine = std::mem::replace(&mut self.config, config);
        qrd_session_only::keep_switches(mine, &mut self.config);
        self.qrd_told.apply(&mut self.config);
    }

    /// Set an option for handler's [`PeerConfig`].
    ///
    /// # Arguments
    ///
    /// * `k` - key of option
    /// * `v` - value of option
    pub fn set_option(&mut self, k: String, v: String) {
        if v == self.get_option(&k) {
            return;
        }
        self.qrd_save_one(|c| {
            c.options.insert(k.clone(), v.clone());
        });
    }

    //to-do: too many dup code below.

    /// Save view style to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The view style to be saved.
    pub fn save_view_style(&mut self, value: String) {
        self.qrd_save_one(|c| c.view_style = value.clone());
    }

    /// Save keyboard mode to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The view style to be saved.
    pub fn save_keyboard_mode(&mut self, value: String) {
        self.qrd_told.keyboard = None;
        self.qrd_save_one(|c| c.keyboard_mode = value.clone());
    }

    /// Save reverse mouse wheel ("", "Y") to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The reverse mouse wheel ("", "Y").
    pub fn save_reverse_mouse_wheel(&mut self, value: String) {
        self.qrd_save_one(|c| c.reverse_mouse_wheel = value.clone());
    }

    /// Save "displays_as_individual_windows" ("", "Y") to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The "displays_as_individual_windows" value ("", "Y").
    pub fn save_displays_as_individual_windows(&mut self, value: String) {
        self.qrd_save_one(|c| c.displays_as_individual_windows = value.clone());
    }

    /// Save "use_all_my_displays_for_the_remote_session" ("", "Y") to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The "use_all_my_displays_for_the_remote_session" value ("", "Y").
    pub fn save_use_all_my_displays_for_the_remote_session(&mut self, value: String) {
        self.qrd_save_one(|c| c.use_all_my_displays_for_the_remote_session = value.clone());
    }

    /// Save scroll style to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The scroll style to be saved.
    pub fn save_scroll_style(&mut self, value: String) {
        self.qrd_save_one(|c| c.scroll_style = value.clone());
    }

    /// Save edge scroll edge thickness to the current config.
    ///
    /// # Arguments
    ///
    /// * `value` - The edge thickness to be saved.
    pub fn save_edge_scroll_edge_thickness(&mut self, value: i32) {
        self.qrd_save_one(|c| c.edge_scroll_edge_thickness = value);
    }

    /// Set a ui config of flutter for handler's [`PeerConfig`].
    ///
    /// # Arguments
    ///
    /// * `k` - key of option
    /// * `v` - value of option
    pub fn save_ui_flutter(&mut self, k: String, v: String) {
        self.qrd_save_one(|c| {
            if v.is_empty() {
                c.ui_flutter.remove(&k);
            } else {
                c.ui_flutter.insert(k.clone(), v.clone());
            }
        });
    }

    pub fn set_direct_failure(&mut self, value: i32) {
        self.qrd_save_one(|c| c.direct_failures = value);
    }

    /// Get a ui config of flutter for handler's [`PeerConfig`].
    /// Return String if the option is found, otherwise return "".
    ///
    /// # Arguments
    ///
    /// * `k` - key of option
    pub fn get_ui_flutter(&self, k: &str) -> String {
        if let Some(v) = self.config.ui_flutter.get(k) {
            v.clone()
        } else {
            "".to_owned()
        }
    }

    /// Toggle an option in the handler.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the option to toggle.
    ///
    // It's Ok to check the option empty in this function.
    // `toggle_option()` is only called in a session.
    // Custom client advanced settings will not effect this function.
    pub fn toggle_option(&mut self, name: String) -> Option<Message> {
        use qrd_session_only::{copy_switch, set_switch};
        let mut option = OptionMessage::default();
        // As the session has it, so that a click makes the other one of what is shown. Only that
        // one is saved, below: other sessions may have changed the rest of the file.
        // 以会话现有的值为准，点一下就得到所显示的反面。下面只保存这一项：文件里的其他内容可能已被别的会话
        // 改过。
        let mut config = self.config.clone();
        if name == "show-remote-cursor" {
            config.show_remote_cursor.v = !config.show_remote_cursor.v;
            option.show_remote_cursor = (if config.show_remote_cursor.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "follow-remote-cursor" {
            config.follow_remote_cursor.v = !config.follow_remote_cursor.v;
            option.follow_remote_cursor = (if config.follow_remote_cursor.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "follow-remote-window" {
            config.follow_remote_window.v = !config.follow_remote_window.v;
            option.follow_remote_window = (if config.follow_remote_window.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "disable-audio" {
            config.disable_audio.v = !config.disable_audio.v;
            option.disable_audio = (if config.disable_audio.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "disable-clipboard" {
            config.disable_clipboard.v = !config.disable_clipboard.v;
            option.disable_clipboard = (if config.disable_clipboard.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "lock-after-session-end" {
            config.lock_after_session_end.v = !config.lock_after_session_end.v;
            option.lock_after_session_end = (if config.lock_after_session_end.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == keys::OPTION_TERMINAL_PERSISTENT {
            config.terminal_persistent.v = !config.terminal_persistent.v;
            option.terminal_persistent = (if config.terminal_persistent.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "privacy-mode" {
            // try toggle privacy mode
            option.privacy_mode = (if config.privacy_mode.v {
                BoolOption::No
            } else {
                BoolOption::Yes
            })
            .into();
        } else if name == "enable-file-copy-paste" {
            config.enable_file_copy_paste.v = !config.enable_file_copy_paste.v;
            option.enable_file_transfer = (if config.enable_file_copy_paste.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            })
            .into();
        } else if name == "block-input" {
            option.block_input = BoolOption::Yes.into();
        } else if name == "unblock-input" {
            option.block_input = BoolOption::No.into();
        } else if name == "show-quality-monitor" {
            config.show_quality_monitor.v = !config.show_quality_monitor.v;
        } else if name == "allow_swap_key" {
            config.allow_swap_key.v = !config.allow_swap_key.v;
        } else if name == "view-only" {
            // The other one of what is in force, which may be a choice for this session only.
            // 取当前生效状态的反面；当前状态可能是只管本次的选择。
            config.view_only.v = !self.qrd_view_only();
            self.qrd_view_only_once = None;
            let f = |b: bool| {
                if b {
                    BoolOption::Yes.into()
                } else {
                    BoolOption::No.into()
                }
            };
            if config.view_only.v {
                option.disable_keyboard = f(true);
                option.disable_clipboard = f(true);
                option.show_remote_cursor = f(true);
                option.enable_file_transfer = f(false);
                option.lock_after_session_end = f(false);
            } else {
                option.disable_keyboard = f(false);
                option.disable_clipboard = f(self.get_toggle_option("disable-clipboard"));
                option.show_remote_cursor = f(self.get_toggle_option("show-remote-cursor"));
                option.enable_file_transfer = f(self.config.enable_file_copy_paste.v);
                option.lock_after_session_end = f(self.config.lock_after_session_end.v);
                if config.show_my_cursor.v {
                    config.show_my_cursor.v = false;
                    option.show_my_cursor = BoolOption::No.into();
                }
            }
        } else if name == QRD_KEEP_RESOLUTION {
            // 1.9 b107: stored like a generic toggle, but sent to the host.
            let on = self.get_option(&name).is_empty();
            set_switch(&mut config, &name, on);
            option.qrd_keep_resolution = if on { BoolOption::Yes } else { BoolOption::No }.into();
        } else if name == "show-my-cursor" {
            config.show_my_cursor.v = !config.show_my_cursor.v;
            option.show_my_cursor = if config.show_my_cursor.v {
                BoolOption::Yes
            } else {
                BoolOption::No
            }
            .into();
        } else {
            let on = self.get_option(&name).is_empty();
            self.qrd_save_one(|c| set_switch(c, &name, on));
            return None;
        }

        #[cfg(feature = "unix-file-copy-paste")]
        if option.enable_file_transfer.enum_value() == Ok(BoolOption::No) {
            crate::clipboard::try_empty_clipboard_files(crate::clipboard::ClipboardSide::Client, 0);
        }

        let cursor_too = config.show_my_cursor.v != self.config.show_my_cursor.v;
        // Privacy mode is only asked for here, and saved when the host has answered.
        // 隐私模式在这里只是请求，对方答复之后才保存。
        if name != "privacy-mode" {
            self.qrd_save_one(|c| {
                copy_switch(&mut config.clone(), c, &name);
                if cursor_too {
                    copy_switch(&mut config.clone(), c, "show-my-cursor");
                }
            });
        }
        let mut misc = Misc::new();
        misc.set_option(option);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        Some(msg_out)
    }

    /// Get [`PeerConfig`] of the current [`LoginConfigHandler`].
    ///
    /// # Arguments
    pub fn get_config(&mut self) -> &mut PeerConfig {
        &mut self.config
    }

    /// Get [`OptionMessage`] of the current [`LoginConfigHandler`].
    /// Return `None` if there's no option, for example, when the session is only for file transfer.
    ///
    /// # Arguments
    ///
    /// * `ignore_default` - If `true`, ignore the default value of the option.
    fn get_option_message(&self, ignore_default: bool) -> Option<OptionMessage> {
        if self.conn_type.eq(&ConnType::PORT_FORWARD)
            || self.conn_type.eq(&ConnType::RDP)
            || self.conn_type.eq(&ConnType::FILE_TRANSFER)
        {
            return None;
        }
        let mut msg = OptionMessage::new();
        if self.conn_type.eq(&ConnType::TERMINAL) {
            if self.get_toggle_option(keys::OPTION_TERMINAL_PERSISTENT) {
                msg.terminal_persistent = BoolOption::Yes.into();
                return Some(msg);
            } else {
                return None;
            }
        }
        let q = self.image_quality.clone();
        if let Some(q) = self.get_image_quality_enum(&q, ignore_default) {
            msg.image_quality = q.into();
        } else if q == "custom" {
            let config = self.load_config();
            let allow_more = !crate::using_public_server() || self.direct == Some(true);
            let quality = if config.custom_image_quality.is_empty() {
                50
            } else {
                let mut quality = config.custom_image_quality[0];
                if !allow_more && quality > 100 {
                    quality = 50;
                }
                quality
            };
            msg.custom_image_quality = quality << 8;
            #[cfg(feature = "flutter")]
            if let Some(custom_fps) = self.options.get("custom-fps") {
                let mut custom_fps = custom_fps.parse().unwrap_or(30);
                if !allow_more && custom_fps > 30 {
                    custom_fps = 30;
                }
                msg.custom_fps = custom_fps;
                *self.custom_fps.lock().unwrap() = Some(custom_fps as _);
            }
        }
        let view_only = self.get_toggle_option("view-only");
        if view_only {
            msg.disable_keyboard = BoolOption::Yes.into();
        }
        if view_only || self.get_toggle_option("show-remote-cursor") {
            msg.show_remote_cursor = BoolOption::Yes.into();
        }
        if view_only && self.get_toggle_option("show-my-cursor") {
            msg.show_my_cursor = BoolOption::Yes.into();
        }
        if self.get_toggle_option("follow-remote-cursor") {
            msg.follow_remote_cursor = BoolOption::Yes.into();
        }
        if self.get_toggle_option("follow-remote-window") {
            msg.follow_remote_window = BoolOption::Yes.into();
        }
        if self.qrd_lock_wanted() {
            msg.lock_after_session_end = BoolOption::Yes.into();
        }
        if self.get_toggle_option("disable-audio") {
            msg.disable_audio = BoolOption::Yes.into();
        }
        if !view_only && self.get_toggle_option(keys::OPTION_ENABLE_FILE_COPY_PASTE) {
            msg.enable_file_transfer = BoolOption::Yes.into();
        }
        if view_only || self.get_toggle_option("disable-clipboard") {
            msg.disable_clipboard = BoolOption::Yes.into();
        }
        // So that a connection made anew is marked from its first moment.
        if self.qrd_agent.is_on() {
            msg.qrd_agent = BoolOption::Yes.into();
        }
        if self.get_toggle_option(QRD_KEEP_RESOLUTION) {
            msg.qrd_keep_resolution = BoolOption::Yes.into();
        }
        if self.qrd_view_size > 0 {
            // Also of several windows, the largest.
            msg.qrd_view_size = self.qrd_view_size;
        } else if self.qrd_view_size == 0 && self.qrd_view_hint > 0 && self.view_style == "adaptive"
        {
            // In "adaptive" the display is fitted into the canvas, and the
            // host takes min(vw / w, vh / h): the canvas size gives the same
            // scale as the fitted size, which needs the display size first.
            msg.qrd_view_size = self.qrd_view_hint;
            log::debug!(
                "qrd view hint at login: {}x{}",
                self.qrd_view_hint >> 16,
                self.qrd_view_hint & 0xffff
            );
        }
        msg.supported_decoding = MessageField::some(self.get_supported_decoding());
        Some(msg)
    }

    pub fn get_supported_decoding(&self) -> SupportedDecoding {
        Decoder::supported_decodings(
            Some(&self.id),
            use_texture_render(),
            self.adapter_luid,
            &self.mark_unsupported,
        )
    }

    /// Parse the image quality option.
    /// Return [`ImageQuality`] if the option is valid, otherwise return `None`.
    ///
    /// # Arguments
    ///
    /// * `q` - The image quality option.
    /// * `ignore_default` - Ignore the default value.
    fn get_image_quality_enum(&self, q: &str, ignore_default: bool) -> Option<ImageQuality> {
        if q == "low" {
            Some(ImageQuality::Low)
        } else if q == "best" {
            Some(ImageQuality::Best)
        } else if q == "balanced" {
            if ignore_default {
                None
            } else {
                Some(ImageQuality::Balanced)
            }
        } else {
            None
        }
    }

    /// Get the status of a toggle option.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the toggle option.
    ///
    // It's Ok to check the option empty in this function.
    // `get_toggle_option()` is only called in a session.
    // Custom client advanced settings will not effect this function.
    pub fn get_toggle_option(&self, name: &str) -> bool {
        if name == "show-remote-cursor" {
            self.config.show_remote_cursor.v
        } else if name == "lock-after-session-end" {
            self.config.lock_after_session_end.v
        } else if name == keys::OPTION_TERMINAL_PERSISTENT {
            self.config.terminal_persistent.v
        } else if name == "privacy-mode" {
            self.config.privacy_mode.v
        } else if name == keys::OPTION_ENABLE_FILE_COPY_PASTE {
            self.config.enable_file_copy_paste.v
        } else if name == "disable-audio" {
            self.config.disable_audio.v
        } else if name == "disable-clipboard" {
            self.config.disable_clipboard.v
        } else if name == "show-quality-monitor" {
            self.config.show_quality_monitor.v
        } else if name == "allow_swap_key" {
            self.config.allow_swap_key.v
        } else if name == "view-only" {
            self.qrd_view_only()
        } else if name == "show-my-cursor" {
            self.config.show_my_cursor.v
        } else if name == "follow-remote-cursor" {
            self.config.follow_remote_cursor.v
        } else if name == "follow-remote-window" {
            self.config.follow_remote_window.v
        } else {
            !self.get_option(name).is_empty()
        }
    }

    pub fn is_privacy_mode_supported(&self) -> bool {
        if let Some(features) = &self.features {
            features.privacy_mode
        } else {
            false
        }
    }

    /// Create a [`Message`] for refreshing video.
    pub fn refresh() -> Message {
        let mut misc = Misc::new();
        misc.set_refresh_video(true);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        msg_out
    }

    /// Create a [`Message`] for refreshing video.
    pub fn refresh_display(display: usize) -> Message {
        let mut misc = Misc::new();
        misc.set_refresh_video_display(display as _);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        msg_out
    }

    /// Create a [`Message`] for saving custom image quality.
    ///
    /// # Arguments
    ///
    /// * `bitrate` - The given bitrate.
    /// * `quantizer` - The given quantizer.
    pub fn save_custom_image_quality(&mut self, image_quality: i32) -> Message {
        let mut misc = Misc::new();
        misc.set_option(OptionMessage {
            custom_image_quality: image_quality << 8,
            ..Default::default()
        });
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        self.qrd_save_one(|c| {
            c.image_quality = "custom".to_owned();
            c.custom_image_quality = vec![image_quality as _];
        });
        msg_out
    }

    /// Save the given image quality to the config.
    /// Return a [`Message`] that contains image quality, or `None` if the image quality is not valid.
    /// # Arguments
    ///
    /// * `value` - The image quality.
    pub fn save_image_quality(&mut self, value: String) -> Option<Message> {
        let mut res = None;
        if let Some(q) = self.get_image_quality_enum(&value, false) {
            let mut misc = Misc::new();
            misc.set_option(OptionMessage {
                image_quality: q.into(),
                ..Default::default()
            });
            let mut msg_out = Message::new();
            msg_out.set_misc(misc);
            res = Some(msg_out);
        }
        self.qrd_save_one(|c| c.image_quality = value.clone());
        res
    }

    pub fn save_trackpad_speed(&mut self, speed: i32) {
        self.qrd_save_one(|c| c.trackpad_speed = speed);
    }

    /// Create a [`Message`] for saving custom fps.
    ///
    /// # Arguments
    ///
    /// * `fps` - The given fps.
    /// * `save_config` - Save the config.
    pub fn set_custom_fps(&mut self, fps: i32, save_config: bool) -> Message {
        let mut misc = Misc::new();
        misc.set_option(OptionMessage {
            custom_fps: fps,
            ..Default::default()
        });
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        if save_config {
            self.qrd_save_one(|c| {
                c.options.insert("custom-fps".to_owned(), fps.to_string());
            });
        }
        *self.custom_fps.lock().unwrap() = Some(fps as _);
        msg_out
    }

    pub fn get_option(&self, k: &str) -> String {
        if let Some(v) = self.config.options.get(k) {
            v.clone()
        } else {
            "".to_owned()
        }
    }

    /// LOCAL FORK (fast.5): per-frame video acknowledgement.
    ///
    /// Stock native clients never set `LoginRequest.video_ack_required`, so the
    /// host counts a frame as delivered the moment it is handed to its own
    /// socket (server/connection.rs, the `rx_video` arm). On a slow relayed link
    /// that lets seconds of video pile up in TCP and relay buffers while the
    /// host keeps encoding -- the multi-second p95 delay measured on a slow relayed link.
    /// With the flag set, the host waits (up to 3 s) for our `VideoReceived`
    /// before sending the next frame, so at most one frame is in flight. The
    /// host side of this already exists upstream (the web client uses it), so
    /// it also works against stock hosts.
    ///
    /// On by default; set the peer option `qrd-video-ack = 'N'` to turn it
    /// off for A/B measurement.
    pub fn video_ack_enabled(&self) -> bool {
        self.get_option("qrd-video-ack") != "N"
    }

    #[inline]
    pub fn get_custom_resolution(&self, display: i32) -> Option<(i32, i32)> {
        self.config
            .custom_resolutions
            .get(&display.to_string())
            .map(|r| (r.w, r.h))
    }

    #[inline]
    pub fn set_custom_resolution(&mut self, display: i32, wh: Option<(i32, i32)>) {
        let display = display.to_string();
        self.qrd_save_one(|c| {
            match wh {
                Some((w, h)) => c
                    .custom_resolutions
                    .insert(display.clone(), Resolution { w, h }),
                None => c.custom_resolutions.remove(&display),
            };
        });
    }

    /// Get user name.
    /// Return the name of the given peer. If the peer has no name, return the name in the config.
    ///
    /// # Arguments
    ///
    /// * `pi` - peer info.
    pub fn get_username(&self, pi: &PeerInfo) -> String {
        return if pi.username.is_empty() {
            self.info.username.clone()
        } else {
            pi.username.clone()
        };
    }

    /// Whether this connection may carry data over the relay only: the wish for this device, or
    /// "always relay" for all of them (`qrd-path-prefer`). The one place that answers this.
    ///
    /// Read anew each time, so a changed setting counts from the next connection. The setting for
    /// all devices is never saved with one of them: it would stay on the relay after the user has
    /// changed the setting back.
    ///
    /// 这次连接是否只许经中继传数据：单台设备的要求，或对所有设备的“总是中继”（`qrd-path-prefer`）。只在
    /// 这一处判断。每次都重新读取，改了设置，下一次连接就生效。全局设置绝不随某台设备保存，否则用户改回之后
    /// 那台设备仍被锁在中继。
    pub fn qrd_relay_only(&self) -> bool {
        self.qrd_why_relay_only().is_some()
    }

    /// Why the relay only, for the log.
    pub fn qrd_why_relay_only(&self) -> Option<&'static str> {
        use crate::qrd_candidates::{path_prefer, PathPrefer};
        let all = || (path_prefer() == PathPrefer::Relay).then_some("set for all devices");
        self.qrd_relay_wish.why().or_else(all)
    }

    /// Handle peer info.
    ///
    /// # Arguments
    ///
    /// * `username` - The name of the peer.
    /// * `pi` - The peer info.
    pub fn handle_peer_info(&mut self, pi: &PeerInfo) {
        // Logged in: a hand-over ticket has done its job (or was not needed).
        self.qrd_handover = None;
        if !pi.version.is_empty() {
            self.version = hbb_common::get_version_number(&pi.version);
        }
        self.features = pi.features.clone().into_option();
        let serde = PeerInfoSerde {
            username: pi.username.clone(),
            hostname: pi.hostname.clone(),
            platform: pi.platform.clone(),
        };
        let mut config = self.load_config();
        config.info = serde;
        let store = self.qrd_may_store();
        let password = self.password.clone();
        let password0 = config.password.clone();
        let remember = self.remember;
        let hash = self.hash.clone();
        if !store {
            // Doc 72 §2: the passwords saved stay as they are.
        } else if remember {
            // remember is true: use PeerConfig password or ui login
            // not sync shared password to recent
            if !password.is_empty()
                && password != password0
                && !self.password_source.is_shared_ab(&password, &hash)
            {
                config.password = password.clone();
                log::debug!("remember password of {}", self.id);
            }
        } else {
            if self.password_source.is_personal_ab(&password) {
                // sync personal ab password to recent automatically
                config.password = password.clone();
                log::debug!("save ab password of {} to recent", self.id);
            } else if self.qrd_unread {
                // "Remember" was off only because the saved password could not be read. The user has
                // not asked to forget it.
                // “记住密码”没有勾上，只是因为当时读不出已存的密码，并不是用户要求忘掉它。
                if !password0.is_empty() {
                    log::info!(
                        "the saved password of {} stays: it could not be read",
                        self.id
                    );
                }
            } else if !password0.is_empty() {
                config.password = Default::default();
                log::debug!("remove password of {}", self.id);
            }
        }
        if let Some((_, b, c)) = self.other_server.as_ref() {
            if b != PUBLIC_SERVER {
                config
                    .options
                    .insert("other-server-key".to_owned(), c.clone());
            }
        }
        self.qrd_relay_wish.save(&mut config.options);
        #[cfg(feature = "flutter")]
        {
            // sync connected password to personal ab automatically if it is not shared password
            if store
                && !config.password.is_empty()
                && !self.password_source.is_shared_ab(&password, &hash)
                && !self.password_source.is_personal_ab(&password)
            {
                let hash = base64::encode(config.password.clone(), base64::Variant::Original);
                let evt: HashMap<&str, String> = HashMap::from([
                    ("name", "sync_peer_hash_password_to_personal_ab".to_string()),
                    ("id", self.id.clone()),
                    ("hash", hash),
                ]);
                let evt = serde_json::ser::to_string(&evt).unwrap_or("".to_owned());
                crate::flutter::push_global_event(crate::flutter::APP_TYPE_MAIN, evt);
            }
        }
        if config.keyboard_mode.is_empty() {
            if is_keyboard_mode_supported(
                &KeyboardMode::Map,
                get_version_number(&pi.version),
                &pi.platform,
            ) {
                config.keyboard_mode = KeyboardMode::Map.to_string();
            } else {
                config.keyboard_mode = KeyboardMode::Legacy.to_string();
            }
        } else {
            let keyboard_modes =
                crate::get_supported_keyboard_modes(get_version_number(&pi.version), &pi.platform);
            let current_mode = &KeyboardMode::from_str(&config.keyboard_mode).unwrap_or_default();
            if !keyboard_modes.contains(current_mode) {
                config.keyboard_mode = KeyboardMode::Legacy.to_string();
            }
            // QRDesk: before build 15 peers sent version 1.0.0, below map
            // mode's 1.2.0 threshold, so the first connection saved "legacy"
            // and it stuck. Legacy types characters as Unicode strings, which
            // the macOS login window's secure password field does not take
            // (mac-3, 2026-12-06: correct password rejected). Move those peers
            // to map once; a later choice of legacy is kept.
            if qrd_upgrade_stale_legacy(&mut config, keyboard_modes.contains(&KeyboardMode::Map)) {
                log::info!(
                    "keyboard mode of {} moved from legacy to map (old default)",
                    self.id
                );
            }
        }
        if store {
            self.qrd_told = Default::default();
            // no matter if change, for update file time
            self.save_config(config);
            self.qrd_note_identity();
        } else {
            self.qrd_only_told(config);
        }
        self.supported_encoding = pi.encoding.clone().unwrap_or_default();
        log::info!("peer info supported_encoding:{:?}", self.supported_encoding);
    }

    pub fn get_remote_dir(&self) -> String {
        serde_json::from_str::<HashMap<String, String>>(&self.get_option("remote_dir"))
            .unwrap_or_default()
            .remove(&self.info.username)
            .unwrap_or_default()
    }

    pub fn get_all_remote_dir(&self, path: String) -> String {
        let d = self.get_option("remote_dir");
        let user = self.info.username.clone();
        let mut x = serde_json::from_str::<HashMap<String, String>>(&d).unwrap_or_default();
        if path.is_empty() {
            x.remove(&user);
        } else {
            x.insert(user, path);
        }
        serde_json::to_string::<HashMap<String, String>>(&x).unwrap_or_default()
    }

    /// Create a [`Message`] for login.
    fn create_login_msg(
        &self,
        os_username: String,
        os_password: String,
        password: Vec<u8>,
    ) -> Message {
        let my_id = Config::get_id();
        let (my_id, pure_id) = if let Some((id, _, _)) = self.other_server.as_ref() {
            let server = Config::get_rendezvous_server();
            (format!("{my_id}@{server}"), id.clone())
        } else {
            (my_id, self.id.clone())
        };
        let mut avatar = get_builtin_option(keys::OPTION_AVATAR);
        if avatar.is_empty() {
            avatar =
                serde_json::from_str::<serde_json::Value>(&LocalConfig::get_option("user_info"))
                    .ok()
                    .and_then(|x| {
                        x.get("avatar")
                            .and_then(|x| x.as_str())
                            .map(|x| x.trim().to_owned())
                    })
                    .unwrap_or_default();
        }
        avatar = resolve_avatar_url(avatar);
        let mut display_name = get_builtin_option(keys::OPTION_DISPLAY_NAME);
        if display_name.is_empty() {
            display_name =
                serde_json::from_str::<serde_json::Value>(&LocalConfig::get_option("user_info"))
                    .map(|x| {
                        x.get("display_name")
                            .and_then(|x| x.as_str())
                            .map(|x| x.trim())
                            .filter(|x| !x.is_empty())
                            .or_else(|| x.get("name").and_then(|x| x.as_str()))
                            .map(|x| x.to_owned())
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
        }
        if display_name.is_empty() {
            display_name = crate::username();
        }
        let display_name = display_name
            .split_whitespace()
            .map(|word| {
                word.chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i == 0 {
                            c.to_uppercase().to_string()
                        } else {
                            c.to_string()
                        }
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(" ");
        #[cfg(not(target_os = "android"))]
        let my_platform = hbb_common::whoami::platform().to_string();
        #[cfg(target_os = "android")]
        let my_platform = "Android".into();
        let hwid = if self.get_option("trust-this-device") == "Y" {
            crate::get_hwid()
        } else {
            Bytes::new()
        };
        let mut lr = LoginRequest {
            username: pure_id,
            password: password.into(),
            my_id,
            my_name: display_name,
            my_platform,
            option: self.get_option_message(true).into(),
            session_id: self.session_id,
            // QRD: the wire version, not QRDesk's own (see PROTOCOL_VERSION).
            version: crate::common::PROTOCOL_VERSION.to_string(),
            os_login: Some(OSLogin {
                username: os_username,
                password: os_password,
                ..Default::default()
            })
            .into(),
            hwid,
            avatar,
            video_ack_required: self.video_ack_enabled(),
            // Shown as the controller's device name in the target's connection window.
            // 被控端提示窗显示“对方设备名称”。
            qrd_device_name: {
                let n = crate::common::qrd_device_name();
                if n.is_empty() {
                    crate::common::hostname()
                } else {
                    n
                }
            },
            // QRDesk 1.0 b32: we can move the session between paths.
            qrd_path_v: if matches!(
                self.conn_type,
                ConnType::DEFAULT_CONN | ConnType::VIEW_CAMERA | ConnType::FILE_TRANSFER
            ) {
                crate::qrd_pathfinder::version()
            } else {
                0
            },
            ..Default::default()
        };
        // 1.0 b35: our proofs name this device (p2), so the server tells a
        // same-account target our registered key; prove we hold it by signing
        // the target's login challenge. Sent on every login attempt (it reveals
        // nothing secret); a target that was not told our key ignores it.
        // 我方证明里写明了本设备（p2），服务端据此把登记的公钥告诉同账号的目标；这里对目标的登
        // 录挑战签名，证明私钥确实在本机。每次登录都带上，不泄露任何秘密；目标没有收到我方公钥
        // 时会忽略它。
        if crate::hbbs_http::qrd_auth::proofs_name_this_device() && !self.hash.challenge.is_empty()
        {
            let kp = Config::get_key_pair();
            if let Some(sig) = crate::hbbs_http::qrd_auth::same_login_sig(
                &kp.0,
                &Config::get_id(),
                &lr.username,
                &self.hash.challenge,
            ) {
                lr.qrd_same_sig = sig.into();
            }
        }
        if let Some((ticket, at)) = self.qrd_handover.as_ref() {
            if at.elapsed() < QRD_HANDOVER_KEEP {
                lr.qrd_handover = ticket.clone().into();
            }
        }
        self.qrd_bare_login(&mut lr);
        // Doc 53: we follow a session that a macOS host's broker moves to
        // another GUI session (Misc.qrd_session_resumed).
        lr.qrd_caps |= QRD_CAP_SESSION_RESUME;
        // Only `Remote` with this type of connection reports.
        if self.conn_type == ConnType::DEFAULT_CONN {
            lr.qrd_caps |= QRD_CAP_HELD;
        }
        if matches!(self.conn_type, ConnType::PORT_FORWARD | ConnType::RDP) {
            lr.qrd_caps |= QRD_CAP_TUNNEL_END | QRD_CAP_TUNNEL_SIGN;
        }
        // QRDesk: tell a macOS peer our display size, so a virtual display
        // it creates for this session matches it.
        if self.conn_type == ConnType::DEFAULT_CONN {
            if let Some(mut cdi) = qrd_client_display_info() {
                // legacy 1.6.0: "connect as second screen". The
                // peer card writes `<placement>|<unix secs>|<allow input>` just
                // before connecting; only a fresh value counts, so a leftover can
                // never turn a later ordinary connection into a second screen.
                //
                // Read it from disk, not from `self.config`: a session window that
                // is reused for the next connection keeps the copy it loaded first,
                // which never sees the request written just before connecting
                // (win-1, 2026-11-30: the second attempt silently connected normally).
                let req = PeerConfig::load(&self.id)
                    .options
                    .get("qrd-second-screen")
                    .cloned()
                    .unwrap_or_default();
                if let Some(placement) = qrd_second_screen_request(&req) {
                    cdi.second_screen = true;
                    cdi.placement = placement;
                    log::info!("connecting as a second screen, placement {}", placement);
                }
                log::info!(
                    "client display {}x{} @{:.2}",
                    cdi.width,
                    cdi.height,
                    cdi.scale
                );
                lr.qrd_client_display = Some(cdi).into();
            }
        }
        log::info!("video ack required: {}", lr.video_ack_required);
        match self.conn_type {
            ConnType::FILE_TRANSFER => lr.set_file_transfer(self.qrd_file_login()),
            ConnType::VIEW_CAMERA => lr.set_view_camera(Default::default()),
            ConnType::PORT_FORWARD | ConnType::RDP => lr.set_port_forward(PortForward {
                host: self.port_forward.0.clone(),
                port: self.port_forward.1,
                ..Default::default()
            }),
            ConnType::TERMINAL => {
                let mut terminal = Terminal::new();
                if !self.qrd_identity.untrusted() {
                    terminal.service_id = self.get_option(self.get_key_terminal_service_id());
                }
                lr.set_terminal(terminal);
            }
            _ => {}
        }

        let mut msg_out = Message::new();
        msg_out.set_login_request(lr);
        msg_out
    }

    pub fn update_supported_decodings(&self) -> Message {
        let decoding = scrap::codec::Decoder::supported_decodings(
            Some(&self.id),
            use_texture_render(),
            self.adapter_luid,
            &self.mark_unsupported,
        );
        let mut misc = Misc::new();
        misc.set_option(OptionMessage {
            supported_decoding: hbb_common::protobuf::MessageField::some(decoding),
            ..Default::default()
        });
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        msg_out
    }

    pub fn restart_remote_device(&self) -> Message {
        let mut misc = Misc::new();
        misc.set_restart_remote_device(true);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        msg_out
    }

    /// Ask the host to log out its user session (qrd_logout.rs).
    pub fn qrd_logout(&self) -> Message {
        let mut misc = Misc::new();
        misc.set_qrd_logout(true);
        let mut msg_out = Message::new();
        msg_out.set_misc(misc);
        msg_out
    }

    pub fn mark_restarting_remote_device(&mut self) {
        self.restarting_remote_device = true;
        self.restart_remote_device_at = Some(Instant::now());
    }

    pub fn clear_restarting_remote_device(&mut self) {
        self.restarting_remote_device = false;
        self.restart_remote_device_at = None;
    }

    pub fn is_restarting_remote_device(&self) -> bool {
        if !self.restarting_remote_device {
            return false;
        }
        // Keep this flag alive for a short grace window instead of clearing it on
        // connection_ready or the first peer bytes. During OS restart the peer can
        // briefly reconnect before the real reboot disconnect, and clearing it too
        // early would let the next disconnect escape the restart flow and fall back
        // to the normal error dialog / manual reconnect path.
        self.restart_remote_device_at
            .map(|started_at| started_at.elapsed() < RESTART_REMOTE_DEVICE_GRACE)
            .unwrap_or(false)
    }

    /// 1.0 b63 (doc 52): the `link` of a "restarting" event: "qrd-switch" while
    /// a host hand-over is under way, so the UI retries sooner than after a
    /// reboot.
    pub fn qrd_restart_link(&self) -> &'static str {
        match self.qrd_handover.as_ref() {
            Some((_, at)) if at.elapsed() < QRD_HANDOVER_KEEP => "qrd-switch",
            _ => "",
        }
    }

    pub fn get_conn_token(&self) -> Option<String> {
        if self.password.is_empty() {
            return None;
        }
        serde_json::to_string(&ConnToken {
            password: self.password.clone(),
            password_source: self.password_source.clone(),
            session_id: self.session_id,
            qrd_wiped: self.qrd_wiped.clone(),
        })
        .ok()
    }

    pub fn get_id(&self) -> &str {
        &self.id
    }

    pub fn get_key_terminal_service_id(&self) -> &'static str {
        if self.is_terminal_admin {
            "terminal-admin-service-id"
        } else {
            "terminal-service-id"
        }
    }
}

/// Media data.
pub enum MediaData {
    VideoQueue,
    /// With the time it was received.
    VideoFrame(Box<VideoFrame>, std::time::Instant),
    AudioFrame(Box<AudioFrame>),
    AudioFormat(AudioFormat),
    Reset,
    RecordScreen(bool),
}

pub type MediaSender = mpsc::Sender<MediaData>;

/// Start video thread.
///
/// # Arguments
///
/// * `video_callback` - The callback for video frame. Being called when a video frame is ready.
pub fn start_video_thread<F, T>(
    session: Session<T>,
    display: usize,
    video_receiver: mpsc::Receiver<MediaData>,
    video_queue: Arc<RwLock<ArrayQueue<(VideoFrame, std::time::Instant)>>>,
    fps: Arc<RwLock<Option<usize>>>,
    chroma: Arc<RwLock<Option<Chroma>>>,
    discard_queue: Arc<RwLock<bool>>,
    video_callback: F,
) where
    F: 'static + FnMut(usize, &mut scrap::ImageRgb, *mut c_void, bool) + Send,
    T: InvokeUiSession,
{
    let mut video_callback = video_callback;
    let mut last_chroma = None;
    let mut last_frame_size: Option<(usize, usize)> = None;
    let is_view_camera = session.is_view_camera();
    let diag = session.lc.read().unwrap().qrd_diag.clone();

    std::thread::spawn(move || {
        #[cfg(windows)]
        sync_cpu_usage();
        get_hwcodec_config();
        let mut video_handler = None;
        let mut count = 0;
        let mut duration = std::time::Duration::ZERO;
        let mut skip_beginning = 0;
        // Decode time, smoothed, published at most twice a second.
        let mut decode_ewma_us: f32 = 0.0;
        let mut decode_published = std::time::Instant::now();
        loop {
            if let Ok(data) = video_receiver.recv() {
                match data {
                    MediaData::VideoFrame(..) | MediaData::VideoQueue => {
                        let (vf, received) = match data {
                            MediaData::VideoFrame(vf, received) => {
                                *discard_queue.write().unwrap() = false;
                                (*vf, received)
                            }
                            MediaData::VideoQueue => {
                                if let Some(vf) = video_queue.read().unwrap().pop() {
                                    if discard_queue.read().unwrap().clone() {
                                        continue;
                                    }
                                    vf
                                } else {
                                    continue;
                                }
                            }
                            _ => {
                                // unreachable!();
                                continue;
                            }
                        };
                        let display = vf.display as usize;
                        let start = std::time::Instant::now();
                        diag.decode_started(display, received);
                        let format = CodecFormat::from(&vf);
                        if video_handler.is_none() {
                            let mut handler = VideoHandler::new(format, display);
                            let record_state = session.lc.read().unwrap().record_state;
                            let record_permission = session.lc.read().unwrap().record_permission;
                            let id = session.lc.read().unwrap().id.clone();
                            if record_state && record_permission {
                                handler.record_screen(true, id, display, is_view_camera);
                            }
                            video_handler = Some(handler);
                        }
                        if let Some(handler) = video_handler.as_mut() {
                            let mut pixelbuffer = true;
                            let mut tmp_chroma = None;
                            let format_changed = handler.decoder.format() != format;
                            match handler.handle_frame(vf, &mut pixelbuffer, &mut tmp_chroma) {
                                Ok(true) => {
                                    video_callback(
                                        display,
                                        &mut handler.rgb,
                                        handler.texture.texture,
                                        pixelbuffer,
                                    );
                                    // Time to first picture: the first decoded frame of this round.
                                    if session.lc.read().unwrap().qrd_ttff.first_decoded.is_none() {
                                        let mut lc = session.lc.write().unwrap();
                                        if lc.qrd_ttff.mark_first_decoded() {
                                            // Info: the one-line per-session summary
                                            // (time to first frame and path; no addresses).
                                            log::info!("{}", lc.qrd_ttff.summary());
                                        }
                                    }
                                    // 1.9 b107: remember the received size.
                                    let size = if pixelbuffer {
                                        (handler.rgb.w, handler.rgb.h)
                                    } else {
                                        (handler.texture.w, handler.texture.h)
                                    };
                                    if size.0 > 0 && last_frame_size != Some(size) {
                                        last_frame_size = Some(size);
                                        session
                                            .lc
                                            .write()
                                            .unwrap()
                                            .qrd_frame_size
                                            .insert(display, size);
                                    }

                                    // chroma
                                    if tmp_chroma.is_some() && last_chroma != tmp_chroma {
                                        last_chroma = tmp_chroma;
                                        *chroma.write().unwrap() = tmp_chroma;
                                    }

                                    // Decode (+ hand-off) time.
                                    let us = start.elapsed().as_micros() as f32;
                                    decode_ewma_us = if decode_ewma_us == 0.0 {
                                        us
                                    } else {
                                        decode_ewma_us * 0.875 + us * 0.125
                                    };
                                    if decode_published.elapsed().as_millis() >= 500 {
                                        decode_published = std::time::Instant::now();
                                        session
                                            .lc
                                            .write()
                                            .unwrap()
                                            .qrd_decode_us
                                            .insert(display, decode_ewma_us as u32);
                                    }

                                    // fps calculation
                                    fps_calculate(
                                        &mut skip_beginning,
                                        &fps,
                                        format_changed,
                                        start.elapsed(),
                                        &mut count,
                                        &mut duration,
                                    );
                                }
                                Err(e) => {
                                    // This is a simple workaround.
                                    //
                                    // I only see the following error:
                                    // FailedCall("errcode=1 scrap::common::vpxcodec:libs\\scrap\\src\\common\\vpxcodec.rs:433:9")
                                    // When switching from all displays to one display, the error occurs.
                                    // eg:
                                    // 1. Connect to a device with two displays (A and B).
                                    // 2. Switch to display A. The error occurs.
                                    // 3. If the error does not occur. Switch from A to display B. The error occurs.
                                    //
                                    // to-do: fix the error
                                    log::error!("handle video frame error, {}", e);
                                    session.refresh_video(display as _);
                                }
                                _ => {}
                            }
                        }

                        // check invalid decoders
                        let mut should_update_supported = false;
                        if let Some(handler) = video_handler.as_mut() {
                            if !handler.decoder.valid()
                                || handler.fail_counter >= MAX_DECODE_FAIL_COUNTER
                            {
                                let mut lc = session.lc.write().unwrap();
                                let format = handler.decoder.format();
                                if !lc.mark_unsupported.contains(&format) {
                                    lc.mark_unsupported.push(format);
                                    should_update_supported = true;
                                    log::info!("mark {format:?} decoder as unsupported, valid:{}, fail_counter:{}, all unsupported:{:?}", handler.decoder.valid(), handler.fail_counter, lc.mark_unsupported);
                                }
                            }
                        }
                        if should_update_supported {
                            session.send(Data::Message(
                                session.lc.read().unwrap().update_supported_decodings(),
                            ));
                        }
                    }
                    MediaData::Reset => {
                        if let Some(handler) = video_handler.as_mut() {
                            handler.reset(None);
                        }
                    }
                    MediaData::RecordScreen(start) => {
                        let id = session.lc.read().unwrap().id.clone();
                        if let Some(handler) = video_handler.as_mut() {
                            handler.record_screen(start, id, display, is_view_camera);
                        }
                    }
                    _ => {}
                }
            } else {
                break;
            }
        }
        log::info!("Video decoder loop exits");
    });
}

/// Start an audio thread
/// Return a audio [`MediaSender`]
pub fn start_audio_thread() -> MediaSender {
    let (audio_sender, audio_receiver) = mpsc::channel::<MediaData>();
    std::thread::spawn(move || {
        let mut audio_handler = AudioHandler::default();
        #[cfg(not(target_os = "linux"))]
        let mut checked = std::time::Instant::now();
        loop {
            #[cfg(not(target_os = "linux"))]
            if checked.elapsed() >= OUTPUT_CHECK {
                audio_handler.check_output(std::time::Instant::now());
                checked = std::time::Instant::now();
            }
            #[cfg(not(target_os = "linux"))]
            let received = match audio_receiver.recv_timeout(OUTPUT_CHECK) {
                Err(RecvTimeoutError::Timeout) => continue,
                other => other.ok(),
            };
            #[cfg(target_os = "linux")]
            let received = audio_receiver.recv().ok();
            if let Some(data) = received {
                match data {
                    MediaData::AudioFrame(af) => {
                        audio_handler.handle_frame(*af);
                    }
                    MediaData::AudioFormat(f) => {
                        log::debug!("recved audio format, sample rate={}", f.sample_rate);
                        audio_handler.handle_format(f);
                    }
                    _ => {}
                }
            } else {
                break;
            }
        }
        log::info!("Audio decoder loop exits");
    });
    audio_sender
}

#[inline]
fn fps_calculate(
    skip_beginning: &mut usize,
    fps: &Arc<RwLock<Option<usize>>>,
    format_changed: bool,
    elapsed: std::time::Duration,
    count: &mut usize,
    duration: &mut std::time::Duration,
) {
    if format_changed {
        *count = 0;
        *duration = std::time::Duration::ZERO;
        *skip_beginning = 0;
    }
    // // The first frame will be very slow
    if *skip_beginning < 3 {
        *skip_beginning += 1;
        return;
    }
    *duration += elapsed;
    *count += 1;
    let ms = duration.as_millis();
    if *count % 10 == 0 && ms > 0 {
        *fps.write().unwrap() = Some((*count as usize) * 1000 / (ms as usize));
    }
    // Clear to get real-time fps
    if *count >= 30 {
        *count = 0;
        *duration = Duration::ZERO;
    }
}

/// Runs before the first frame is decoded, so it must not wait: 50 ms each to connect and to be
/// answered. A service that is slower is asked by the thread in the background
/// (`client_get_hwcodec_config_thread`). Asked again for each session until there is a result, since
/// the service may get one later.
///
/// 在解第一帧之前运行，不能久等：连接、应答各 50 毫秒。更慢的服务由后台线程去问。没有结果之前，每个会话都问
/// 一次，因为服务可能稍后才检测出来。
fn get_hwcodec_config() {
    // for sciter and unilink
    #[cfg(feature = "hwcodec")]
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        if !scrap::codec::enable_hwcodec_option() || scrap::hwcodec::HwCodecConfig::already_set() {
            return;
        }
        let start = std::time::Instant::now();
        if let Err(e) = crate::ipc::get_hwcodec_config_from_server(50) {
            log::error!(
                "Failed to get hwcodec config: {e:?}, elapsed: {:?}",
                start.elapsed()
            );
        } else {
            log::info!("{:?} used to get hwcodec config", start.elapsed());
        }
    }
}

#[cfg(windows)]
fn sync_cpu_usage() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let t = std::thread::spawn(do_sync_cpu_usage);
        t.join().ok();
    });
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn do_sync_cpu_usage() {
    use crate::ipc::{connect, Data};
    let start = std::time::Instant::now();
    match connect(50, "").await {
        Ok(mut conn) => {
            if conn.send(&&Data::SyncWinCpuUsage(None)).await.is_ok() {
                if let Ok(Some(data)) = conn.next_timeout(50).await {
                    match data {
                        Data::SyncWinCpuUsage(cpu_usage) => {
                            hbb_common::platform::windows::sync_cpu_usage(cpu_usage);
                        }
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }
    log::info!("{:?} used to sync cpu usage", start.elapsed());
}

/// Handle latency test.
///
/// # Arguments
///
/// * `t` - The latency test message.
/// * `peer` - The peer.
pub async fn handle_test_delay(t: TestDelay, peer: &mut Stream) {
    if !t.from_client {
        let mut msg_out = Message::new();
        msg_out.set_test_delay(t);
        allow_err!(peer.send(&msg_out).await);
    }
}

/// Whether is track pad scrolling.
#[inline]
#[cfg(all(target_os = "macos", not(feature = "flutter")))]
fn check_scroll_on_mac(mask: i32, x: i32, y: i32) -> bool {
    // flutter version we set mask type bit to 4 when track pad scrolling.
    if mask & 7 == crate::input::MOUSE_TYPE_TRACKPAD {
        return true;
    }
    if mask & 3 != crate::input::MOUSE_TYPE_WHEEL {
        return false;
    }
    let btn = mask >> 3;
    if y == -1 {
        btn != 0xff88 && btn != -0x780000
    } else if y == 1 {
        btn != 0x78 && btn != 0x780000
    } else if x != 0 {
        // No mouse support horizontal scrolling.
        true
    } else {
        false
    }
}

/// Send mouse data.
///
/// # Arguments
///
/// * `mask` - Mouse event.
///     * mask = buttons << 3 | type
///     * type, 1: down, 2: up, 3: wheel, 4: trackpad
///     * buttons, 1: left, 2: right, 4: middle
/// * `x` - X coordinate.
/// * `y` - Y coordinate.
/// * `alt` - Whether the alt key is pressed.
/// * `ctrl` - Whether the ctrl key is pressed.
/// * `shift` - Whether the shift key is pressed.
/// * `command` - Whether the command key is pressed.
/// * `interface` - The interface for sending data.
#[inline]
pub fn send_mouse(
    mask: i32,
    x: i32,
    y: i32,
    alt: bool,
    ctrl: bool,
    shift: bool,
    command: bool,
    interface: &impl Interface,
) {
    let mut msg_out = Message::new();
    let mut mouse_event = MouseEvent {
        mask,
        x,
        y,
        ..Default::default()
    };
    if alt {
        mouse_event.modifiers.push(ControlKey::Alt.into());
    }
    if shift {
        mouse_event.modifiers.push(ControlKey::Shift.into());
    }
    if ctrl {
        mouse_event.modifiers.push(ControlKey::Control.into());
    }
    if command {
        mouse_event.modifiers.push(ControlKey::Meta.into());
    }
    #[cfg(all(target_os = "macos", not(feature = "flutter")))]
    if check_scroll_on_mac(mask, x, y) {
        let factor = 3;
        mouse_event.mask = crate::input::MOUSE_TYPE_TRACKPAD;
        mouse_event.x *= factor;
        mouse_event.y *= factor;
    }
    interface.swap_modifier_mouse(&mut mouse_event);
    msg_out.set_mouse_event(mouse_event);
    interface.send(Data::Message(msg_out));
}

#[inline]
pub fn send_pointer_device_event(
    mut evt: PointerDeviceEvent,
    alt: bool,
    ctrl: bool,
    shift: bool,
    command: bool,
    interface: &impl Interface,
) {
    let mut msg_out = Message::new();
    if alt {
        evt.modifiers.push(ControlKey::Alt.into());
    }
    if shift {
        evt.modifiers.push(ControlKey::Shift.into());
    }
    if ctrl {
        evt.modifiers.push(ControlKey::Control.into());
    }
    if command {
        evt.modifiers.push(ControlKey::Meta.into());
    }
    msg_out.set_pointer_device_event(evt);
    interface.send(Data::Message(msg_out));
}

/// Activate OS by sending mouse movement.
///
/// # Arguments
///
/// * `interface` - The interface for sending data.
/// * `send_left_click` - Whether to send a click event.
fn activate_os(interface: &impl Interface, send_left_click: bool) {
    let left_down = MOUSE_BUTTON_LEFT << 3 | MOUSE_TYPE_DOWN;
    let left_up = MOUSE_BUTTON_LEFT << 3 | MOUSE_TYPE_UP;
    let right_down = MOUSE_BUTTON_RIGHT << 3 | MOUSE_TYPE_DOWN;
    let right_up = MOUSE_BUTTON_RIGHT << 3 | MOUSE_TYPE_UP;
    send_mouse(left_up, 0, 0, false, false, false, false, interface);
    std::thread::sleep(Duration::from_millis(50));
    send_mouse(0, 0, 0, false, false, false, false, interface);
    std::thread::sleep(Duration::from_millis(50));
    send_mouse(0, 3, 3, false, false, false, false, interface);
    let (click_down, click_up) = if send_left_click {
        (left_down, left_up)
    } else {
        (right_down, right_up)
    };
    std::thread::sleep(Duration::from_millis(50));
    send_mouse(click_down, 0, 0, false, false, false, false, interface);
    send_mouse(click_up, 0, 0, false, false, false, false, interface);
    /*
    let mut key_event = KeyEvent::new();
    // do not use Esc, which has problem with Linux
    key_event.set_control_key(ControlKey::RightArrow);
    key_event.press = true;
    let mut msg_out = Message::new();
    msg_out.set_key_event(key_event.clone());
    interface.send(Data::Message(msg_out.clone()));
    */
}

/// Who wants the OS password typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrdOsPasswordBy {
    /// Nobody: the "Auto Login" option, after a login.
    Login,
    Click,
    /// A click on "Type it anyway", after the question.
    Confirmed,
}

/// What to do with a request to type the OS password.
#[derive(Debug, PartialEq, Eq)]
enum QrdOsPasswordPlan {
    Nothing,
    /// Wake the screen, nothing is typed.
    Wake,
    /// The host types it if it is locked.
    Ask {
        by_hand: bool,
        anyway: bool,
    },
    /// As ordinary keys, wherever they go.
    Keys,
    /// Ask the user first, or tell why not: the host is too old to check.
    TellOldHost,
}

/// Doc 70 item 1. A host with `qrd_os_pw` checks by itself that a password goes to a lock screen. An
/// older one cannot tell it from other keys, so nothing goes there by itself, and by hand only once
/// the user has agreed in this session.
///
/// 文档 70 第 1 项。带 `qrd_os_pw` 的被控端会自己核对密码是否输进锁屏。旧版被控端分不清密码和普通按键，所以
/// 绝不自动输入；手动输入也要用户在本次会话里先同意过一次。
#[derive(Default)]
pub struct QrdOsPasswordState {
    host_checks: bool,
    old_host_agreed: bool,
    /// The user was told after a login; not again each time the session connects anew.
    old_host_told: bool,
}

impl QrdOsPasswordState {
    /// With every login: the host may have been updated in between.
    pub fn set_host(&mut self, platform_additions: &str) {
        let all: serde_json::Value = serde_json::from_str(platform_additions).unwrap_or_default();
        self.host_checks = all["qrd_os_pw"].as_i64().map_or(false, |v| v >= 1);
    }

    fn plan(&mut self, empty: bool, by: QrdOsPasswordBy) -> QrdOsPasswordPlan {
        use QrdOsPasswordBy::*;
        let by_hand = by != Login;
        if empty {
            return if by == Click {
                QrdOsPasswordPlan::Wake
            } else {
                QrdOsPasswordPlan::Nothing
            };
        }
        if self.host_checks {
            let anyway = by == Confirmed;
            return QrdOsPasswordPlan::Ask { by_hand, anyway };
        }
        self.old_host_agreed |= by == Confirmed;
        if by_hand && self.old_host_agreed {
            QrdOsPasswordPlan::Keys
        } else if by == Login && std::mem::replace(&mut self.old_host_told, true) {
            QrdOsPasswordPlan::Nothing
        } else {
            QrdOsPasswordPlan::TellOldHost
        }
    }
}

/// The only way an OS password leaves for the host. An empty one just wakes the screen, as before.
/// Returns `false` if the host is too old and the user has to be told or asked first.
///
/// 系统密码发往被控端的唯一出口。空密码只唤醒屏幕，与以前相同。被控端太旧、需要先告知或询问用户时返回
/// `false`。
pub fn qrd_send_os_password(p: String, by: QrdOsPasswordBy, interface: &impl Interface) -> bool {
    let lc = interface.get_lch();
    let plan = lc.write().unwrap().qrd_os_password.plan(p.is_empty(), by);
    match plan {
        QrdOsPasswordPlan::Nothing => {}
        QrdOsPasswordPlan::Wake | QrdOsPasswordPlan::Keys => {
            input_os_password(p, true, interface.clone());
        }
        QrdOsPasswordPlan::Ask { by_hand, anyway } => {
            let mut misc = Misc::new();
            misc.set_qrd_os_password(QrdOsPassword {
                password: p,
                by_hand,
                anyway,
                ..Default::default()
            });
            let mut msg = Message::new();
            msg.set_misc(misc);
            interface.send(Data::Message(msg));
        }
        QrdOsPasswordPlan::TellOldHost => return false,
    }
    true
}

/// How the window calls an answer of the host (`qrd_os_password_result`).
pub fn qrd_os_password_result_name(r: &QrdOsPasswordResult) -> &'static str {
    use hbb_common::message_proto::qrd_os_password_result::Result::*;
    match r.result.enum_value() {
        Ok(TYPED) => "typed",
        Ok(NOT_LOCKED) => "not_locked",
        Ok(LOGIN_SCREEN) => "login_screen",
        Ok(SECURE_PROMPT) => "secure_prompt",
        Ok(NOT_ALLOWED) => "not_allowed",
        Ok(BUSY) => "busy",
        // Also one that a later version may add.
        Ok(UNKNOWN) | Ok(UNSET) | Err(_) => "unknown",
    }
}

/// Input the OS's password as ordinary keys. Not to be called directly, see `qrd_send_os_password`.
///
/// # Arguments
///
/// * `p` - The password.
/// * `activate` - Whether to activate OS.
/// * `interface` - The interface for sending data.
fn input_os_password(p: String, activate: bool, interface: impl Interface) {
    std::thread::spawn(move || {
        _input_os_password(p, activate, interface);
    });
}

/// Input the OS's password.
///
/// # Arguments
///
/// * `p` - The password.
/// * `activate` - Whether to activate OS.
/// * `interface` - The interface for sending data.
fn _input_os_password(p: String, activate: bool, interface: impl Interface) {
    let input_password = !p.is_empty();
    if activate {
        // Click event is used to bring up the password input box.
        activate_os(&interface, input_password);
        std::thread::sleep(Duration::from_millis(1200));
    }
    if !input_password {
        return;
    }
    let mut key_event = KeyEvent::new();
    key_event.mode = KeyboardMode::Legacy.into();
    key_event.press = true;
    let mut msg_out = Message::new();
    key_event.set_seq(p);
    msg_out.set_key_event(key_event.clone());
    interface.send(Data::Message(msg_out.clone()));
    key_event.set_control_key(ControlKey::Return);
    msg_out.set_key_event(key_event);
    interface.send(Data::Message(msg_out));
}

#[derive(Copy, Clone)]
struct LoginErrorMsgBox {
    msgtype: &'static str,
    title: &'static str,
    text: &'static str,
    link: &'static str,
    try_again: bool,
}

lazy_static::lazy_static! {
    static ref LOGIN_ERROR_MAP: Arc<HashMap<&'static str, LoginErrorMsgBox>> = {
        use config::LINK_HEADLESS_LINUX_SUPPORT;
        let map = HashMap::from([(LOGIN_SCREEN_WAYLAND, LoginErrorMsgBox{
            msgtype: "error",
            title: "Login Error",
            text: "Login screen using Wayland is not supported",
            link: "https://rustdesk.com/docs/en/manual/linux/#login-screen",
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_SESSION_NOT_READY, LoginErrorMsgBox{
            msgtype: "session-login",
            title: "",
            text: "",
            link: "",
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_XSESSION_FAILED, LoginErrorMsgBox{
            msgtype: "session-re-login",
            title: "",
            text: "",
            link: "",
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_SESSION_ANOTHER_USER, LoginErrorMsgBox{
            msgtype: "info-nocancel",
            title: "another_user_login_title_tip",
            text: "another_user_login_text_tip",
            link: "",
            try_again: false,
        }), (LOGIN_MSG_DESKTOP_XORG_NOT_FOUND, LoginErrorMsgBox{
            msgtype: "info-nocancel",
            title: "xorg_not_found_title_tip",
            text: "xorg_not_found_text_tip",
            link: LINK_HEADLESS_LINUX_SUPPORT,
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_NO_DESKTOP, LoginErrorMsgBox{
            msgtype: "info-nocancel",
            title: "no_desktop_title_tip",
            text: "no_desktop_text_tip",
            link: LINK_HEADLESS_LINUX_SUPPORT,
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_EMPTY, LoginErrorMsgBox{
            msgtype: "session-login-password",
            title: "",
            text: "",
            link: "",
            try_again: true,
        }), (LOGIN_MSG_DESKTOP_SESSION_NOT_READY_PASSWORD_WRONG, LoginErrorMsgBox{
            msgtype: "session-login-re-password",
            title: "",
            text: "",
            link: "",
            try_again: true,
        }), (LOGIN_MSG_NO_PASSWORD_ACCESS, LoginErrorMsgBox{
            msgtype: "wait-remote-accept-nook",
            title: "Prompt",
            text: "Please wait for the remote side to accept your session request...",
            link: "",
            try_again: true,
        })]);
        Arc::new(map)
    };
}

/// Handle login error.
/// Return true if the password is wrong, return false if there's an actual error.
pub fn handle_login_error(
    lc: Arc<RwLock<LoginConfigHandler>>,
    err: &str,
    interface: &impl Interface,
) -> bool {
    if !qrd_identity::password_stands(err) {
        lc.write().unwrap().qrd_identity.set_typed(false);
    }
    if err == LOGIN_MSG_PASSWORD_EMPTY {
        lc.write().unwrap().password = Default::default();
        interface.msgbox("input-password", "Password Required", "", "");
        true
    } else if err == LOGIN_MSG_PASSWORD_WRONG {
        lc.write().unwrap().password = Default::default();
        interface.msgbox("re-input-password", err, "Do you want to enter again?", "");
        true
    } else if err == LOGIN_MSG_2FA_WRONG || err == REQUIRE_2FA {
        let enabled = lc.read().unwrap().get_option("trust-this-device") == "Y";
        if enabled {
            lc.write()
                .unwrap()
                .set_option("trust-this-device".to_string(), "".to_string());
        }
        interface.msgbox("input-2fa", err, "", "");
        true
    } else if LOGIN_ERROR_MAP.contains_key(err) {
        if let Some(msgbox_info) = LOGIN_ERROR_MAP.get(err) {
            interface.msgbox(
                msgbox_info.msgtype,
                msgbox_info.title,
                msgbox_info.text,
                msgbox_info.link,
            );
            msgbox_info.try_again
        } else {
            // unreachable!
            false
        }
    } else {
        if err.contains(SCRAP_X11_REQUIRED) {
            interface.msgbox("error", "Login Error", err, SCRAP_X11_REF_URL);
        } else {
            interface.msgbox("error", "Login Error", err, "");
        }
        false
    }
}

/// Asks `--server` whether it really received this switch-sides code from `id`, and uses it up.
/// Any doubt means no: such a code opens a session without asking.
///
/// 向 `--server` 核实它确实从 `id` 收到过这个切换控制方向的代码，并用掉它。有任何疑问都判“否”，
/// 因为凭这个代码打开会话时不会再询问。
#[cfg(feature = "flutter")]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn consume_local_switch_sides_uuid(id: &str, uuid: &Uuid) -> bool {
    let Ok(mut conn) = crate::ipc::connect(1000, "").await else {
        return false;
    };
    let uuid = uuid.to_string();
    if conn
        .send(&crate::ipc::Data::SwitchSidesUuid(
            uuid.clone(),
            id.to_owned(),
            None,
        ))
        .await
        .is_err()
    {
        return false;
    }
    match conn.next_timeout(1000).await {
        Ok(Some(crate::ipc::Data::SwitchSidesUuid(returned_uuid, returned_id, Some(true)))) => {
            returned_uuid == uuid && returned_id == id
        }
        _ => false,
    }
}

/// Whether a login error says that the device takes no more passwords for now. The texts are those
/// of `Connection::check_failure`, in every version.
///
/// 登录错误是否表示对方暂时不再接受密码。文字与各版本的 `Connection::check_failure` 一致。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn qrd_says_later(err: &str) -> bool {
    err == "Please try 1 minute later" || err.starts_with("Too many wrong attempts")
}

/// Logs in without a password, so that the device asks for one. Not counted there.
///
/// 不带密码登录，让对方来要密码；对方不会计为输错。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn qrd_login_to_be_asked(lc: Arc<RwLock<LoginConfigHandler>>, peer: &mut Stream) {
    send_login(lc, "".to_owned(), "".to_owned(), vec![], peer).await;
}

/// Handle hash message sent by peer.
/// Hash will be used for login.
///
/// # Arguments
///
/// * `lc` - Login config.
/// * `hash` - Hash sent by peer.
/// * `interface` - [`Interface`] for sending data.
/// * `peer` - [`Stream`] for communicating with peer.
pub async fn handle_hash(
    lc: Arc<RwLock<LoginConfigHandler>>,
    password_preset: &str,
    hash: Hash,
    interface: &impl Interface,
    peer: &mut Stream,
) {
    lc.write().unwrap().hash = hash.clone();
    // Doc 72 §2: nothing saved goes to a device whose key has changed; the user types the password.
    // The login goes out all the same, so that somebody at the device can let us in.
    // 文档 72 §2：公钥变了的设备，保存的一切都不发给它，由用户输入密码。登录请求照常发出，对方仍可以点
    // 击同意。
    if lc.read().unwrap().qrd_identity.untrusted() {
        if lc.read().unwrap().is_terminal_admin {
            interface.msgbox("terminal-admin-login-password", "", "", "");
        } else {
            interface.msgbox("input-password", "Password Required", "", "");
            {
                let mut lc = lc.write().unwrap();
                lc.password = Default::default();
                lc.qrd_identity.set_typed(false);
            }
            send_login(lc, "".to_owned(), "".to_owned(), vec![], peer).await;
        }
        return;
    }
    // Take care of password application order

    // switch_uuid
    #[cfg(feature = "flutter")]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let uuid = lc.write().unwrap().switch_uuid.take();
        if let Some(uuid) = uuid {
            {
                let id = lc.read().unwrap().id.clone();
                let uuid = uuid::Uuid::from_str(&uuid).unwrap_or_default();
                if uuid.is_nil() || !consume_local_switch_sides_uuid(&id, &uuid).await {
                    // Doc 43 FL-03: only a link made by somebody else (or one
                    // that took over 10 s) carries such a code. Those are opened
                    // without asking, so do not go on to log in.
                    // 只有别人伪造的链接（或已超过 10 秒的）才会带着无效代码。这类会话打开时不
                    // 询问，所以不再继续登录。
                    log::warn!("Refused an untrusted switch_uuid");
                    interface.msgbox("error", "Connection Error", "Connection not allowed", "");
                    return;
                } else {
                    lc.write().unwrap().allow_switch_back_once();
                    send_switch_login_request(lc.clone(), peer, uuid).await;
                    lc.write().unwrap().password_source = Default::default();
                    return;
                }
            }
        }
    }
    // last password
    let mut password = lc.read().unwrap().password.clone();
    // The password given with "Connect" on this ended session goes first.
    // 对已结束的会话再点“连接”时给的密码优先。
    let requested = lc.write().unwrap().qrd_request_password.take();
    if let Some(requested) = requested {
        let mut hasher = Sha256::new();
        hasher.update(&requested);
        hasher.update(&hash.salt);
        password = hasher.finalize()[..].into();
        lc.write().unwrap().password_source = Default::default();
    }
    // preset password
    if password.is_empty() {
        if !password_preset.is_empty() && !lc.read().unwrap().qrd_preset_void {
            let mut hasher = Sha256::new();
            hasher.update(password_preset);
            hasher.update(&hash.salt);
            let res = hasher.finalize();
            password = res[..].into();
            lc.write().unwrap().password_source = Default::default();
        }
    }
    // shared password
    // Currently it's used only when click shared ab peer card
    let books = lc.read().unwrap().qrd_may_use_books();
    let shared_password = lc.write().unwrap().shared_password.take();
    let shared_password = shared_password.filter(|_| books);
    if let Some(shared_password) = shared_password {
        if !shared_password.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(shared_password.clone());
            hasher.update(&hash.salt);
            let res = hasher.finalize();
            password = res[..].into();
            lc.write().unwrap().password_source = PasswordSource::SharedAb(shared_password);
        }
    }
    // peer config password
    if password.is_empty() {
        password = lc.read().unwrap().config.password.clone();
        if !password.is_empty() {
            lc.write().unwrap().password_source = Default::default();
        }
    }
    // personal ab password
    if password.is_empty() && books {
        try_get_password_from_personal_ab(lc.clone(), &mut password);
    }

    if password.is_empty() && books {
        let p = crate::ui_interface::get_builtin_option(keys::OPTION_DEFAULT_CONNECT_PASSWORD);
        if !p.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(p.clone());
            hasher.update(&hash.salt);
            let res = hasher.finalize();
            password = res[..].into();
            lc.write().unwrap().password_source = PasswordSource::SharedAb(p); // reuse SharedAb here
        }
    }

    lc.write().unwrap().password = password.clone();

    let is_terminal_admin = lc.read().unwrap().is_terminal_admin;
    let is_terminal = lc.read().unwrap().conn_type.eq(&ConnType::TERMINAL);
    if is_terminal && is_terminal_admin {
        if password.is_empty() {
            interface.msgbox("terminal-admin-login-password", "", "", "");
        } else {
            interface.msgbox("terminal-admin-login", "", "", "");
        }
        lc.write().unwrap().hash = hash;
        return;
    }

    let password = if password.is_empty() {
        // login without password, the remote side can click accept
        let has_io_loop = !matches!(
            lc.read().unwrap().conn_type,
            ConnType::PORT_FORWARD | ConnType::RDP
        );
        if has_io_loop && crate::hbbs_http::qrd_auth::signed_in() {
            // Doc 36 A.17: the target may let us in by account; the io loop shows the box
            // if no answer has come by then. Port forwarding has a loop of its own without
            // that check, so it asks at once.
            lc.write().unwrap().qrd_password_prompt_at =
                Some(Instant::now() + QRD_PASSWORD_PROMPT_DELAY);
        } else {
            interface.msgbox("input-password", "Password Required", "", "");
        }
        Vec::new()
    } else {
        qrd_h2(&lc.read().unwrap(), &password, &hash)
    };

    let is_terminal = lc.read().unwrap().conn_type.eq(&ConnType::TERMINAL);
    let (os_username, os_password) = if is_terminal {
        ("".to_owned(), "".to_owned())
    } else {
        (
            lc.read().unwrap().get_option("os-username"),
            lc.read().unwrap().get_option("os-password"),
        )
    };

    send_login(lc.clone(), os_username, os_password, password, peer).await;
    lc.write().unwrap().hash = hash;
}

/// The login proof from h1: sha256(h1 ‖ challenge), or on the encrypted LAN
/// port when the peer asks for it, the proof bound to the handshake
/// (doc 30 §2.2 E2).
///
/// 由 h1 算登录证明：sha256(h1 ‖ 挑战)；走局域网加密端口且对端要求时，改用与握手绑定的证明（文
/// 档 30 §2.2 E2）。
fn qrd_h2(lc: &LoginConfigHandler, h1: &[u8], hash: &Hash) -> Vec<u8> {
    if let (Some(lan), true) = (lc.qrd_lan.as_ref(), hash.qrd_lan_bind) {
        return crate::qrd_lan::bound_h2(h1, hash.challenge.as_bytes(), &lan.bind).to_vec();
    }
    let mut hasher = Sha256::new();
    hasher.update(h1);
    hasher.update(&hash.challenge);
    hasher.finalize()[..].into()
}

/// Uses the password hash kept in the personal address book, only while the book on disk
/// belongs to the account signed in now.
///
/// 使用个人地址簿里保存的密码散列；仅当磁盘上的地址簿属于当前登录的账号时才用。
#[inline]
fn try_get_password_from_personal_ab(lc: Arc<RwLock<LoginConfigHandler>>, password: &mut Vec<u8>) {
    let access_token = LocalConfig::get_option("access_token");
    let ab = config::Ab::load();
    if !access_token.is_empty() && access_token == ab.access_token {
        let id = lc.read().unwrap().id.clone();
        if let Some(ab) = ab.ab_entries.iter().find(|a| a.personal()) {
            if let Some(p) = ab
                .peers
                .iter()
                .find_map(|p| if p.id == id { Some(p) } else { None })
            {
                if let Ok(hash_password) = base64::decode(p.hash.clone(), base64::Variant::Original)
                {
                    if !hash_password.is_empty() {
                        *password = hash_password.clone();
                        lc.write().unwrap().password_source =
                            PasswordSource::PersonalAb(hash_password);
                    }
                }
            }
        }
    }
}

/// Send login message to peer.
///
/// # Arguments
///
/// * `lc` - Login config.
/// * `os_username` - OS username.
/// * `os_password` - OS password.
/// * `password` - Password.
/// * `peer` - [`Stream`] for communicating with peer.
async fn send_login(
    lc: Arc<RwLock<LoginConfigHandler>>,
    os_username: String,
    os_password: String,
    password: Vec<u8>,
    peer: &mut Stream,
) {
    let (mut msg_out, challenge) = {
        let lc = lc.read().unwrap();
        (
            lc.create_login_msg(os_username, os_password, password),
            lc.hash.challenge.clone(),
        )
    };
    qrd_same_sig_from_server(&mut msg_out, &challenge).await;
    allow_err!(peer.send(&msg_out).await);
}

/// 1.0 b60: the same-account signature must be made with the key the ID server
/// holds for this device, which is the key of `--server` (it registers it). This
/// process's copy can be stale -- on macOS the main window syncs the config from
/// `--server` only when it starts, while `--server` follows the root service --
/// and a stale key turns every same-account login into a password prompt. So
/// ask `--server` to sign; keep our own signature when it does not answer.
///
/// 同账号签名必须用 ID 服务器登记的本设备密钥，也就是 `--server` 的密钥（由它登记）。本进程的副
/// 本可能过期：macOS 的主窗口只在启动时从 `--server` 同步配置，而 `--server` 跟随 root 服务；用
/// 过期密钥会让每次同账号登录都变成要密码。所以请 `--server` 来签，它没有回应时才用自己的签名。
async fn qrd_same_sig_from_server(msg: &mut Message, challenge: &str) {
    let Some(message::Union::LoginRequest(lr)) = msg.union.as_mut() else {
        return;
    };
    // Empty: no same-account proof is due on this login (see create_login_msg).
    if lr.qrd_same_sig.is_empty() || challenge.is_empty() {
        return;
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Some(sig) = crate::ipc::qrd_same_sig(&lr.username, challenge).await {
        if sig[..] != lr.qrd_same_sig[..] {
            log::warn!(
                "device key here differs from the one --server registered: signed by --server"
            );
        }
        lr.qrd_same_sig = sig.into();
    }
}

/// Handle login request made from ui.
///
/// # Arguments
///
/// * `lc` - Login config.
/// * `os_username` - OS username.
/// * `os_password` - OS password.
/// * `password` - Password.
/// * `remember` - Whether to remember password.
/// * `peer` - [`Stream`] for communicating with peer.
pub async fn handle_login_from_ui(
    lc: Arc<RwLock<LoginConfigHandler>>,
    os_username: String,
    os_password: String,
    password: String,
    remember: bool,
    peer: &mut Stream,
) {
    let typed_before = lc.read().unwrap().qrd_identity.typed();
    let mut hash_password =
        if password.is_empty() && !typed_before && lc.read().unwrap().qrd_identity.untrusted() {
            Vec::new()
        } else if password.is_empty() {
            let mut password2 = lc.read().unwrap().password.clone();
            if password2.is_empty() && !lc.read().unwrap().qrd_identity.untrusted() {
                password2 = lc.read().unwrap().config.password.clone();
                if !password2.is_empty() {
                    lc.write().unwrap().password_source = Default::default();
                }
            }
            password2
        } else {
            lc.write().unwrap().password_source = Default::default();
            let mut hasher = Sha256::new();
            hasher.update(password);
            hasher.update(&lc.read().unwrap().hash.salt);
            let res = hasher.finalize();
            lc.write().unwrap().remember = remember;
            lc.write().unwrap().qrd_identity.set_typed(true);
            res[..].into()
        };
    lc.write().unwrap().password = hash_password.clone();
    let untrusted = lc.read().unwrap().qrd_identity.untrusted();
    if !(untrusted && hash_password.is_empty()) {
        let lc = lc.read().unwrap();
        hash_password = qrd_h2(&lc, &hash_password, &lc.hash);
    }

    send_login(lc.clone(), os_username, os_password, hash_password, peer).await;
}

async fn send_switch_login_request(
    lc: Arc<RwLock<LoginConfigHandler>>,
    peer: &mut Stream,
    uuid: Uuid,
) {
    let mut msg_out = Message::new();
    msg_out.set_switch_sides_response(SwitchSidesResponse {
        uuid: Bytes::from(uuid.as_bytes().to_vec()),
        lr: hbb_common::protobuf::MessageField::some(
            lc.read()
                .unwrap()
                .create_login_msg("".to_owned(), "".to_owned(), vec![])
                .login_request()
                .to_owned(),
        ),
        ..Default::default()
    });
    allow_err!(peer.send(&msg_out).await);
}

/// Interface for client to send data and commands.
#[async_trait]
pub trait Interface: Send + Clone + 'static + Sized {
    /// Send message data to remote peer.
    fn send(&self, data: Data);
    fn msgbox(&self, msgtype: &str, title: &str, text: &str, link: &str);
    fn handle_login_error(&self, err: &str) -> bool;
    fn handle_peer_info(&self, pi: PeerInfo);
    fn set_multiple_windows_session(&self, sessions: Vec<WindowsSession>);
    fn on_error(&self, err: &str) {
        self.msgbox("error", "Error", err, "");
    }
    async fn handle_hash(&self, pass: &str, hash: Hash, peer: &mut Stream);
    async fn handle_login_from_ui(
        &self,
        os_username: String,
        os_password: String,
        password: String,
        remember: bool,
        peer: &mut Stream,
    );
    async fn handle_test_delay(&self, t: TestDelay, peer: &mut Stream);

    /// Doc 44: how the session (or tunnel) is encrypted, for the window:
    /// "new", "old" (version 1) or "none".
    fn qrd_encryption(&self, _state: &str) {}

    fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>>;

    fn get_id(&self) -> String {
        self.get_lch().read().unwrap().id.clone()
    }

    /// See [`LoginConfigHandler::qrd_relay_only`].
    fn qrd_relay_only(&self) -> bool {
        self.get_lch().read().unwrap().qrd_relay_only()
    }

    /// Whether to do without punching and calling the peer's addresses: relay only, or a WebSocket
    /// or a proxy, over which that does not work. Those two leave the private addresses a device
    /// offers together with a relay.
    ///
    /// 是否不打洞、不直接连对端地址：只许走中继，或者用了 WebSocket、代理（经它们打不了洞）。后两种情况下，
    /// 被控端随中继一起给出的内网地址仍可使用。
    fn is_force_relay(&self) -> bool {
        self.qrd_relay_only() || qrd_relay_wish::no_punching()
    }

    fn get_switch_code(&self) -> String {
        match self.get_lch().read().unwrap().switch_uuid.clone() {
            Some(u) if !u.is_empty() => {
                use hbb_common::sodiumoxide::crypto::hash::sha256;
                crate::encode64(sha256::hash(u.as_bytes()).0)
            }
            _ => String::new(),
        }
    }

    fn swap_modifier_mouse(&self, _msg: &mut hbb_common::protos::message::MouseEvent) {}

    fn update_direct(&self, direct: Option<bool>) {
        self.get_lch().write().unwrap().direct = direct;
    }

    fn update_received(&self, received: bool) {
        self.get_lch().write().unwrap().received = received;
    }

    fn on_establish_connection_error(&self, err: String) {
        let title = "Connection Error";
        let text = err.to_string();
        let lch = self.get_lch();
        let (is_restarting, direct, received, link) = {
            let lc = lch.read().unwrap();
            (
                lc.is_restarting_remote_device(),
                lc.direct,
                lc.received,
                lc.qrd_restart_link(),
            )
        };
        if is_restarting {
            log::info!("Restart remote device, suppress connection error: {err}");
            // Flutter treats this as a reconnect control event. The text is kept
            // for legacy UI and existing translation reuse.
            self.msgbox(
                "restarting",
                "Restarting remote device",
                "Connection in progress. Please wait.",
                link,
            );
            return;
        }

        // Doc 30 (b50), server mode: the device is in the LAN discovery
        // cache with the encrypted port: offer it (never automatic).
        // It would go round the relay the user insists on, and hide why there is none.
        // 用户要求只走中继时不提示：那会绕过这个要求，也会盖住“没有中继”的原因。
        if !received && !self.qrd_relay_only() {
            if let Some(addr) = crate::qrd_lan::offer_for(&self.get_id()) {
                log::info!("qrd_lan: connection by ID failed ({err}); offering {addr}");
                let why = err.replace(['{', '}'], "");
                self.msgbox(
                    "qrd-lan-offer",
                    title,
                    &format!("qrd_lan_offer_text {{{why}}}"),
                    &addr,
                );
                return;
            }
        }

        let mut relay_hint = false;
        let mut relay_hint_type = "relay-hint";
        // force relay
        let errno = errno::errno().0;
        log::error!("Connection closed: {err}({errno})");
        if direct == Some(true)
            && ((cfg!(windows) && (errno == 10054 || err.contains("10054")))
                || (!cfg!(windows) && (errno == 104 || err.contains("104")))
                || (!err.contains("Failed") && err.contains("deadline")))
        // deadline: https://github.com/rustdesk/rustdesk-server-pro/discussions/325, most likely comes from secure tcp timeout
        {
            relay_hint = true;
            if !received {
                relay_hint_type = "relay-hint2"
            }
        }

        // relay-hint
        if cfg!(feature = "flutter") && relay_hint {
            self.msgbox(relay_hint_type, title, &text, "");
        } else {
            self.msgbox("error", title, &text, "");
        }
    }
}

/// Data used by the client interface.
#[derive(Clone)]
pub enum Data {
    Close,
    RejectInsecureConnection,
    Login((String, String, String, bool)),
    /// The same for all ports of a port forward, numbered (`qrd_tunnel_state::Logins`).
    TunnelLogin(u64, (String, String, String, bool)),
    Message(Message),
    SendFiles((i32, JobType, String, String, i32, bool, bool)),
    RemoveDirAll((i32, String, bool, bool)),
    ConfirmDeleteFiles((i32, i32)),
    SetNoConfirm(i32),
    RemoveDir((i32, String)),
    RemoveFile((i32, String, i32, bool)),
    CreateDir((i32, String, bool)),
    CancelJob(i32),
    RemovePortForward(i32),
    AddPortForward((i32, String, i32)),
    #[cfg(all(target_os = "windows", not(feature = "flutter")))]
    ToggleClipboardFile,
    NewRDP,
    SetConfirmOverrideFile((i32, i32, bool, bool, bool)),
    AddJob((i32, JobType, String, String, i32, bool, bool)),
    ResumeJob((i32, bool)),
    RecordScreen(bool),
    ElevateDirect,
    ElevateWithLogon(String, String),
    NewVoiceCall,
    CloseVoiceCall,
    ContinueInsecureConnection,
    /// Whether to go on with a device whose key has changed. Not the answer above: another port of
    /// a tunnel may be asking the other question at the same time.
    ///
    /// 设备公钥变了，是否继续。与上面的回答分开：同一隧道的另一个端口可能正在问另一个问题。
    QrdIdentityAnswer(qrd_identity::Answer),
    ResetDecoder(Option<usize>),
    RenameFile((i32, String, String, bool)),
    TakeScreenshot((i32, String)),
}

/// QRD (doc 29c C-1, decision 2): why a session has no end-to-end encryption.
///
/// 会话为什么没有端到端加密。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrdInsecure {
    /// Connected by IP or domain:port, without the server: never encrypted.
    ///
    /// 用 IP 或 域名:端口 直连，不经服务器，从不加密。
    DirectIp,
    /// Through the server with its key set, but the peer's key could not be
    /// verified (no signed key from the server, a bad signature, or a peer
    /// that signed with another key): a man-in-the-middle is possible.
    ///
    /// 经服务器连接且设了服务器公钥，但无法核实对端公钥（服务器没给签名、签名不对，或对端用了别
    /// 的密钥）：可能存在中间人。
    Unverified,
}

impl QrdInsecure {
    /// Which prompt a connection needs, if any.
    pub fn of(secured: bool, direct_ip: bool) -> Option<Self> {
        match (secured, direct_ip) {
            (true, _) => None,
            (false, true) => Some(Self::DirectIp),
            (false, false) => Some(Self::Unverified),
        }
    }

    pub fn tip(self) -> &'static str {
        match self {
            Self::DirectIp => "qrd_direct_ip_plaintext_tip",
            Self::Unverified => "qrd_e2ee_unverified_tip",
        }
    }
}

/// Unverified fallbacks since this process started (decision 2: count them
/// for a while before deciding whether to refuse them outright).
static QRD_UNVERIFIED_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Ask whether to go on without end-to-end encryption. The Flutter dialog's
/// default (Enter, Esc, closing it) is "Disconnect"; "Continue" is the
/// outlined secondary button.
///
/// 询问是否在没有端到端加密的情况下继续。对话框的默认动作（回车、Esc、关闭）是“断开”。会话被关
/// 闭或通道断开也按“不继续”处理。
pub async fn confirm_insecure_connection(
    interface: &impl Interface,
    receiver: &mut UnboundedReceiver<Data>,
    kind: QrdInsecure,
) -> bool {
    let id = interface.get_id();
    match kind {
        QrdInsecure::DirectIp => {
            log::warn!("qrd-insecure: direct IP connection to {id} is not encrypted; asking")
        }
        QrdInsecure::Unverified => {
            let n = QRD_UNVERIFIED_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            log::warn!(
                "qrd-insecure: end-to-end encryption with {id} could not be verified \
                 (#{n} since start); asking"
            );
        }
    }
    interface.msgbox(
        "insecure-connection-nocancel-hasclose",
        "Insecure Connection",
        kind.tip(),
        "",
    );
    let mut go_on = false;
    while let Some(data) = receiver.recv().await {
        match data {
            Data::ContinueInsecureConnection => {
                go_on = true;
                break;
            }
            Data::RejectInsecureConnection => break,
            Data::Close => break,
            _ => {}
        }
    }
    log::info!(
        "qrd-insecure: {:?} connection to {id}: {}",
        kind,
        if go_on { "continued" } else { "disconnected" }
    );
    go_on
}

/// Error key shown when a direct IP (or host:port) connection gets no answer.
pub const QRD_DIRECT_UNREACHABLE: &str = "qrd_direct_ip_unreachable";

/// A direct connection failed before any data: most often the other device
/// has "Enable direct IP access" off (nothing listens), the address is wrong,
/// or a firewall drops the port. The message says so instead of "try later";
/// `{addr}` becomes the translation's placeholder.
pub fn qrd_direct_unreachable(addr: &str, e: impl std::fmt::Display) -> hbb_common::anyhow::Error {
    log::warn!("direct connection to {addr} failed: {e}");
    anyhow!("{QRD_DIRECT_UNREACHABLE} {{{addr}}}")
}

/// Doc 30 (b50): nothing secure (nor plaintext, without a typed port)
/// answered at a LAN address.
pub const QRD_LAN_UNREACHABLE: &str = "qrd_lan_unreachable";
/// Doc 30 (b50): the device presented another key than the one pinned for
/// its ID; `{id}` follows.
///
/// 设备出示的公钥与该 ID 已绑定的不同；后面跟 `{id}`。
pub const QRD_LAN_KEY_CHANGED: &str = "qrd_lan_key_changed";

pub fn qrd_lan_unreachable(addr: &str, e: impl std::fmt::Display) -> hbb_common::anyhow::Error {
    log::warn!("LAN connection to {addr} failed: {e}");
    anyhow!("{QRD_LAN_UNREACHABLE} {{{addr}}}")
}

/// Doc 30 (b50) TOFU: a LAN device seen for the first time is used only
/// after the user compared its fingerprint (default: disconnect); a known
/// one is refreshed. True to go on.
///
/// 首次见到的局域网设备，要用户比对指纹后才使用（默认断开），认可后记下它的公钥；已知设备只刷新
/// 记录；公钥变了一律拒绝。返回真才继续。
pub async fn confirm_lan_device(
    interface: &impl Interface,
    receiver: &mut UnboundedReceiver<Data>,
) -> bool {
    let Some(lan) = interface.get_lch().read().unwrap().qrd_lan.clone() else {
        return true;
    };
    match lan.check {
        crate::qrd_lan::PinCheck::Known => {
            lan.remember();
            return true;
        }
        crate::qrd_lan::PinCheck::Changed { .. } => return false,
        crate::qrd_lan::PinCheck::New => {}
    }
    log::info!(
        "qrd_lan: new device {} at {}, asking about fingerprint {}",
        lan.id,
        lan.addr,
        crate::qrd_lan::fp_hex(&lan.device_pk)
    );
    interface.msgbox(
        "insecure-connection-qrd-lan-fp",
        &format!("qrd_lan_fp_title {{{}}}", lan.id),
        &format!("qrd_lan_fp_new {{{}}}", lan.fingerprint()),
        "",
    );
    let mut go_on = false;
    while let Some(data) = receiver.recv().await {
        match data {
            Data::ContinueInsecureConnection => {
                go_on = true;
                break;
            }
            Data::RejectInsecureConnection | Data::Close => break,
            _ => {}
        }
    }
    if go_on {
        lan.remember();
    }
    log::info!(
        "qrd_lan: device {} {}",
        lan.id,
        if go_on {
            "pinned"
        } else {
            "not trusted, disconnected"
        }
    );
    go_on
}

/// QRD (doc 29c C-3): connecting through a server needs its key; without one there is no way to
/// verify the peer and the connection would be plaintext. Direct IP connections never reach the
/// server and are not affected.
///
/// 经服务器连接必须有服务器公钥，否则无法核实对端，连接会是明文。直连 IP 不经过服务器，不受影
/// 响。
pub fn qrd_server_key_missing(direct_ip: bool, key: &str) -> bool {
    !direct_ip && key.trim().is_empty()
}

/// Keycode for key events.
#[derive(Clone, Debug)]
pub enum Key {
    ControlKey(ControlKey),
    Chr(u32),
    _Raw(u32),
}

lazy_static::lazy_static! {
    pub static ref KEY_MAP: HashMap<&'static str, Key> =
    [
        ("VK_A", Key::Chr('a' as _)),
        ("VK_B", Key::Chr('b' as _)),
        ("VK_C", Key::Chr('c' as _)),
        ("VK_D", Key::Chr('d' as _)),
        ("VK_E", Key::Chr('e' as _)),
        ("VK_F", Key::Chr('f' as _)),
        ("VK_G", Key::Chr('g' as _)),
        ("VK_H", Key::Chr('h' as _)),
        ("VK_I", Key::Chr('i' as _)),
        ("VK_J", Key::Chr('j' as _)),
        ("VK_K", Key::Chr('k' as _)),
        ("VK_L", Key::Chr('l' as _)),
        ("VK_M", Key::Chr('m' as _)),
        ("VK_N", Key::Chr('n' as _)),
        ("VK_O", Key::Chr('o' as _)),
        ("VK_P", Key::Chr('p' as _)),
        ("VK_Q", Key::Chr('q' as _)),
        ("VK_R", Key::Chr('r' as _)),
        ("VK_S", Key::Chr('s' as _)),
        ("VK_T", Key::Chr('t' as _)),
        ("VK_U", Key::Chr('u' as _)),
        ("VK_V", Key::Chr('v' as _)),
        ("VK_W", Key::Chr('w' as _)),
        ("VK_X", Key::Chr('x' as _)),
        ("VK_Y", Key::Chr('y' as _)),
        ("VK_Z", Key::Chr('z' as _)),
        ("VK_0", Key::Chr('0' as _)),
        ("VK_1", Key::Chr('1' as _)),
        ("VK_2", Key::Chr('2' as _)),
        ("VK_3", Key::Chr('3' as _)),
        ("VK_4", Key::Chr('4' as _)),
        ("VK_5", Key::Chr('5' as _)),
        ("VK_6", Key::Chr('6' as _)),
        ("VK_7", Key::Chr('7' as _)),
        ("VK_8", Key::Chr('8' as _)),
        ("VK_9", Key::Chr('9' as _)),
        ("VK_COMMA", Key::Chr(',' as _)),
        ("VK_SLASH", Key::Chr('/' as _)),
        ("VK_SEMICOLON", Key::Chr(';' as _)),
        ("VK_QUOTE", Key::Chr('\'' as _)),
        ("VK_LBRACKET", Key::Chr('[' as _)),
        ("VK_RBRACKET", Key::Chr(']' as _)),
        ("VK_BACKSLASH", Key::Chr('\\' as _)),
        ("VK_MINUS", Key::Chr('-' as _)),
        ("VK_PLUS", Key::Chr('=' as _)), // it is =, but sciter return VK_PLUS
        ("VK_DIVIDE", Key::ControlKey(ControlKey::Divide)), // numpad
        ("VK_MULTIPLY", Key::ControlKey(ControlKey::Multiply)), // numpad
        ("VK_SUBTRACT", Key::ControlKey(ControlKey::Subtract)), // numpad
        ("VK_ADD", Key::ControlKey(ControlKey::Add)), // numpad
        ("VK_DECIMAL", Key::ControlKey(ControlKey::Decimal)), // numpad
        ("VK_F1", Key::ControlKey(ControlKey::F1)),
        ("VK_F2", Key::ControlKey(ControlKey::F2)),
        ("VK_F3", Key::ControlKey(ControlKey::F3)),
        ("VK_F4", Key::ControlKey(ControlKey::F4)),
        ("VK_F5", Key::ControlKey(ControlKey::F5)),
        ("VK_F6", Key::ControlKey(ControlKey::F6)),
        ("VK_F7", Key::ControlKey(ControlKey::F7)),
        ("VK_F8", Key::ControlKey(ControlKey::F8)),
        ("VK_F9", Key::ControlKey(ControlKey::F9)),
        ("VK_F10", Key::ControlKey(ControlKey::F10)),
        ("VK_F11", Key::ControlKey(ControlKey::F11)),
        ("VK_F12", Key::ControlKey(ControlKey::F12)),
        ("VK_ENTER", Key::ControlKey(ControlKey::Return)),
        ("VK_CANCEL", Key::ControlKey(ControlKey::Cancel)),
        ("VK_BACK", Key::ControlKey(ControlKey::Backspace)),
        ("VK_TAB", Key::ControlKey(ControlKey::Tab)),
        ("VK_CLEAR", Key::ControlKey(ControlKey::Clear)),
        ("VK_RETURN", Key::ControlKey(ControlKey::Return)),
        ("VK_SHIFT", Key::ControlKey(ControlKey::Shift)),
        ("VK_CONTROL", Key::ControlKey(ControlKey::Control)),
        ("VK_MENU", Key::ControlKey(ControlKey::Alt)),
        ("VK_PAUSE", Key::ControlKey(ControlKey::Pause)),
        ("VK_CAPITAL", Key::ControlKey(ControlKey::CapsLock)),
        ("VK_KANA", Key::ControlKey(ControlKey::Kana)),
        ("VK_HANGUL", Key::ControlKey(ControlKey::Hangul)),
        ("VK_JUNJA", Key::ControlKey(ControlKey::Junja)),
        ("VK_FINAL", Key::ControlKey(ControlKey::Final)),
        ("VK_HANJA", Key::ControlKey(ControlKey::Hanja)),
        ("VK_KANJI", Key::ControlKey(ControlKey::Kanji)),
        ("VK_ESCAPE", Key::ControlKey(ControlKey::Escape)),
        ("VK_CONVERT", Key::ControlKey(ControlKey::Convert)),
        ("VK_SPACE", Key::ControlKey(ControlKey::Space)),
        ("VK_PRIOR", Key::ControlKey(ControlKey::PageUp)),
        ("VK_NEXT", Key::ControlKey(ControlKey::PageDown)),
        ("VK_END", Key::ControlKey(ControlKey::End)),
        ("VK_HOME", Key::ControlKey(ControlKey::Home)),
        ("VK_LEFT", Key::ControlKey(ControlKey::LeftArrow)),
        ("VK_UP", Key::ControlKey(ControlKey::UpArrow)),
        ("VK_RIGHT", Key::ControlKey(ControlKey::RightArrow)),
        ("VK_DOWN", Key::ControlKey(ControlKey::DownArrow)),
        ("VK_SELECT", Key::ControlKey(ControlKey::Select)),
        ("VK_PRINT", Key::ControlKey(ControlKey::Print)),
        ("VK_EXECUTE", Key::ControlKey(ControlKey::Execute)),
        ("VK_SNAPSHOT", Key::ControlKey(ControlKey::Snapshot)),
        ("VK_SCROLL", Key::ControlKey(ControlKey::Scroll)),
        ("VK_INSERT", Key::ControlKey(ControlKey::Insert)),
        ("VK_DELETE", Key::ControlKey(ControlKey::Delete)),
        ("VK_HELP", Key::ControlKey(ControlKey::Help)),
        ("VK_SLEEP", Key::ControlKey(ControlKey::Sleep)),
        ("VK_SEPARATOR", Key::ControlKey(ControlKey::Separator)),
        ("VK_NUMPAD0", Key::ControlKey(ControlKey::Numpad0)),
        ("VK_NUMPAD1", Key::ControlKey(ControlKey::Numpad1)),
        ("VK_NUMPAD2", Key::ControlKey(ControlKey::Numpad2)),
        ("VK_NUMPAD3", Key::ControlKey(ControlKey::Numpad3)),
        ("VK_NUMPAD4", Key::ControlKey(ControlKey::Numpad4)),
        ("VK_NUMPAD5", Key::ControlKey(ControlKey::Numpad5)),
        ("VK_NUMPAD6", Key::ControlKey(ControlKey::Numpad6)),
        ("VK_NUMPAD7", Key::ControlKey(ControlKey::Numpad7)),
        ("VK_NUMPAD8", Key::ControlKey(ControlKey::Numpad8)),
        ("VK_NUMPAD9", Key::ControlKey(ControlKey::Numpad9)),
        ("Apps", Key::ControlKey(ControlKey::Apps)),
        ("Meta", Key::ControlKey(ControlKey::Meta)),
        ("RAlt", Key::ControlKey(ControlKey::RAlt)),
        ("RWin", Key::ControlKey(ControlKey::RWin)),
        ("RControl", Key::ControlKey(ControlKey::RControl)),
        ("RShift", Key::ControlKey(ControlKey::RShift)),
        ("CTRL_ALT_DEL", Key::ControlKey(ControlKey::CtrlAltDel)),
        ("LOCK_SCREEN", Key::ControlKey(ControlKey::LockScreen)),
    ].iter().cloned().collect();
}

/// Check if the given message is an error and can be retried.
///
/// # Arguments
///
/// * `msgtype` - The message type.
/// * `title` - The title of the message.
/// * `text` - The text of the message.
#[inline]
pub fn check_if_retry(msgtype: &str, title: &str, text: &str, retry_for_relay: bool) -> bool {
    msgtype == "error"
        && title == "Connection Error"
        && ((text.contains("10054") || text.contains("104")) && retry_for_relay
            || (!text.to_lowercase().contains("offline")
                && !text.to_lowercase().contains("not exist")
                && (!text.to_lowercase().contains("handshake")
                    // https://github.com/snapview/tungstenite-rs/blob/e7e060a89a72cb08e31c25a6c7284dc1bd982e23/src/error.rs#L248
                    || text
                        .to_lowercase()
                        .contains("connection reset without closing handshake") && use_ws())
                && !text.to_lowercase().contains("failed")
                && !text.to_lowercase().contains("resolve")
                && !text.to_lowercase().contains("mismatch")
                && !text.to_lowercase().contains("manually")
                && !text.to_lowercase().contains("restricted")
                && !text.to_lowercase().contains("not allowed")
                // QRD (doc 29c C-3): retrying cannot help until a key is set.
                && !text.contains("qrd_no_server_key")
                // QRD (b49): nothing answers at that address; the user has to act.
                && !text.contains(QRD_DIRECT_UNREACHABLE)
                // Doc 30 (b50): the same for the LAN port, and a changed key.
                && !text.contains(QRD_LAN_UNREACHABLE)
                && !text.contains(QRD_LAN_KEY_CHANGED)))
}

/// Never connects. Upstream keeps a second connection to the ID server while a session lasts and
/// sends the account's access token on it. QRDeskServer has no such feature, but it passes on what
/// the other device put in `RelayResponse.feedback`, so any device could make us do it, and these
/// connections are not encrypted (`secure_tcp`): the token would be readable on the network.
///
/// 从不建立连接。上游会在会话期间另开一条到 ID 服务器的连接，并在上面发送账号的访问令牌。QRDeskServer
/// 没有这项功能，却会原样转发对方设备填的 `RelayResponse.feedback`，任何设备都能借此让本机这样做；而
/// 这些连接不加密（见 `secure_tcp`），令牌在网络上可以被直接读到。
pub async fn hc_connection(
    _feedback: i32,
    _rendezvous_server: String,
    _token: &str,
) -> Option<tokio::sync::mpsc::UnboundedSender<()>> {
    None
}

pub mod peer_online {
    use hbb_common::{
        anyhow::bail,
        config::{Config, CONNECT_TIMEOUT, READ_TIMEOUT},
        log,
        rendezvous_proto::*,
        sleep,
        socket_client::connect_tcp,
        ResultType, Stream,
    };

    /// Asks the ID server which of `ids` are online. `f` gets the ones online, the ones offline,
    /// and whether the server could not be asked; without a connection all count as offline.
    ///
    /// 向 ID 服务端查询 `ids` 是否在线。`f` 得到在线的、离线的，以及是否没问到服务端；连不上时全部
    /// 算作离线。
    pub async fn query_online_states<F: FnOnce(Vec<String>, Vec<String>, bool)>(
        ids: Vec<String>,
        f: F,
    ) {
        let test = false;
        if test {
            sleep(1.5).await;
            let mut onlines = ids;
            let offlines = onlines.drain((onlines.len() / 2)..).collect();
            f(onlines, offlines, false)
        } else {
            let query_timeout = std::time::Duration::from_millis(3_000);
            match query_online_states_(&ids, query_timeout).await {
                Ok(Some((onlines, offlines))) => f(onlines, offlines, false),
                Ok(None) => f(vec![], ids, true),
                Err(e) => {
                    log::debug!("query onlines, {}", &e);
                    f(vec![], vec![], true);
                }
            }
        }
    }

    async fn create_online_stream() -> ResultType<Stream> {
        let (rendezvous_server, _servers, _contained) =
            crate::get_rendezvous_server(READ_TIMEOUT).await;
        let tmp: Vec<&str> = rendezvous_server.split(":").collect();
        if tmp.len() != 2 {
            bail!("Invalid server address: {}", rendezvous_server);
        }
        let port: u16 = tmp[1].parse()?;
        if port == 0 {
            bail!("Invalid server address: {}", rendezvous_server);
        }
        let online_server = format!("{}:{}", tmp[0], port - 1);
        connect_tcp(online_server, CONNECT_TIMEOUT).await
    }

    /// `None`: no connection to the server.
    async fn query_online_states_(
        ids: &Vec<String>,
        timeout: std::time::Duration,
    ) -> ResultType<Option<(Vec<String>, Vec<String>)>> {
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_request(OnlineRequest {
            id: Config::get_id(),
            peers: ids.clone(),
            ..Default::default()
        });

        let mut socket = match create_online_stream().await {
            Ok(s) => s,
            Err(e) => {
                log::debug!("Failed to create peers online stream, {e}");
                return Ok(None);
            }
        };
        // TODO: Use long connections to avoid socket creation
        // If we use a Arc<Mutex<Option<FramedStream>>> to hold and reuse the previous socket,
        // we may face the following error:
        // An established connection was aborted by the software in your host machine. (os error 10053)
        if let Err(e) = socket.send(&msg_out).await {
            log::debug!("Failed to send peers online states query, {e}");
            return Ok(None);
        }
        // Retry for 2 times to get the online response
        for _ in 0..2 {
            if let Some(msg_in) =
                crate::get_next_nonkeyexchange_msg(&mut socket, Some(timeout.as_millis() as _))
                    .await
            {
                match msg_in.union {
                    Some(rendezvous_message::Union::OnlineResponse(online_response)) => {
                        let states = online_response.states;
                        let mut onlines = Vec::new();
                        let mut offlines = Vec::new();
                        for i in 0..ids.len() {
                            // bytes index from left to right
                            let bit_value = 0x01 << (7 - i % 8);
                            if (states[i / 8] & bit_value) == bit_value {
                                onlines.push(ids[i].clone());
                            } else {
                                offlines.push(ids[i].clone());
                            }
                        }
                        return Ok(Some((onlines, offlines)));
                    }
                    _ => {
                        // ignore
                    }
                }
            } else {
                // TODO: Make sure socket closed?
                bail!("Online stream receives None");
            }
        }

        bail!("Failed to query online states, no online response");
    }

    /// Which of `ids` are online, in their order. Unlike `query_online_states` a failure is a
    /// failure: whoever watches a device restart must not take his own dead network for that
    /// device being off (doc 72 §7.7). An answer too short for all of them is none either.
    ///
    /// `ids` 各自是否在线，按原顺序。与 `query_online_states` 不同，没问到就是错误：观察设备重启时，不能把
    /// 本机断网当成对方已关机（文档 72 §7.7）。应答不够长也算没问到。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub async fn qrd_query_online(ids: &[String]) -> ResultType<Vec<bool>> {
        const WAIT_MS: u64 = 3_000;
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_request(OnlineRequest {
            id: Config::get_id(),
            peers: ids.to_vec(),
            ..Default::default()
        });
        let mut socket = create_online_stream().await?;
        socket.send(&msg_out).await?;
        for _ in 0..2 {
            let msg = crate::get_next_nonkeyexchange_msg(&mut socket, Some(WAIT_MS)).await;
            match msg.map(|m| m.union) {
                Some(Some(rendezvous_message::Union::OnlineResponse(r))) => {
                    return qrd_online_bits(&r.states, ids.len());
                }
                Some(_) => {}
                None => break,
            }
        }
        bail!("no answer from the ID server");
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_online_bits(states: &[u8], n: usize) -> ResultType<Vec<bool>> {
        if states.len() * 8 < n {
            bail!("the ID server answered for fewer devices than asked");
        }
        // From left to right in each byte.
        Ok((0..n)
            .map(|i| states[i / 8] & (0x80 >> (i % 8)) != 0)
            .collect())
    }

    /// LOCAL FORK: ask the ID server which devices are registered with it.
    ///
    /// Reuses the same short-lived connection to `port - 1` that the online-state
    /// query uses, so no new port or long-lived socket is involved.
    ///
    /// The key is mandatory: the server refuses the request without a match, and
    /// sending it here is what makes enumeration safe to expose at all. An empty
    /// `key` on the client just means the server will reject us -- which is the
    /// correct outcome, not something to paper over.
    pub async fn list_server_peers(
        timeout: std::time::Duration,
    ) -> ResultType<Vec<hbb_common::rendezvous_proto::PeerBrief>> {
        // The account the roster below belongs to, taken before asking.
        #[cfg(feature = "flutter")]
        let qrd_fp = crate::flutter::qrd_account_fingerprint();
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_list_peers_request(ListPeersRequest {
            id: Config::get_id(),
            licence_key: Config::get_option("key"),
            // When signed in, the server narrows the answer to this account's devices; when
            // not, it returns everything as before, unless it asks for a login.
            // The credential must be read from LocalConfig: signing in writes it with
            // LocalConfig::set_option (hbbs_http/account.rs), to <APP_NAME>_local.toml, while
            // Config::get_option reads <APP_NAME>2.toml, another file. Reading the wrong one
            // always gives an empty string: the device never counts as bound to an account and
            // the grouping silently does nothing.
            // 登录后服务端只返回本账号的设备；未登录时照旧全部返回，除非它要求登录。
            // 凭据必须从 LocalConfig 读：登录是用 LocalConfig::set_option 写的
            // （hbbs_http/account.rs），落在 <APP_NAME>_local.toml；Config::get_option 读的是
            // <APP_NAME>2.toml，是另一个文件。读错的后果是永远拿到空串，设备从来不算绑定过账
            // 号，分组过滤形同虚设。
            account_token: crate::hbbs_http::qrd_auth::rdv_credential(
                crate::hbbs_http::qrd_auth::LIST_TARGET,
            ),
            ..Default::default()
        });

        let mut socket = create_online_stream().await?;
        socket.send(&msg_out).await?;
        for _ in 0..2 {
            let Some(msg_in) =
                crate::get_next_nonkeyexchange_msg(&mut socket, Some(timeout.as_millis() as _))
                    .await
            else {
                bail!("List peers stream receives None");
            };
            match msg_in.union {
                Some(rendezvous_message::Union::ListPeersResponse(resp)) => {
                    if resp.error == "login_required" {
                        // ListPeers needs login: the UI shows a login prompt for this exact string.
                        bail!("login_required");
                    }
                    if !resp.error.is_empty() {
                        bail!("server refused device list: {}", resp.error);
                    }
                    #[cfg(feature = "flutter")]
                    crate::flutter::qrd_note_account_roster(
                        qrd_fp,
                        resp.account_scoped,
                        resp.peers.iter().map(|p| p.id.as_str()),
                    );
                    return Ok(resp.peers);
                }
                // A server that predates this message answers nothing useful; the
                // loop simply runs out and we report it rather than hanging.
                _ => {}
            }
        }
        bail!("Failed to list peers, no response (is the ID server up to date?)");
    }

    #[cfg(test)]
    mod tests {
        use hbb_common::tokio;

        #[test]
        fn qrd_power_online_bits() {
            let bits = super::qrd_online_bits;
            assert_eq!(bits(&[0b1010_0000], 3).unwrap(), [true, false, true]);
            assert_eq!(bits(&[0, 0b1000_0000], 9).unwrap()[8], true);
            assert!(bits(&[0xff], 9).is_err());
            assert!(bits(&[], 1).is_err());
        }

        #[tokio::test]
        async fn test_query_onlines() {
            super::query_online_states(
                vec![
                    "152183996".to_owned(),
                    "165782066".to_owned(),
                    "155323351".to_owned(),
                    "460952777".to_owned(),
                ],
                |onlines: Vec<String>, offlines: Vec<String>, failed: bool| {
                    println!("onlines: {onlines:?}, offlines: {offlines:?}, failed: {failed}");
                },
            )
            .await;
        }
    }
}

async fn test_udp_uat(
    udp_socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    udp_port: Arc<Mutex<u16>>,
    mut stop_udp_rx: oneshot::Receiver<()>,
) -> ResultType<()> {
    let (tx, mut rx) = oneshot::channel::<_>();
    tokio::spawn(async {
        if let Ok(v) = crate::test_nat_ipv4().await {
            tx.send(v).ok();
        }
    });

    let start = Instant::now();
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_test_nat_request(TestNatRequest {
        ..Default::default()
    });
    // Adaptive retry strategy that works within TCP RTT constraints
    // Start with aggressive sending, then back off
    let mut retry_interval = Duration::from_millis(20); // Start fast
    const MAX_INTERVAL: Duration = Duration::from_millis(200);
    let mut packets_sent = 0;

    // Send initial burst to improve reliability
    let data = msg_out.write_to_bytes()?;
    for _ in 0..2 {
        if let Err(e) = udp_socket.send_to(&data, server_addr).await {
            log::warn!("Failed to send initial UDP NAT test packet: {}", e);
        } else {
            packets_sent += 1;
        }
    }
    let mut last_send_time = Instant::now();
    let mut buf = [0u8; 1500];
    // b36: `rx` completes with an error at once since test_nat_ipv4 no longer
    // asks a public STUN server. The old `Ok(..) = &mut rx` branch
    // was disabled only for that one select!; the next loop turn polled the
    // finished receiver again and tokio panicked "called after complete"
    // (panic = abort: the app vanished on every connection whose server
    // answer took longer than the first 20 ms retry tick, e.g. over a VPN).
    let mut rx_done = false;

    loop {
        tokio::select! {
            res = &mut rx, if !rx_done => {
                rx_done = true;
                if let Ok((addr, server)) = res {
                    *udp_port.lock().unwrap() = addr.port();
                    log::debug!("UDP NAT test received response from {}: {}", addr, server);
                    break;
                }
            }
            _ = &mut stop_udp_rx => {
                log::debug!("UDP NAT test received stop signal after {} packets", packets_sent);
                break;
            }
            _ = hbb_common::sleep(retry_interval.as_secs_f32()) => {
                // Adaptive retry: send fewer packets as time goes on
                let elapsed = last_send_time.elapsed();

                if elapsed >= retry_interval {
                    // Send single packet (not double) to reduce network load
                    if let Err(e) = udp_socket.send_to(&data, server_addr).await {
                        log::warn!("Failed to send UDP NAT test retry packet: {}", e);
                    } else {
                        packets_sent += 1;
                    }

                    // Exponentially increase interval to reduce network pressure
                    retry_interval = std::cmp::min(
                        Duration::from_millis((retry_interval.as_millis() as f64 * 1.5) as u64),
                        MAX_INTERVAL
                    );
                    last_send_time = Instant::now();
                }
            }
            res = udp_socket.recv(&mut buf[..]) => {
                match res {
                    Ok(n) => {
                        match RendezvousMessage::parse_from_bytes(&buf[0..n]) {
                            Ok(msg_in) => {
                                if let Some(rendezvous_message::Union::TestNatResponse(response)) = msg_in.union {
                                    *udp_port.lock().unwrap() = response.port as u16;
                                    break;
                                }
                            }
                            Err(e) => {
                                log::warn!("Failed to parse UDP NAT test response: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("UDP NAT test socket error: {}", e);
                    }
                }
            }
        }
    }

    let final_port = *udp_port.lock().unwrap();
    log::debug!(
        "UDP NAT test to {:?} finished: time={:?}, port={}, packets_sent={}, success={}",
        server_addr,
        start.elapsed(),
        final_port,
        packets_sent,
        final_port > 0
    );
    Ok(())
}

#[cfg(test)]
mod qrd_health_check_tests {
    use super::*;

    /// What another device can set must not make us send the account's token anywhere.
    #[tokio::test]
    async fn qrd_feedback_opens_no_connection_with_the_token() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = l.local_addr().unwrap().to_string();
        let kept = hc_connection(7, server, "access-token").await;
        let connected = tokio::time::timeout(Duration::from_millis(300), l.accept()).await;
        assert!(kept.is_none() && connected.is_err());
    }
}

#[cfg(test)]
mod qrd_udp_uat_tests {
    use super::*;

    #[test]
    fn qrd_insecure_prompt_table() {
        // (secured, direct_ip) -> prompt
        let table = [
            (true, false, None),
            (true, true, None),
            (false, true, Some(QrdInsecure::DirectIp)),
            (false, false, Some(QrdInsecure::Unverified)),
        ];
        for (secured, direct, want) in table {
            assert_eq!(QrdInsecure::of(secured, direct), want, "{secured} {direct}");
        }
    }

    #[test]
    fn qrd_server_key_missing_table() {
        let table = [
            (false, "", true),
            (false, "   ", true),
            (false, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false),
            (true, "", false),
            (true, "x", false),
        ];
        for (direct, key, want) in table {
            let got = qrd_server_key_missing(direct, key);
            assert_eq!(got, want, "{direct} {key:?}");
        }
        // Shown without an automatic retry.
        let title = "Connection Error";
        assert!(!check_if_retry("error", title, "qrd_no_server_key", false));
        let e = qrd_direct_unreachable("192.168.1.9:21118", "Failed to connect");
        let text = e.to_string();
        assert_eq!(text, "qrd_direct_ip_unreachable {192.168.1.9:21118}");
        assert!(
            !text.starts_with("Failed"),
            "must not get the generic 'Please try later'"
        );
        assert!(!check_if_retry("error", title, &text, false));
        assert!(!check_if_retry("error", title, &text, true));
        assert!(check_if_retry("error", title, "Timeout", false));
        for relay in [false, true] {
            let text = crate::common::QRD_CLOSE_STOPPED_LOCALLY;
            assert!(!check_if_retry("error", title, text, relay));
        }
    }

    /// b36: a server that is slower than the 20 ms retry tick (here: one that
    /// never answers) used to abort the process on the second loop turn.
    #[tokio::test]
    async fn qrd_udp_uat_survives_a_slow_server() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = silent.local_addr().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = Arc::new(Mutex::new(0u16));
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let t = tokio::spawn(test_udp_uat(sock, server_addr, port.clone(), stop_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!t.is_finished(), "should still be waiting for the server");
        stop_tx.send(()).unwrap();
        t.await.expect("test_udp_uat panicked").unwrap();
        assert_eq!(*port.lock().unwrap(), 0);
    }

    /// The server's answer still sets the port.
    #[tokio::test]
    async fn qrd_udp_uat_takes_the_server_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            if let Ok((_, from)) = server.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut m = RendezvousMessage::new();
                m.set_test_nat_response(TestNatResponse {
                    port: 43210,
                    ..Default::default()
                });
                server
                    .send_to(&m.write_to_bytes().unwrap(), from)
                    .await
                    .ok();
            }
        });
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = Arc::new(Mutex::new(0u16));
        let (_stop_tx, stop_rx) = oneshot::channel::<()>();
        tokio::time::timeout(
            Duration::from_secs(3),
            test_udp_uat(sock, server_addr, port.clone(), stop_rx),
        )
        .await
        .expect("no answer taken")
        .unwrap();
        assert_eq!(*port.lock().unwrap(), 43210);
    }
}

/// QRD (doc 29c C-5): a connection attempt that also says which address it
/// went to, so the path finder can class the session's first path by its
/// address (a private one is same-subnet or routed, not "direct").
async fn with_addr(
    f: impl std::future::Future<Output = ResultType<(Stream, Option<KcpStream>, &'static str)>>,
    addr: Option<SocketAddr>,
) -> ResultType<(Stream, Option<KcpStream>, &'static str, Option<SocketAddr>)> {
    f.await.map(|(s, k, t)| (s, k, t, addr))
}

#[inline]
async fn udp_nat_connect(
    socket: Arc<UdpSocket>,
    typ: &'static str,
    ms_timeout: u64,
) -> ResultType<(Stream, Option<KcpStream>, &'static str)> {
    let tm = Instant::now();
    let peer = socket.peer_addr().ok();
    // b28: UDP / IPv6 outcomes in the release log (were debug only).
    // b28: the punch shares the connect timeout. Alone it gave up only after
    // 20 s, and select_ok in `connect` waits for every attempt to fail before
    // the relay is requested.
    match tokio::time::timeout(
        Duration::from_millis(ms_timeout),
        crate::punch_udp(socket.clone(), false),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            log::info!(
                "{typ} path to {peer:?}: punch failed after {:?}: {err}",
                tm.elapsed()
            );
            return Err(anyhow!(err));
        }
        Err(_) => {
            log::info!("{typ} path to {peer:?}: no packet from the peer within {ms_timeout} ms");
            bail!("{typ} punch timed out");
        }
    }
    let res = KcpStream::connect(socket, Duration::from_millis(ms_timeout))
        .await
        .map_err(|err| {
            log::info!(
                "{typ} path to {peer:?}: punched, KCP handshake failed after {:?}: {err}",
                tm.elapsed()
            );
            anyhow!(err)
        })?;
    log::info!("{typ} path to {peer:?}: connected in {:?}", tm.elapsed());
    Ok((res.1, Some(res.0), typ))
}

/// legacy 1.6.0: placement from a fresh `qrd-second-screen` peer option.
pub fn qrd_second_screen_request(v: &str) -> Option<i32> {
    let mut it = v.split('|');
    let placement: i32 = it.next()?.trim().parse().ok()?;
    let ts: i64 = it.next()?.trim().parse().ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    if (0..=3).contains(&placement) && (now - ts).abs() <= 60 {
        Some(placement)
    } else {
        None
    }
}

/// QRDesk: this machine's main display as logical points plus backing scale, sent in
/// `LoginRequest.qrd_client_display`.
#[cfg(target_os = "macos")]
fn qrd_client_display_info() -> Option<ClientDisplayInfo> {
    let d = scrap::Display::primary().ok()?;
    let scale = d.scale().max(1.0);
    Some(ClientDisplayInfo {
        width: (d.width() as f64 / scale).round() as i32,
        height: (d.height() as f64 / scale).round() as i32,
        scale,
        ..Default::default()
    })
}

#[cfg(windows)]
fn qrd_client_display_info() -> Option<ClientDisplayInfo> {
    use winapi::{
        shared::windef::POINT,
        um::{
            shellscalingapi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI},
            winuser::{GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTOPRIMARY},
        },
    };
    unsafe {
        // SAFETY: plain Win32 queries. The only pointers are to locals that outlive the calls;
        // MONITORINFO is plain data, valid when zeroed, and cbSize is set as the API requires;
        // `mon` was checked for null.
        let mon = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        if mon.is_null() {
            return None;
        }
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(mon, &mut mi) == 0 {
            return None;
        }
        let w = (mi.rcMonitor.right - mi.rcMonitor.left) as f64;
        let h = (mi.rcMonitor.bottom - mi.rcMonitor.top) as f64;
        let (mut dx, mut dy) = (96u32, 96u32);
        let scale = if GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) == 0 && dx > 0 {
            dx as f64 / 96.0
        } else {
            1.0
        };
        // In a per-monitor DPI aware process rcMonitor is in physical pixels.
        Some(ClientDisplayInfo {
            width: (w / scale).round() as i32,
            height: (h / scale).round() as i32,
            scale,
            ..Default::default()
        })
    }
}

#[cfg(target_os = "linux")]
fn qrd_client_display_info() -> Option<ClientDisplayInfo> {
    let d = scrap::Display::primary().ok()?;
    Some(ClientDisplayInfo {
        width: d.width() as i32,
        height: d.height() as i32,
        scale: 1.0,
        ..Default::default()
    })
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn qrd_client_display_info() -> Option<ClientDisplayInfo> {
    // Not available from Rust here; the peer falls back to its default size.
    None
}

#[cfg(test)]
mod qrd_os_password_tests {
    use super::*;

    /// Not a real password.
    const FAKE: &str = "not-a-real-password";

    /// Keeps what would go to the host.
    #[derive(Clone, Default)]
    struct Ui {
        lc: Arc<RwLock<LoginConfigHandler>>,
        sent: Arc<Mutex<Vec<Message>>>,
    }

    #[async_trait]
    impl Interface for Ui {
        fn send(&self, data: Data) {
            if let Data::Message(m) = data {
                self.sent.lock().unwrap().push(m);
            }
        }
        fn msgbox(&self, _: &str, _: &str, _: &str, _: &str) {}
        fn handle_login_error(&self, _: &str) -> bool {
            false
        }
        fn handle_peer_info(&self, _: PeerInfo) {}
        fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
        async fn handle_hash(&self, _: &str, _: Hash, _: &mut Stream) {}
        async fn handle_login_from_ui(
            &self,
            _: String,
            _: String,
            _: String,
            _: bool,
            _: &mut Stream,
        ) {
        }
        async fn handle_test_delay(&self, _: TestDelay, _: &mut Stream) {}
        fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
            self.lc.clone()
        }
    }

    impl Ui {
        fn mouse(&self) -> usize {
            let sent = self.sent.lock().unwrap();
            let is = |m: &&Message| matches!(m.union, Some(message::Union::MouseEvent(_)));
            sent.iter().filter(is).count()
        }

        fn typed(&self) -> Vec<KeyEvent> {
            let sent = self.sent.lock().unwrap();
            let key = |m: &Message| match &m.union {
                Some(message::Union::KeyEvent(k)) => Some(k.clone()),
                _ => None,
            };
            sent.iter().filter_map(key).collect()
        }
    }

    use QrdOsPasswordBy::*;

    const CHECKS: &str = r#"{"qrd_os_pw":1}"#;

    impl Ui {
        fn asked(&self) -> Vec<QrdOsPassword> {
            let sent = self.sent.lock().unwrap();
            let ask = |m: &Message| {
                let has = m.has_misc() && m.misc().has_qrd_os_password();
                has.then(|| m.misc().qrd_os_password().clone())
            };
            sent.iter().filter_map(ask).collect()
        }

        fn host(additions: &str) -> Self {
            let ui = Self::default();
            let lc = ui.lc.clone();
            lc.write().unwrap().qrd_os_password.set_host(additions);
            ui
        }

        /// The keys come from a thread of their own, after more than a second.
        fn wait_for(&self, messages: usize) {
            let start = std::time::Instant::now();
            while self.sent.lock().unwrap().len() < messages {
                assert!(start.elapsed() < Duration::from_secs(20));
                std::thread::sleep(Duration::from_millis(20));
            }
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(self.sent.lock().unwrap().len(), messages);
        }
    }

    #[test]
    fn qrd_os_password_is_left_to_a_host_that_checks() {
        for (by, by_hand, anyway) in [
            (Login, false, false),
            (Click, true, false),
            (Confirmed, true, true),
        ] {
            let ui = Ui::host(CHECKS);
            assert!(qrd_send_os_password(FAKE.into(), by, &ui));
            // Longer than the keys would take.
            std::thread::sleep(Duration::from_millis(1600));
            let asked = ui.asked();
            assert_eq!(asked.len(), 1);
            assert_eq!(asked[0].password, FAKE);
            assert_eq!((asked[0].by_hand, asked[0].anyway), (by_hand, anyway));
            assert_eq!(ui.sent.lock().unwrap().len(), 1, "no keys, no mouse");
        }
    }

    #[test]
    fn qrd_os_password_for_an_old_host_only_once_agreed() {
        for old in [
            "",
            "{}",
            "not json",
            r#"{"qrd_os_pw":0}"#,
            r#"{"qrd_os_pw":"1"}"#,
        ] {
            let ui = Ui::host(old);
            assert!(!qrd_send_os_password(FAKE.into(), Login, &ui));
            assert!(!qrd_send_os_password(FAKE.into(), Click, &ui));
            ui.wait_for(0);
        }
        // Connected again and again: told once, by itself. A click is always answered.
        let ui = Ui::host("");
        let told: Vec<_> = (0..3)
            .map(|_| {
                ui.lc.write().unwrap().qrd_os_password.set_host("");
                !qrd_send_os_password(FAKE.into(), Login, &ui)
            })
            .collect();
        assert_eq!(told, [true, false, false]);
        assert!(!qrd_send_os_password(FAKE.into(), Click, &ui));
        ui.wait_for(0);
        let ui = Ui::host("");
        assert!(qrd_send_os_password(FAKE.into(), Confirmed, &ui));
        ui.wait_for(7);
        assert_eq!((ui.mouse(), ui.typed().len()), (5, 2));
        // No second question in this session, but still nothing by itself.
        assert!(qrd_send_os_password(FAKE.into(), Click, &ui));
        ui.wait_for(14);
        assert!(!qrd_send_os_password(FAKE.into(), Login, &ui));
        ui.wait_for(14);
        assert!(ui.asked().is_empty());
        // Updated meanwhile.
        ui.lc.write().unwrap().qrd_os_password.set_host(CHECKS);
        assert!(qrd_send_os_password(FAKE.into(), Login, &ui));
        ui.wait_for(15);
        assert_eq!(ui.asked().len(), 1);
    }

    /// `model.dart` does this when no picture comes.
    #[test]
    fn qrd_an_empty_os_password_only_wakes_the_screen() {
        for host in ["", CHECKS] {
            let ui = Ui::host(host);
            assert!(qrd_send_os_password(String::new(), Click, &ui));
            ui.wait_for(5);
            assert_eq!(ui.mouse(), 5);
            for by in [Login, Confirmed] {
                assert!(qrd_send_os_password(String::new(), by, &ui));
            }
            ui.wait_for(5);
        }
    }

    #[test]
    fn qrd_os_password_result_names() {
        use qrd_os_password_result::Result as R;
        for (result, name) in [
            (R::TYPED, "typed"),
            (R::NOT_LOCKED, "not_locked"),
            (R::LOGIN_SCREEN, "login_screen"),
            (R::SECURE_PROMPT, "secure_prompt"),
            (R::UNKNOWN, "unknown"),
            (R::NOT_ALLOWED, "not_allowed"),
            (R::BUSY, "busy"),
            (R::UNSET, "unknown"),
        ] {
            let mut r = QrdOsPasswordResult::new();
            r.result = result.into();
            assert_eq!(qrd_os_password_result_name(&r), name);
        }
        let mut later = QrdOsPasswordResult::new();
        later.result = hbb_common::protobuf::EnumOrUnknown::from_i32(99);
        assert_eq!(qrd_os_password_result_name(&later), "unknown");
    }

    /// What doc 70 §1.2 describes: the saved password is given out after every login, and as keys it
    /// goes into whatever has the focus there.
    #[test]
    fn qrd_the_keys_do_not_know_where_they_go() {
        let ui = Ui::default();
        {
            let mut lc = ui.lc.write().unwrap();
            lc.config.lock_after_session_end.v = true;
            for (k, v) in [("auto-login", "Y"), ("os-password", FAKE)] {
                lc.config.options.insert(k.to_owned(), v.to_owned());
            }
        }
        let password = ui.lc.read().unwrap().should_auto_login();
        assert_eq!(password, FAKE);
        _input_os_password(password, true, ui.clone());
        assert_eq!(ui.mouse(), 5);
        let typed = ui.typed();
        assert_eq!(typed.len(), 2);
        assert_eq!(typed[0].seq(), FAKE);
        assert_eq!(typed[1].control_key(), ControlKey::Return);
    }
}
