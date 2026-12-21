use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};

use uuid::Uuid;

use hbb_common::{
    allow_err,
    anyhow::{self, bail},
    config::{
        self, keys::*, option2bool, use_ws, Config, CONNECT_TIMEOUT, REG_INTERVAL, RENDEZVOUS_PORT,
    },
    futures::future::join_all,
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    sleep,
    socket_client::{self, connect_tcp, is_ipv4, new_direct_udp_for, new_udp_for},
    tokio::{self, select, sync::Mutex, time::interval},
    udp::FramedSocket,
    AddrMangle, IntoTargetAddr, ResultType, Stream, TargetAddr,
};

use crate::{
    check_port,
    server::{check_zombie, new as new_server, ConnectionMeta, ServerPtr},
};

type Message = RendezvousMessage;

/// What a signalling message lets the connection it announces do.
///
/// Signalling messages are not authenticated by themselves (UDP ones can be
/// forged by anyone who reaches this socket), so (doc 29 P0-1):
/// - `same_account` stands only with a grant the ID server signed for this
///   device, the named requester and its key, checked against `key=`; and the
///   connection then still needs the requester's own signature at login;
/// - `control_permissions` from the message is ignored: this server never sends
///   it, and honouring it would let a forged message turn on what the local
///   settings turned off.
///
/// 一条信令消息能让它所宣告的连接做什么。
///
/// 信令消息本身没有认证（能向这个套接字发包的人都能伪造 UDP 消息），因此：
/// - `same_account` 只有附带 ID 服务器签发的授权才算数：授权绑定本设备、指明的请求者及其公钥，
///   并用 `key=` 核对；之后登录时仍要请求者自己的签名；
/// - 消息里的 `control_permissions` 一律忽略：本服务端从不发送它，若采信，伪造的消息就能打开本
///   机设置里关掉的权限。
async fn connection_meta(
    _control_permissions: Option<ControlPermissions>,
    controlled_context: Option<ControlledContext>,
    same_account: bool,
    requester_id: String,
    requester_pk: Vec<u8>,
    grant: &[u8],
) -> ConnectionMeta {
    let same_account = same_account && {
        let key = crate::get_key(true).await;
        match qrd_grant_ok(
            &key,
            grant,
            &Config::get_id(),
            &requester_id,
            &requester_pk,
            hbb_common::get_time() / 1000,
        ) {
            Ok(()) => true,
            Err(reason) => {
                log::warn!(
                    "same-account flag for a request from {:?} ignored: {}",
                    requester_id,
                    reason
                );
                false
            }
        }
    };
    ConnectionMeta {
        control_permissions: None,
        controlled_context,
        same_account,
        qrd_requester: if same_account {
            Some((requester_id, requester_pk))
        } else {
            None
        },
        qrd_routed_peer: None,
        qrd_lan_bind: None,
        qrd_broker_resume: false,
    }
}

/// The grant check of [`connection_meta`], with the server key as configured
/// (base64) and the time given.
///
/// [`connection_meta`] 中的授权核对，服务器公钥（base64）和当前时间由参数传入。没有配置公钥时拒
/// 绝。
fn qrd_grant_ok(
    key_b64: &str,
    grant: &[u8],
    local_id: &str,
    requester_id: &str,
    requester_pk: &[u8],
    now: i64,
) -> Result<(), &'static str> {
    let Some(server_pk) = crate::common::get_rs_pk(key_b64) else {
        return Err("no server key configured");
    };
    hbb_common::qrd_grant::verify_grant(
        &server_pk.0,
        grant,
        local_id,
        requester_id,
        requester_pk,
        now,
    )
}

lazy_static::lazy_static! {
    static ref SOLVING_PK_MISMATCH: Mutex<String> = Default::default();
    static ref LAST_MSG: Mutex<(SocketAddr, Instant)> = Mutex::new((SocketAddr::new([0; 4].into(), 0), Instant::now()));
    static ref LAST_RELAY_MSG: Mutex<(SocketAddr, Instant)> = Mutex::new((SocketAddr::new([0; 4].into(), 0), Instant::now()));
}
static SHOULD_EXIT: AtomicBool = AtomicBool::new(false);
static MANUAL_RESTARTED: AtomicBool = AtomicBool::new(false);
static NOT_CONFIGURED_LOGGED: AtomicBool = AtomicBool::new(false);
static SENT_REGISTER_PK: AtomicBool = AtomicBool::new(false);
pub(crate) static NEEDS_DEPLOY: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "android")]
static NOTIFIED_NEEDS_DEPLOY: AtomicBool = AtomicBool::new(false);
// register_pk retry interval (ms) when device is awaiting deployment
const DEPLOY_RETRY_INTERVAL: i64 = 30_000;
lazy_static::lazy_static! {
    static ref LAST_NOT_DEPLOYED_REGISTER: Mutex<Option<Instant>> = Mutex::new(None);
}

// Single source of truth for the "awaiting deployment" backoff. The server has
// already told us this device is not in its db; until the operator runs
// `rustdesk --deploy --token <api_token>` there is no point re-running the
// register path more often than DEPLOY_RETRY_INTERVAL. Gating in the timer
// loops (rather than only inside register_pk) also avoids the
// last_register_sent / fails / latency / UDP-rebind churn the loop would
// otherwise spin on while no response ever comes back.
async fn deploy_register_throttled() -> bool {
    if !NEEDS_DEPLOY.load(Ordering::SeqCst) {
        return false;
    }
    LAST_NOT_DEPLOYED_REGISTER
        .lock()
        .await
        .map(|t| (t.elapsed().as_millis() as i64) < DEPLOY_RETRY_INTERVAL)
        .unwrap_or(false)
}

#[cfg(target_os = "android")]
fn notify_android_needs_deploy() {
    if NOTIFIED_NEEDS_DEPLOY.load(Ordering::SeqCst) {
        return;
    }
    let event = serde_json::json!({ "name": "android_needs_deploy" }).to_string();
    if matches!(
        crate::flutter::push_global_event(crate::flutter::APP_TYPE_MAIN, event),
        Some(true)
    ) {
        NOTIFIED_NEEDS_DEPLOY.store(true, Ordering::SeqCst);
    }
}

#[cfg(target_os = "android")]
pub(crate) fn reset_needs_deploy_notification() {
    NEEDS_DEPLOY.store(false, Ordering::SeqCst);
    NOTIFIED_NEEDS_DEPLOY.store(false, Ordering::SeqCst);
}

#[derive(Clone)]
pub struct RendezvousMediator {
    addr: TargetAddr<'static>,
    host: String,
    host_prefix: String,
    keep_alive: i32,
    /// Nonce of the RegisterPk still to be answered; empty when there is none.
    pk_nonce: Vec<u8>,
    /// This server returns the nonce (doc 43 CC-08).
    nonce_echoed: bool,
}

/// Doc 43 CC-08: whether a RegisterPkResponse answers the request sent with
/// nonce `sent`. Anyone who can reach this device's UDP port can send one, and a
/// forged UUID_MISMATCH would make it give up its ID. A server that does not
/// return nonces (`echoed` false, `got` empty) is recognised by its address; a
/// plain OK is taken from any of its addresses, as it changes nothing here. After a
/// server went back to a version without nonces, its OK still counts.
///
/// 判断一条 RegisterPkResponse 是否是对随机数 `sent` 那次请求的应答。能向本设备 UDP 端口发包的
/// 人都能发这种消息，伪造的 UUID_MISMATCH 会让本机放弃自己的 ID。服务端不回传随机数时（`echoed`
/// 为 false、`got` 为空）按来源地址辨认；单纯的 OK 不改变本机状态，来自哪个地址都接受。服务端退
/// 回到不带随机数的版本后，它的 OK 仍然有效。
fn qrd_pk_answer_valid(
    sent: &[u8],
    got: &[u8],
    echoed: bool,
    from_server: bool,
    is_ok: bool,
) -> bool {
    if sent.is_empty() {
        return false;
    }
    if got.is_empty() {
        return if echoed {
            from_server && is_ok
        } else {
            from_server || is_ok
        };
    }
    got == sent
}

/// QRDesk 1.0 b7: how often the UDP registration is
/// refreshed. Upstream uses REG_INTERVAL (15 s), but the rendezvous server can
/// only reach this device through the NAT mapping the last registration
/// opened, and it forwards a PunchHole exactly once. Measured on the test
/// network (hairpin NAT to the server's public address), that mapping lives
/// 9.5-10 s: a PunchHole arriving 10-15 s after a registration was dropped,
/// and the viewer waited 3 or 9 s for its retry. 4 s stays under that with
/// room for one lost packet; it is one small datagram per device.
///
/// UDP 登记的刷新间隔。上游是 15 秒，但服务端只能经最近一次登记打开的 NAT 映射找到本设备，而且
/// PunchHole 只转发一次；实测映射可能只活约 10 秒，过期后控制端要等几秒重试。4 秒留出了丢一个包
/// 的余量，代价是每台设备一个小数据报。
const QRD_UDP_REG_INTERVAL: i64 = 4_000;

lazy_static::lazy_static! {
    /// When the rendezvous server last answered a registration (UDP loop).
    static ref QRD_LAST_REG_RESP: std::sync::Mutex<Option<Instant>> = Default::default();
}

fn qrd_since_reg() -> String {
    QRD_LAST_REG_RESP
        .lock()
        .ok()
        .and_then(|t| *t)
        .map_or("-".to_owned(), |t| t.elapsed().as_millis().to_string())
}

impl RendezvousMediator {
    pub fn restart() {
        SHOULD_EXIT.store(true, Ordering::SeqCst);
        MANUAL_RESTARTED.store(true, Ordering::SeqCst);
        log::info!("server restart");
    }

    pub async fn start_all() {
        crate::test_nat_type();
        if config::is_outgoing_only() {
            loop {
                sleep(1.).await;
            }
        }
        crate::hbbs_http::sync::start();
        // b45: this device's relay round trips go out with the heartbeat.
        crate::qrd_relay_probe::start();
        #[cfg(target_os = "windows")]
        if crate::platform::is_installed() && crate::is_server() {
            crate::updater::start_auto_update();
        }
        check_zombie();
        let server = if crate::qrd_broker::is_broker() {
            crate::server::new_empty()
        } else {
            new_server()
        };
        crate::server::qrd_register_host_server(&server);
        if config::option2bool("stop-service", &Config::get_option("stop-service")) {
            crate::test_rendezvous_server();
        }
        let server_cloned = server.clone();
        tokio::spawn(async move {
            direct_server(server_cloned).await;
        });
        // Doc 30 (b50): the encrypted LAN listener (LAN mode, or turned on).
        #[cfg(not(target_os = "android"))]
        {
            let server_cloned = server.clone();
            tokio::spawn(async move {
                crate::qrd_lan::listen_loop(server_cloned).await;
            });
        }
        #[cfg(target_os = "android")]
        let start_lan_listening = true;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let start_lan_listening = crate::platform::is_installed();
        if start_lan_listening {
            std::thread::spawn(move || {
                allow_err!(super::lan::start_listening());
            });
        }
        // It is ok to run xdesktop manager when the headless function is not allowed.
        #[cfg(target_os = "linux")]
        if crate::is_server() {
            crate::platform::linux_desktop_manager::start_xdesktop();
        }
        scrap::codec::test_av1();
        *LAST_NOT_DEPLOYED_REGISTER.lock().await = None;
        loop {
            let timeout = Arc::new(RwLock::new(CONNECT_TIMEOUT));
            let conn_start_time = Instant::now();
            *SOLVING_PK_MISMATCH.lock().await = "".to_owned();
            if !config::option2bool("stop-service", &Config::get_option("stop-service"))
                && !crate::platform::installing_service()
            {
                let mut futs = Vec::new();
                let servers = Config::get_rendezvous_servers();
                if servers.is_empty() && !NOT_CONFIGURED_LOGGED.swap(true, Ordering::SeqCst) {
                    // No built-in server: idle until one is configured.
                    log::warn!("rendezvous mediator: no ID server configured");
                } else if !servers.is_empty() {
                    NOT_CONFIGURED_LOGGED.store(false, Ordering::SeqCst);
                }
                SHOULD_EXIT.store(false, Ordering::SeqCst);
                MANUAL_RESTARTED.store(false, Ordering::SeqCst);
                // QRDesk S6b (doc 17 §3.3): with backup ID servers each
                // registration retries on its own, so one server going down
                // does not take the others with it. A single server keeps the
                // upstream behaviour (exit, then the loop below restarts it).
                // 有备用 ID 服务器时，每个登记各自重试，一台停机不会连累其他；只有一台时保持上
                // 游行为（退出后由外层循环重启）。
                let independent = servers.len() > 1;
                for host in servers.clone() {
                    let server = server.clone();
                    let timeout = timeout.clone();
                    if independent {
                        futs.push(tokio::spawn(Self::run_one(server, host)));
                        continue;
                    }
                    futs.push(tokio::spawn(async move {
                        if let Err(err) = Self::start(server, host).await {
                            let err = format!("rendezvous mediator error: {err}");
                            // When user reboot, there might be below error, waiting too long
                            // (CONNECT_TIMEOUT 18s) will make user think there is bug
                            if err.contains("10054") || err.contains("11001") {
                                // No such host is known. (os error 11001)
                                // An existing connection was forcibly closed by the remote host. (os error 10054): also happens for UDP
                                *timeout.write().unwrap() = 3000;
                            }
                            log::error!("{err}");
                        }
                        // SHOULD_EXIT here is to ensure once one exits, the others also exit.
                        SHOULD_EXIT.store(true, Ordering::SeqCst);
                    }));
                }
                join_all(futs).await;
            } else {
                server.write().unwrap().close_connections();
            }
            Config::reset_online();
            let timeout = *timeout.read().unwrap();
            if !MANUAL_RESTARTED.load(Ordering::SeqCst) {
                let elapsed = conn_start_time.elapsed().as_millis() as u64;
                if elapsed < timeout {
                    sleep(((timeout - elapsed) / 1000) as _).await;
                }
            } else {
                // https://github.com/rustdesk/rustdesk/issues/12233
                sleep(0.033).await;
            }
        }
    }

    /// One of several ID servers (S6b): restart its registration after an
    /// error (3 s, growing to 30 s while it keeps failing) until the whole
    /// mediator restarts (`SHOULD_EXIT`: options changed, manual restart).
    ///
    /// 多台 ID 服务器之一：出错后重新登记（3 秒起，持续失败时增到 30 秒），直到整个登记循环重启
    /// （`SHOULD_EXIT`）。
    async fn run_one(server: ServerPtr, host: String) {
        let mut delay = 3_000u64;
        loop {
            let t0 = Instant::now();
            if let Err(err) = Self::start(server.clone(), host.clone()).await {
                log::error!("rendezvous mediator error ({host}): {err}");
            }
            if SHOULD_EXIT.load(Ordering::SeqCst) {
                break;
            }
            if t0.elapsed() > Duration::from_secs(60) {
                delay = 3_000;
            }
            let until = Instant::now() + Duration::from_millis(delay);
            while Instant::now() < until {
                if SHOULD_EXIT.load(Ordering::SeqCst) {
                    return;
                }
                sleep(0.5).await;
            }
            delay = (delay * 2).min(30_000);
        }
    }

    fn get_host_prefix(host: &str) -> String {
        host.split(".")
            .next()
            .map(|x| {
                if x.parse::<i32>().is_ok() {
                    host.to_owned()
                } else {
                    x.to_owned()
                }
            })
            .unwrap_or(host.to_owned())
    }

    pub async fn start_udp(server: ServerPtr, host: String) -> ResultType<()> {
        let host = check_port(&host, RENDEZVOUS_PORT);
        log::info!("start udp: {host}");
        let (mut socket, mut addr) = new_udp_for(&host, CONNECT_TIMEOUT).await?;
        let mut rz = Self {
            addr: addr.clone(),
            host: host.clone(),
            host_prefix: Self::get_host_prefix(&host),
            keep_alive: crate::DEFAULT_KEEP_ALIVE,
            pk_nonce: Vec::new(),
            nonce_echoed: false,
        };

        let mut timer = crate::rustdesk_interval(interval(crate::TIMER_OUT));
        const MIN_REG_TIMEOUT: i64 = 3_000;
        const MAX_REG_TIMEOUT: i64 = 30_000;
        let mut reg_timeout = MIN_REG_TIMEOUT;
        const MAX_FAILS1: i64 = 2;
        const MAX_FAILS2: i64 = 4;
        const DNS_INTERVAL: i64 = 60_000;
        let mut fails = 0;
        let mut last_register_resp: Option<Instant> = None;
        let mut last_register_sent: Option<Instant> = None;
        let mut last_dns_check = Instant::now();
        let mut old_latency = 0;
        let mut ema_latency = 0;
        loop {
            let mut update_latency = || {
                last_register_resp = Some(Instant::now());
                if let Ok(mut t) = QRD_LAST_REG_RESP.lock() {
                    *t = last_register_resp;
                }
                fails = 0;
                reg_timeout = MIN_REG_TIMEOUT;
                let mut latency = last_register_sent
                    .map(|x| x.elapsed().as_micros() as i64)
                    .unwrap_or(0);
                last_register_sent = None;
                if latency < 0 || latency > 1_000_000 {
                    return;
                }
                if ema_latency == 0 {
                    ema_latency = latency;
                } else {
                    ema_latency = latency / 30 + (ema_latency * 29 / 30);
                    latency = ema_latency;
                }
                let mut n = latency / 5;
                if n < 3000 {
                    n = 3000;
                }
                if (latency - old_latency).abs() > n || old_latency <= 0 {
                    Config::update_latency(&host, latency);
                    log::debug!("Latency of {}: {}ms", host, latency as f64 / 1000.);
                    old_latency = latency;
                }
            };
            select! {
                n = socket.next() => {
                    match n {
                        Some(Ok((bytes, from))) => {
                            if let Ok(msg) = Message::parse_from_bytes(&bytes) {
                                let from_server = qrd_is_from(&addr, &from);
                                rz.handle_resp(msg.union, Sink::Framed(&mut socket, &addr), from_server, &server, &mut update_latency).await?;
                            } else {
                                log::debug!("Non-protobuf message bytes received: {:?}", bytes);
                            }
                        },
                        Some(Err(e)) => bail!("Failed to receive next: {}", e),  // maybe socks5 tcp disconnected
                        None => {
                            bail!("Socket receive none. Maybe socks5 server is down.");
                        },
                    }
                },
                _ = timer.tick() => {
                    if SHOULD_EXIT.load(Ordering::SeqCst) {
                        break;
                    }
                    // The server already told us this device is not deployed. Skip
                    // the whole register / fails / latency / UDP-rebind path until
                    // DEPLOY_RETRY_INTERVAL elapses, otherwise the loop spins every
                    // few seconds (log spam + misapplied network-recovery rebind)
                    // until the operator runs `rustdesk --deploy`.
                    if deploy_register_throttled().await {
                        continue;
                    }
                    let now = Some(Instant::now());
                    let expired = last_register_resp.map(|x| x.elapsed().as_millis() as i64 >= QRD_UDP_REG_INTERVAL).unwrap_or(true);
                    let timeout = last_register_sent.map(|x| x.elapsed().as_millis() as i64 >= reg_timeout).unwrap_or(false);
                    // temporarily disable exponential backoff for android before we add wakeup trigger to force connect in android
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if crate::using_public_server() { // only turn on this for public server, may help DDNS self-hosting user.
                        if timeout && reg_timeout < MAX_REG_TIMEOUT {
                            reg_timeout += MIN_REG_TIMEOUT;
                        }
                    }
                    if timeout || (last_register_sent.is_none() && expired) {
                        if timeout {
                            fails += 1;
                            if fails >= MAX_FAILS2 {
                                Config::update_latency(&host, -1);
                                old_latency = 0;
                                if last_dns_check.elapsed().as_millis() as i64 > DNS_INTERVAL {
                                    // in some case of network reconnect (dial IP network),
                                    // old UDP socket not work any more after network recover
                                    if let Some((s, new_addr)) = socket_client::rebind_udp_for(&rz.host).await? {
                                        socket = s;
                                        rz.addr = new_addr.clone();
                                        addr = new_addr;
                                    }
                                    last_dns_check = Instant::now();
                                }
                            } else if fails >= MAX_FAILS1 {
                                Config::update_latency(&host, 0);
                                old_latency = 0;
                            }
                        }
                        rz.register_peer(Sink::Framed(&mut socket, &addr)).await?;
                        last_register_sent = now;
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    async fn handle_resp(
        &mut self,
        msg: Option<rendezvous_message::Union>,
        sink: Sink<'_>,
        from_server: bool,
        server: &ServerPtr,
        update_latency: &mut impl FnMut(),
    ) -> ResultType<()> {
        // Doc 36 A.17: this host process told its connections it is restarting and is about
        // to exit. A controller reconnecting at once must reach the next one, not log in here
        // and be dropped a moment later.
        // 本进程已通知各连接“即将重启”，马上退出。此时立即重连的控制端应连到下一个进程，而不是
        // 登录到这里又随即断开。
        if crate::server::qrd_is_restarting()
            && matches!(
                msg,
                Some(rendezvous_message::Union::PunchHole(_))
                    | Some(rendezvous_message::Union::RequestRelay(_))
                    | Some(rendezvous_message::Union::FetchLocalAddr(_))
            )
        {
            log::info!("restarting: ignoring a connection request");
            return Ok(());
        }
        match msg {
            Some(rendezvous_message::Union::RegisterPeerResponse(rpr)) => {
                update_latency();
                if rpr.request_pk {
                    log::info!("request_pk received from {}", self.host);
                    self.register_pk(sink).await?;
                }
            }
            Some(rendezvous_message::Union::RegisterPkResponse(rpr)) => {
                if !qrd_pk_answer_valid(
                    &self.pk_nonce,
                    &rpr.qrd_nonce,
                    self.nonce_echoed,
                    from_server,
                    rpr.result.enum_value() == Ok(register_pk_response::Result::OK),
                ) {
                    log::debug!("RegisterPkResponse ignored: not the answer to our request");
                    return Ok(());
                }
                self.nonce_echoed |= !rpr.qrd_nonce.is_empty();
                self.pk_nonce.clear();
                update_latency();
                match rpr.result.enum_value() {
                    Ok(register_pk_response::Result::OK) => {
                        Config::set_key_confirmed(true);
                        Config::set_host_key_confirmed(&self.host_prefix, true);
                        *SOLVING_PK_MISMATCH.lock().await = "".to_owned();
                        NEEDS_DEPLOY.store(false, Ordering::SeqCst);
                        #[cfg(target_os = "android")]
                        reset_needs_deploy_notification();
                    }
                    Ok(register_pk_response::Result::UUID_MISMATCH) => {
                        self.handle_uuid_mismatch(sink).await?;
                    }
                    Ok(register_pk_response::Result::NOT_DEPLOYED) => {
                        if !NEEDS_DEPLOY.load(Ordering::SeqCst) {
                            log::warn!("Server requires deployment. Run `rustdesk --deploy --token <api_token>` on this device.");
                        }
                        NEEDS_DEPLOY.store(true, Ordering::SeqCst);
                        // Clear key_confirmed so the UI reflects the truth: this device is
                        // not currently registered. Covers the case where an online device
                        // was deleted by an admin while running.
                        Config::set_key_confirmed(false);
                        Config::set_host_key_confirmed(&self.host_prefix, false);
                        #[cfg(target_os = "android")]
                        notify_android_needs_deploy();
                    }
                    _ => {
                        log::error!("unknown RegisterPkResponse");
                    }
                }
                if rpr.keep_alive > 0 {
                    self.keep_alive = rpr.keep_alive * 1000;
                    log::info!("keep_alive: {}ms", self.keep_alive);
                }
            }
            Some(rendezvous_message::Union::PunchHole(ph)) => {
                // When the request arrived, relative to the last registration (debug only).
                log::debug!(
                    "rendezvous: PunchHole from {:?} (udp_port {}, nat {:?}, force_relay {}), {} ms after last registration",
                    AddrMangle::decode(&ph.socket_addr),
                    ph.udp_port,
                    ph.nat_type.enum_value(),
                    ph.force_relay,
                    qrd_since_reg(),
                );
                let rz = self.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    allow_err!(rz.handle_punch_hole(ph, server).await);
                });
            }
            Some(rendezvous_message::Union::RequestRelay(rr)) => {
                log::debug!(
                    "rendezvous: RequestRelay from {:?}, {} ms after last registration",
                    AddrMangle::decode(&rr.socket_addr),
                    qrd_since_reg(),
                );
                let rz = self.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    allow_err!(rz.handle_request_relay(rr, server).await);
                });
            }
            Some(rendezvous_message::Union::FetchLocalAddr(fla)) => {
                log::debug!(
                    "rendezvous: FetchLocalAddr from {:?}, {} ms after last registration",
                    AddrMangle::decode(&fla.socket_addr),
                    qrd_since_reg(),
                );
                let rz = self.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    allow_err!(rz.handle_intranet(fla, server).await);
                });
            }
            Some(rendezvous_message::Union::ConfigureUpdate(cu)) => {
                let v0 = Config::get_rendezvous_servers();
                Config::set_option(
                    "rendezvous-servers".to_owned(),
                    cu.rendezvous_servers.join(","),
                );
                Config::set_serial(cu.serial);
                if v0 != Config::get_rendezvous_servers() {
                    Self::restart();
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn start_tcp(server: ServerPtr, host: String) -> ResultType<()> {
        let host = check_port(&host, RENDEZVOUS_PORT);
        log::info!("start tcp: {}", hbb_common::websocket::check_ws(&host));
        let mut conn = connect_tcp(host.clone(), CONNECT_TIMEOUT).await?;
        let key = crate::get_key(true).await;
        crate::secure_tcp(&mut conn, &key).await?;
        let mut rz = Self {
            addr: conn.local_addr().into_target_addr()?,
            host: host.clone(),
            host_prefix: Self::get_host_prefix(&host),
            keep_alive: crate::DEFAULT_KEEP_ALIVE,
            pk_nonce: Vec::new(),
            nonce_echoed: false,
        };
        let mut timer = crate::rustdesk_interval(interval(crate::TIMER_OUT));
        let mut last_register_sent: Option<Instant> = None;
        let mut last_recv_msg = Instant::now();
        // we won't support connecting to multiple rendzvous servers any more, so we can use a global variable here.
        Config::set_host_key_confirmed(&rz.host_prefix, false);
        loop {
            let mut update_latency = || {
                let latency = last_register_sent
                    .map(|x| x.elapsed().as_micros() as i64)
                    .unwrap_or(0);
                Config::update_latency(&host, latency);
                log::debug!("Latency of {}: {}ms", host, latency as f64 / 1000.);
            };
            select! {
                res = conn.next() => {
                    last_recv_msg = Instant::now();
                    let bytes = res.ok_or_else(|| anyhow::anyhow!("Rendezvous connection is reset by the peer"))??;
                    if bytes.is_empty() {
                        // After fixing frequent register_pk, for websocket, nginx need to set proxy_read_timeout to more than 60 seconds, eg: 120s
                        // https://serverfault.com/questions/1060525/why-is-my-websocket-connection-gets-closed-in-60-seconds
                        conn.send_bytes(bytes::Bytes::new()).await?;
                        continue; // heartbeat
                    }
                    let msg = Message::parse_from_bytes(&bytes)?;
                    rz.handle_resp(msg.union, Sink::Stream(&mut conn), true, &server, &mut update_latency).await?
                }
                _ = timer.tick() => {
                    if SHOULD_EXIT.load(Ordering::SeqCst) {
                        break;
                    }
                    // https://www.emqx.com/en/blog/mqtt-keep-alive
                    if last_recv_msg.elapsed().as_millis() as u64 > rz.keep_alive as u64 * 3 / 2 {
                        bail!("Rendezvous connection is timeout");
                    }
                    if (!Config::get_key_confirmed() ||
                        !Config::get_host_key_confirmed(&rz.host_prefix)) &&
                        last_register_sent.map(|x| x.elapsed().as_millis() as i64).unwrap_or(REG_INTERVAL) >= REG_INTERVAL {
                        rz.register_pk(Sink::Stream(&mut conn)).await?;
                        last_register_sent = Some(Instant::now());
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn start(server: ServerPtr, host: String) -> ResultType<()> {
        log::info!("start rendezvous mediator of {}", host);
        //If the investment agent type is http or https, then tcp forwarding is enabled.
        if (cfg!(debug_assertions) && option_env!("TEST_TCP").is_some())
            || Config::is_proxy()
            || use_ws()
            || crate::is_udp_disabled()
        {
            Self::start_tcp(server, host).await
        } else {
            Self::start_udp(server, host).await
        }
    }

    async fn handle_request_relay(&self, rr: RequestRelay, server: ServerPtr) -> ResultType<()> {
        let addr = AddrMangle::decode(&rr.socket_addr);
        let last = *LAST_RELAY_MSG.lock().await;
        *LAST_RELAY_MSG.lock().await = (addr, Instant::now());
        // skip duplicate relay request messages
        if last.0 == addr && last.1.elapsed().as_millis() < 100 {
            return Ok(());
        }
        let meta = connection_meta(
            rr.control_permissions.into_option(),
            rr.controlled_context.into_option(),
            rr.same_account,
            rr.qrd_requester_id.clone(),
            rr.qrd_requester_pk.to_vec(),
            &rr.qrd_grant,
        )
        .await;

        self.create_relay(
            rr.socket_addr.into(),
            rr.relay_server,
            rr.uuid,
            server,
            rr.secure,
            false,
            Default::default(),
            meta,
        )
        .await
    }

    async fn create_relay(
        &self,
        socket_addr: Vec<u8>,
        relay_server: String,
        uuid: String,
        server: ServerPtr,
        secure: bool,
        initiate: bool,
        socket_addr_v6: bytes::Bytes,
        meta: ConnectionMeta,
    ) -> ResultType<()> {
        let peer_addr = AddrMangle::decode(&socket_addr);
        log::info!(
            "create_relay requested, relay_server: {}, uuid: {}, secure: {}",
            relay_server,
            uuid,
            secure,
        );
        log::debug!("create_relay requested from {:?}", peer_addr);

        let mut socket = connect_tcp(&*self.host, CONNECT_TIMEOUT).await?;

        let mut msg_out = Message::new();
        let mut rr = RelayResponse {
            socket_addr: socket_addr.into(),
            version: crate::VERSION.to_owned(),
            socket_addr_v6,
            ..Default::default()
        };
        // Doc 46 S-04: always name ourselves, also when answering a forwarded
        // RequestRelay (`initiate == false`). The server only lets the device the
        // requester asked for answer it; an answer without an ID cannot be matched
        // and is accepted for now (b35-b58 send none), so servers can refuse it
        // once all devices send one. Servers up to 91ccc36 forward it as before;
        // the requester's `request_relay` reads only `refuse_reason` from it.
        // 应答中总是写明本机 ID，应答转来的 RequestRelay 时也一样：服务端只让被请求的那台设备应
        // 答；没有 ID 的应答无法核对，目前暂时接受，等所有设备都带上后即可拒绝。
        rr.set_id(Config::get_id());
        if initiate {
            rr.uuid = uuid.clone();
            rr.relay_server = relay_server.clone();
        }
        // legacy 1.9: the relay is often forced by the server (one
        // side registered from its LAN, the other not) without any punching, yet
        // the two may still reach each other privately (VPN): offer candidates
        // here too, and let the controller race them against the relay.
        if let Some(o) = crate::qrd_candidates::offer(
            server.clone(),
            meta.clone(),
            peer_addr.ip(),
            CONNECT_TIMEOUT,
        )
        .await
        {
            rr.qrd_candidates = o.candidates;
            rr.qrd_candidate_secret = o.secret;
        }
        msg_out.set_relay_response(rr);
        socket.send(&msg_out).await?;
        crate::create_relay_connection(
            server,
            relay_server,
            uuid,
            peer_addr,
            secure,
            is_ipv4(&self.addr),
            meta,
        )
        .await;
        Ok(())
    }

    async fn handle_intranet(&self, fla: FetchLocalAddr, server: ServerPtr) -> ResultType<()> {
        let addr = AddrMangle::decode(&fla.socket_addr);
        let last = *LAST_MSG.lock().await;
        *LAST_MSG.lock().await = (addr, Instant::now());
        // skip duplicate punch hole messages
        if last.0 == addr && last.1.elapsed().as_millis() < 100 {
            return Ok(());
        }
        let peer_addr_v6 = hbb_common::AddrMangle::decode(&fla.socket_addr_v6);
        let relay_server = self.get_relay_server(fla.relay_server.clone());
        let relay = use_ws() || Config::is_proxy();
        let mut socket_addr_v6 = Default::default();
        let meta = connection_meta(
            fla.control_permissions.clone().into_option(),
            fla.controlled_context.clone().into_option(),
            fla.same_account,
            fla.qrd_requester_id.clone(),
            fla.qrd_requester_pk.to_vec(),
            &fla.qrd_grant,
        )
        .await;
        if peer_addr_v6.port() > 0 && !relay {
            socket_addr_v6 = start_ipv6(peer_addr_v6, addr, server.clone(), meta.clone()).await;
        } else {
            log::info!(
                "IPv6: not used for this LAN request ({})",
                if relay {
                    "relay only"
                } else {
                    "no IPv6 address from the controller"
                }
            );
        }
        if is_ipv4(&self.addr) && !relay && !config::is_disable_tcp_listen() {
            if let Err(err) = self
                .handle_intranet_(
                    fla.clone(),
                    server.clone(),
                    relay_server.clone(),
                    socket_addr_v6.clone(),
                    meta.clone(),
                )
                .await
            {
                log::debug!("Failed to handle intranet: {:?}, will try relay", err);
            } else {
                return Ok(());
            }
        }
        let uuid = Uuid::new_v4().to_string();
        self.create_relay(
            fla.socket_addr.into(),
            relay_server,
            uuid,
            server,
            true,
            true,
            socket_addr_v6,
            meta,
        )
        .await
    }

    async fn handle_intranet_(
        &self,
        fla: FetchLocalAddr,
        server: ServerPtr,
        relay_server: String,
        socket_addr_v6: bytes::Bytes,
        meta: ConnectionMeta,
    ) -> ResultType<()> {
        let peer_addr = AddrMangle::decode(&fla.socket_addr);
        log::debug!("Handle intranet from {:?}", peer_addr);
        let mut socket = connect_tcp(&*self.host, CONNECT_TIMEOUT).await?;
        let local_addr = socket.local_addr();
        // we saw invalid local_addr while using proxy, local_addr.ip() == "::1"
        let local_addr: SocketAddr =
            format!("{}:{}", local_addr.ip(), local_addr.port()).parse()?;
        let mut msg_out = Message::new();
        msg_out.set_local_addr(LocalAddr {
            id: Config::get_id(),
            socket_addr: AddrMangle::encode(peer_addr).into(),
            local_addr: AddrMangle::encode(local_addr).into(),
            relay_server,
            version: crate::VERSION.to_owned(),
            socket_addr_v6,
            ..Default::default()
        });
        let bytes = msg_out.write_to_bytes()?;
        socket.send_raw(bytes).await?;
        crate::accept_connection(server.clone(), socket, peer_addr, true, meta).await;
        Ok(())
    }

    /// A controller wants to connect: chooses relay, UDP or TCP punch from both NAT types and
    /// answers the server. Repeats within 100 ms are dropped.
    ///
    /// 有控制端要连接：按两端 NAT 类型决定走中继、UDP 还是 TCP 打洞并回复服务端。100 毫秒内的重
    /// 复请求丢弃。
    async fn handle_punch_hole(&self, ph: PunchHole, server: ServerPtr) -> ResultType<()> {
        let mut peer_addr = AddrMangle::decode(&ph.socket_addr);
        let last = *LAST_MSG.lock().await;
        *LAST_MSG.lock().await = (peer_addr, Instant::now());
        // skip duplicate punch hole messages
        if last.0 == peer_addr && last.1.elapsed().as_millis() < 100 {
            return Ok(());
        }
        let peer_addr_v6 = hbb_common::AddrMangle::decode(&ph.socket_addr_v6);
        let relay = use_ws() || Config::is_proxy() || ph.force_relay;
        let mut socket_addr_v6 = Default::default();
        let meta = connection_meta(
            ph.control_permissions.into_option(),
            ph.controlled_context.into_option(),
            ph.same_account,
            ph.qrd_requester_id.clone(),
            ph.qrd_requester_pk.to_vec(),
            &ph.qrd_grant,
        )
        .await;
        if peer_addr_v6.port() > 0 && !relay {
            socket_addr_v6 =
                start_ipv6(peer_addr_v6, peer_addr, server.clone(), meta.clone()).await;
        } else {
            log::info!(
                "IPv6: not used for this request ({})",
                if relay {
                    "relay only"
                } else {
                    "no IPv6 address from the controller"
                }
            );
        }
        let relay_server = self.get_relay_server(ph.relay_server);
        // Doc 60: when the controller punches over UDP, our NAT's treatment of UDP counts.
        let my_nat_type = if ph.udp_port > 0 {
            crate::qrd_nat::for_udp(Config::get_nat_type())
        } else {
            Config::get_nat_type()
        };
        // for ensure, websocket go relay directly
        if ph.nat_type.enum_value() == Ok(NatType::SYMMETRIC)
            || my_nat_type == NatType::SYMMETRIC as i32
            || relay
            || (config::is_disable_tcp_listen() && ph.udp_port <= 0)
        {
            let uuid = Uuid::new_v4().to_string();
            return self
                .create_relay(
                    ph.socket_addr.into(),
                    relay_server,
                    uuid,
                    server,
                    true,
                    true,
                    socket_addr_v6.clone(),
                    meta,
                )
                .await;
        }
        use hbb_common::protobuf::Enum;
        let nat_type = NatType::from_i32(my_nat_type).unwrap_or(NatType::UNKNOWN_NAT);
        let mut msg_punch = PunchHoleSent {
            socket_addr: ph.socket_addr,
            id: Config::get_id(),
            relay_server,
            nat_type: nat_type.into(),
            version: crate::VERSION.to_owned(),
            socket_addr_v6,
            ..Default::default()
        };
        // legacy 1.9: also listen on our private addresses and tell
        // the controller (via the server) where, so a VPN / same-network path is
        // tried alongside the public one. Both punch modes, not the relay path.
        if let Some(o) = crate::qrd_candidates::offer(
            server.clone(),
            meta.clone(),
            peer_addr.ip(),
            CONNECT_TIMEOUT,
        )
        .await
        {
            msg_punch.qrd_candidates = o.candidates;
            msg_punch.qrd_candidate_secret = o.secret;
        }
        if ph.udp_port > 0 {
            peer_addr.set_port(ph.udp_port as u16);
            self.punch_udp_hole(peer_addr, server, msg_punch, meta)
                .await?;
            return Ok(());
        }
        log::debug!("Punch tcp hole to {:?}", peer_addr);
        let mut socket = {
            let socket = connect_tcp(&*self.host, CONNECT_TIMEOUT).await?;
            let local_addr = socket.local_addr();
            // key important here for punch hole to tell my gateway incoming peer is safe.
            // it can not be async here, because local_addr can not be reused, we must close the connection before use it again.
            allow_err!(socket_client::connect_tcp_local(peer_addr, Some(local_addr), 30).await);
            socket
        };
        let mut msg_out = Message::new();
        msg_out.set_punch_hole_sent(msg_punch);
        let bytes = msg_out.write_to_bytes()?;
        socket.send_raw(bytes).await?;
        crate::accept_connection(server.clone(), socket, peer_addr, true, meta).await;
        Ok(())
    }

    async fn punch_udp_hole(
        &self,
        peer_addr: SocketAddr,
        server: ServerPtr,
        msg_punch: PunchHoleSent,
        meta: ConnectionMeta,
    ) -> ResultType<()> {
        let mut msg_out = Message::new();
        msg_out.set_punch_hole_sent(msg_punch);
        let (socket, addr) = new_direct_udp_for(&self.host).await?;
        let data = msg_out.write_to_bytes()?;
        socket.send_to(&data, addr).await?;
        let socket_cloned = socket.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let tm = (hbb_common::time_based_rand() % 20 + 10) as f32 / 1000.;
                hbb_common::sleep(tm).await;
                socket.send_to(&data, addr).await.ok();
            }
        });
        udp_nat_listen(socket_cloned.clone(), peer_addr, peer_addr, server, meta).await?;
        Ok(())
    }

    /// Registers this device's ID and public key, with a nonce kept until answered. The message is
    /// unsigned, so it never carries the account token.
    ///
    /// 向服务端登记本机 ID 和公钥，随机数保留到收到应答。此消息不签名，因此绝不携带账号令牌。
    async fn register_pk(&mut self, socket: Sink<'_>) -> ResultType<()> {
        // Throttle register_pk when the device is awaiting deployment: server
        // already told us we're not in its db; sending more often than every
        // DEPLOY_RETRY_INTERVAL ms is wasted traffic until the operator runs
        // `rustdesk --deploy --token <api_token>`.
        if NEEDS_DEPLOY.load(Ordering::SeqCst) {
            let mut last = LAST_NOT_DEPLOYED_REGISTER.lock().await;
            if let Some(t) = *last {
                if (t.elapsed().as_millis() as i64) < DEPLOY_RETRY_INTERVAL {
                    return Ok(());
                }
            }
            *last = Some(Instant::now());
        } else {
            *LAST_NOT_DEPLOYED_REGISTER.lock().await = None;
        }
        let mut msg_out = Message::new();
        let pk = Config::get_key_pair().1;
        let uuid = hbb_common::get_uuid();
        let id = Config::get_id();
        // Kept until answered: a slow answer to the previous attempt counts.
        if self.pk_nonce.is_empty() {
            self.pk_nonce = hbb_common::sodiumoxide::randombytes::randombytes(16);
        }
        msg_out.set_register_pk(RegisterPk {
            id,
            uuid: uuid.into(),
            pk: pk.into(),
            no_register_device: Config::no_register_device(),
            // LOCAL FORK: let the server label this machine in the device list.
            // Sent here rather than on the RegisterPeer heartbeat because it never
            // changes and the heartbeat runs every few seconds.
            hostname: crate::common::hostname(),
            platform: crate::common::whoami_platform(),
            // legacy 1.8: left empty on purpose. Account binding moved to the
            // device-signed heartbeat and `/api/qrd/bind`; this message is unsigned.
            account_token: String::new(),
            qrd_nonce: self.pk_nonce.clone().into(),
            ..Default::default()
        });
        socket.send(&msg_out).await?;
        SENT_REGISTER_PK.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// The server holds this ID for another machine, so take a new one. With several servers,
    /// only the first to report it is followed: two changing the ID in turn would never settle.
    ///
    /// 服务端上这个 ID 属于另一台机器，因此换一个新 ID。有多台服务器时只听最先报告的那台，否则
    /// 两边轮流改 ID，永远定不下来。
    async fn handle_uuid_mismatch(&mut self, socket: Sink<'_>) -> ResultType<()> {
        {
            let mut solving = SOLVING_PK_MISMATCH.lock().await;
            if solving.is_empty() || *solving == self.host {
                log::info!("UUID_MISMATCH received from {}", self.host);
                Config::set_key_confirmed(false);
                Config::update_id();
                *solving = self.host.clone();
            } else {
                return Ok(());
            }
        }
        self.register_pk(socket).await
    }

    async fn register_peer(&mut self, socket: Sink<'_>) -> ResultType<()> {
        let solving = SOLVING_PK_MISMATCH.lock().await;
        if !(solving.is_empty() || *solving == self.host) {
            return Ok(());
        }
        drop(solving);
        if !Config::get_key_confirmed() || !Config::get_host_key_confirmed(&self.host_prefix) {
            log::info!(
                "register_pk of {} due to key not confirmed",
                self.host_prefix
            );
            return self.register_pk(socket).await;
        }
        let id = Config::get_id();
        log::trace!(
            "Register my id {:?} to rendezvous server {:?}",
            id,
            self.addr,
        );
        let mut msg_out = Message::new();
        let serial = Config::get_serial();
        msg_out.set_register_peer(RegisterPeer {
            id,
            serial,
            ..Default::default()
        });
        socket.send(&msg_out).await?;
        Ok(())
    }

    fn get_relay_server(&self, provided_by_rendezvous_server: String) -> String {
        let mut relay_server = Config::get_option("relay-server");
        if relay_server.is_empty() {
            relay_server = provided_by_rendezvous_server;
        }
        if relay_server.is_empty() {
            relay_server = crate::increase_port(&self.host, 1);
        }
        relay_server
    }
}

fn get_direct_port() -> i32 {
    let mut port = Config::get_option("direct-access-port")
        .parse::<i32>()
        .unwrap_or(0);
    if port <= 0 {
        port = RENDEZVOUS_PORT + 2;
    }
    port
}

/// Direct access by address, off unless the option is set. There is no signalling here, hence
/// no key to encrypt with and no same-account grant: the session is not encrypted and always
/// needs the normal login.
///
/// 按地址直连，选项打开时才监听。这里没有信令，也就没有加密用的密钥和同账号授权：会话不加密，并
/// 且总要走正常登录。
async fn direct_server(server: ServerPtr) {
    let mut listener = None;
    let mut port = 0;
    loop {
        let disabled = !option2bool(
            OPTION_DIRECT_SERVER,
            &Config::get_option(OPTION_DIRECT_SERVER),
        ) || option2bool("stop-service", &Config::get_option("stop-service"));
        if !disabled && listener.is_none() {
            port = get_direct_port();
            match hbb_common::tcp::listen_any(port as _).await {
                Ok(l) => {
                    listener = Some(l);
                    log::info!(
                        "Direct server listening on: {:?}",
                        listener.as_ref().map(|l| l.local_addr())
                    );
                }
                Err(err) => {
                    // to-do: pass to ui
                    log::error!(
                        "Failed to start direct server on port: {}, error: {}",
                        port,
                        err
                    );
                    loop {
                        if port != get_direct_port() {
                            break;
                        }
                        sleep(1.).await;
                    }
                }
            }
        }
        if let Some(l) = listener.as_mut() {
            if disabled || port != get_direct_port() {
                log::info!("Exit direct access listen");
                listener = None;
                continue;
            }
            if let Ok(Ok((stream, addr))) = hbb_common::timeout(1000, l.accept()).await {
                stream.set_nodelay(true).ok();
                log::info!("direct access connection");
                log::debug!("direct access from {}", addr);
                let local_addr = stream
                    .local_addr()
                    .unwrap_or(Config::get_any_listen_addr(true));
                let server = server.clone();
                tokio::spawn(async move {
                    allow_err!(
                        crate::server::create_tcp_connection(
                            server,
                            hbb_common::Stream::from(stream, local_addr),
                            addr,
                            false,
                            ConnectionMeta::default(), // Direct connections don't have server-side user context.
                        )
                        .await
                    );
                });
            } else {
                sleep(0.1).await;
            }
        } else {
            sleep(1.).await;
        }
    }
}

/// Whether a datagram `from` came from the server at `addr`. A domain name on
/// either side means a SOCKS5 proxy, and then only the proxy can send to us.
///
/// 数据报 `from` 是否来自 `addr` 处的服务器。任一方是域名说明用了 SOCKS5 代理，那时只有代理能向
/// 本机发包，因此视为是。
fn qrd_is_from(addr: &TargetAddr<'_>, from: &TargetAddr<'_>) -> bool {
    match (addr, from) {
        (TargetAddr::Ip(a), TargetAddr::Ip(b)) => {
            hbb_common::try_into_v4(*a) == hbb_common::try_into_v4(*b)
        }
        _ => true,
    }
}

enum Sink<'a> {
    Framed(&'a mut FramedSocket, &'a TargetAddr<'a>),
    Stream(&'a mut Stream),
}

impl Sink<'_> {
    async fn send(self, msg: &Message) -> ResultType<()> {
        match self {
            Sink::Framed(socket, addr) => socket.send(msg, addr.to_owned()).await,
            Sink::Stream(stream) => stream.send(msg).await,
        }
    }
}

async fn start_ipv6(
    peer_addr_v6: SocketAddr,
    peer_addr_v4: SocketAddr,
    server: ServerPtr,
    meta: ConnectionMeta,
) -> bytes::Bytes {
    crate::test_ipv6().await;
    if let Some((socket, local_addr_v6)) = crate::get_ipv6_socket().await {
        // b28: in the release log (was debug only).
        log::debug!(
            "IPv6: controller offered {}, listening on {:?}",
            peer_addr_v6,
            socket.local_addr()
        );
        let server = server.clone();
        tokio::spawn(async move {
            match udp_nat_listen(socket.clone(), peer_addr_v6, peer_addr_v4, server, meta).await {
                Ok(()) => log::debug!("IPv6: session from {} over KCP ended", peer_addr_v6),
                Err(e) => log::info!("IPv6: {e}"),
            }
        });
        return local_addr_v6;
    }
    log::info!("IPv6: controller offered an address, but this device has no global IPv6 address");
    log::debug!("IPv6: controller offered {}", peer_addr_v6);
    Default::default()
}

async fn udp_nat_listen(
    socket: Arc<tokio::net::UdpSocket>,
    peer_addr: SocketAddr,
    peer_addr_v4: SocketAddr,
    server: ServerPtr,
    meta: ConnectionMeta,
) -> ResultType<()> {
    let tm = Instant::now();
    let socket_cloned = socket.clone();
    let func = async {
        socket.connect(peer_addr).await?;
        let res = crate::punch_udp(socket.clone(), true).await?;
        let stream = crate::kcp_stream::KcpStream::accept(
            socket,
            Duration::from_millis(CONNECT_TIMEOUT as _),
            res,
        )
        .await?;
        log::info!("IPv6: KCP connection after {:?}", tm.elapsed());
        log::debug!("IPv6: KCP connection from {}", peer_addr);
        crate::server::create_tcp_connection(server, stream.1, peer_addr_v4, true, meta).await?;
        Ok(())
    };
    func.await.map_err(|e: anyhow::Error| {
        anyhow::anyhow!(
            "Stop listening on {:?} for remote {peer_addr} with KCP, {:?} elapsed: {e}",
            socket_cloned.local_addr(),
            tm.elapsed()
        )
    })?;
    Ok(())
}

// When config is not yet synced from root, register_pk may have already been sent with a new generated pk.
// After config sync completes, the pk may change. This struct detects pk changes and triggers
// a re-registration by setting key_confirmed to false.
// NOTE:
// This only corrects PK registration for the current ID. If root uses a non-default mac-generated ID,
// this does not resolve the multi-ID issue by itself.
pub struct CheckIfResendPk {
    pk: Option<Vec<u8>>,
}
impl CheckIfResendPk {
    pub fn new() -> Self {
        Self {
            pk: Config::get_cached_pk(),
        }
    }
}
impl Drop for CheckIfResendPk {
    fn drop(&mut self) {
        if SENT_REGISTER_PK.load(Ordering::SeqCst) && Config::get_cached_pk() != self.pk {
            Config::set_key_confirmed(false);
            log::info!("Set key_confirmed to false due to pk changed, will resend register_pk");
        }
    }
}

#[cfg(test)]
mod qrd_pk_answer_tests {
    use super::*;

    #[test]
    fn only_the_answer_to_our_request_counts() {
        let n = [7u8; 16];
        // (sent, got, echoed, from_server, ok) -> valid
        assert!(qrd_pk_answer_valid(&n, &n, false, true, false));
        assert!(qrd_pk_answer_valid(&n, &n, true, false, false));
        assert!(!qrd_pk_answer_valid(&n, &[8u8; 16], false, true, false));
        assert!(!qrd_pk_answer_valid(&n, &[8u8; 16], false, true, true));
        // Nothing asked.
        assert!(!qrd_pk_answer_valid(&[], &[], false, true, true));
        assert!(!qrd_pk_answer_valid(&[], &n, true, true, false));
        // An older server: by address, except a harmless OK.
        assert!(qrd_pk_answer_valid(&n, &[], false, true, false));
        assert!(!qrd_pk_answer_valid(&n, &[], false, false, false));
        assert!(qrd_pk_answer_valid(&n, &[], false, false, true));
        // Not once this server has shown that it returns nonces.
        assert!(!qrd_pk_answer_valid(&n, &[], true, true, false));
        // Unless it is an OK from the server's own address.
        assert!(qrd_pk_answer_valid(&n, &[], true, true, true));
        assert!(!qrd_pk_answer_valid(&n, &[], true, false, true));
    }

    #[test]
    fn server_address_is_compared_in_one_form() {
        let t = |s: &str| TargetAddr::Ip(s.parse().unwrap());
        let a = t("198.51.100.4:21116");
        assert!(qrd_is_from(&a, &t("[::ffff:198.51.100.4]:21116")));
        assert!(!qrd_is_from(&a, &t("198.51.100.4:21117")));
        assert!(!qrd_is_from(&a, &t("198.51.100.5:21116")));
    }
}

#[cfg(test)]
mod qrd_grant_tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::sign;

    /// Doc 29 P0-1: the target honours `same_account` only with a grant the
    /// configured server key signed for it, the requester and its key.
    #[test]
    fn same_account_needs_a_server_grant() {
        let (spk, ssk) = sign::gen_keypair();
        let (rpk, _) = sign::gen_keypair();
        let key = crate::encode64(spk.0);
        let now = 1_800_000_000;
        let g = hbb_common::qrd_grant::sign_grant(&ssk, "222222222", "111111111", &rpk.0, now);
        let ok = |key: &str, g: &[u8], local: &str, from: &str, pk: &[u8]| {
            qrd_grant_ok(key, g, local, from, pk, now)
        };
        assert_eq!(ok(&key, &g, "222222222", "111111111", &rpk.0), Ok(()));
        // A forged message: no grant, or one naming the forger's own key.
        assert!(ok(&key, &[], "222222222", "111111111", &rpk.0).is_err());
        let (fpk, _) = sign::gen_keypair();
        assert!(ok(&key, &g, "222222222", "111111111", &fpk.0).is_err());
        // A grant for another device, or signed by another server.
        assert!(ok(&key, &g, "333333333", "111111111", &rpk.0).is_err());
        let (opk, _) = sign::gen_keypair();
        assert!(ok(
            &crate::encode64(opk.0),
            &g,
            "222222222",
            "111111111",
            &rpk.0
        )
        .is_err());
        // No key configured, or no requester named (legacy p1 grant).
        assert!(ok("", &g, "222222222", "111111111", &rpk.0).is_err());
        assert!(ok(&key, &g, "222222222", "", &[]).is_err());
    }
}
