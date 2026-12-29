#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::clipboard::{update_clipboard, ClipboardSide};
#[cfg(not(any(target_os = "ios")))]
use crate::{audio_service, clipboard::CLIPBOARD_INTERVAL, ConnInner, CLIENT_SERVER};
use crate::{
    client::{
        self,
        file_receive::{cancel_message, Done, Ended, FileReceiver, PeerError},
        new_voice_call_request, qrd_drop, Client, Data, Interface, MediaData, MediaSender,
        QualityStatus, MILLI1, SEC30,
    },
    common::get_default_sound_input,
    ui_session_interface::{InvokeUiSession, Session},
};

// Empirical no-data window before exposing the restart reconnect state to the UI.
// Restart msgbox text is kept as a legacy UI fallback; Flutter handles the type as a control event.
const RESTART_REMOTE_DEVICE_NO_DATA_TIMEOUT: Duration = Duration::from_secs(5);
/// A remote-control session hears from the host at least once a second
/// (TestDelay); this long without a byte means the host is gone. Over KCP
/// there is no close signal, and the upstream check (30 s, run every 30 s)
/// left the picture frozen for up to a minute.
const QRD_DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(8);
/// b27: after the local network changed (Wi-Fi switch, VPN
/// up or down, cable pulled), a session that has heard nothing for this long
/// reconnects at once -- re-running path selection -- instead of waiting out
/// QRD_DEAD_PEER_TIMEOUT and a retry dialog. A live session is left alone.
const QRD_NET_CHANGE_STALL: Duration = Duration::from_millis(2500);
/// QRDesk 1.0 b32: the same for a migrating session, which first tries to
/// resume over its spare path (qrd_pathfinder resumes after 3 s of silence).
const QRD_NET_CHANGE_STALL_MIG: Duration = Duration::from_millis(6000);
/// How long a network change counts as recent.
const QRD_NET_CHANGE_WINDOW: Duration = Duration::from_secs(20);

/// The local addresses, as a comparable value (interfaces come and go with
/// the network; their order is not stable, so sort).
fn qrd_net_fingerprint() -> Vec<String> {
    let mut v: Vec<String> = crate::qrd_ifaces::get()
        .iter()
        .flat_map(|i| {
            let name = i.name.clone();
            i.ipv4
                .iter()
                .filter(|n| !n.addr.is_loopback())
                .map(|n| format!("{name} {}", n.addr))
                .chain(
                    i.ipv6
                        .iter()
                        .filter(|n| crate::common::is_usable_ipv6(&n.addr))
                        .map(|n| format!("{name} {}", n.addr)),
                )
                .collect::<Vec<_>>()
        })
        .collect();
    v.sort();
    v
}
const KCP_CLOSE_REASON_FLUSH_DELAY: Duration = Duration::from_millis(30);
#[cfg(feature = "unix-file-copy-paste")]
use crate::{clipboard::try_empty_clipboard_files, clipboard_file::unix_file_clip};
#[cfg(any(
    target_os = "windows",
    all(target_os = "macos", feature = "unix-file-copy-paste")
))]
use clipboard::ContextSend;
use crossbeam_queue::ArrayQueue;
#[cfg(not(target_os = "ios"))]
use hbb_common::tokio::sync::mpsc::error::TryRecvError;
use hbb_common::{
    allow_err,
    config::{self, LocalConfig, TransferSerde},
    fs::{
        self, can_enable_overwrite_detection, get_job, get_string, new_send_confirm,
        DigestCheckResult, RemoveJobMeta,
    },
    get_time, log,
    message_proto::{permission_info::Permission, *},
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    timeout,
    tokio::{
        self,
        sync::mpsc,
        time::{self, Duration, Instant},
    },
    Stream,
};
#[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
use hbb_common::{tokio::sync::Mutex as TokioMutex, ResultType};
use scrap::CodecFormat;
use std::{
    collections::HashMap,
    ffi::c_void,
    num::NonZeroI64,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::qrd_copy_first::InputHold;

/// Mobile sends the clipboard in another way; nothing waits for it.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[derive(Default)]
struct InputHold;

#[cfg(any(target_os = "android", target_os = "ios"))]
impl InputHold {
    fn is_waiting(&self) -> bool {
        false
    }

    async fn ready(&mut self) {}

    fn release(&mut self, _synced: impl Fn() -> bool) -> Vec<Message> {
        vec![]
    }
}

pub struct Remote<T: InvokeUiSession> {
    handler: Session<T>,
    audio_sender: MediaSender,
    receiver: mpsc::UnboundedReceiver<Data>,
    sender: mpsc::UnboundedSender<Data>,
    // Stop sending local audio to remote client.
    stop_voice_call_sender: Option<std::sync::mpsc::Sender<()>>,
    voice_call_request_timestamp: Option<NonZeroI64>,
    read_jobs: Vec<fs::TransferJob>,
    write_jobs: Vec<fs::TransferJob>,
    qrd_receive: FileReceiver,
    /// Doc 89e §2.2: the host never replaces a file by a dropped one (b85 and later).
    qrd_drop_keeps: bool,
    remove_jobs: HashMap<i32, RemoveJob>,
    timer: crate::RustDeskInterval,
    last_update_jobs_status: (Instant, HashMap<i32, u64>),
    /// Doc 53: the host's broker is moving the session to another GUI session.
    qrd_switching: bool,
    /// QRDesk 1.0 b32: label of the path the session started on.
    qrd_stream_type: &'static str,
    /// QRD (doc 29c C-5): the address that path went to (None: relay, or unknown).
    qrd_first_addr: Option<std::net::SocketAddr>,
    is_connected: bool,
    first_frame: bool,
    qrd_diag: Arc<crate::qrd_diag::Diag>,
    // LOCAL FORK (fast.5): see LoginConfigHandler::video_ack_enabled.
    video_ack: Option<bool>,
    #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
    client_conn_id: i32, // used for file clipboard
    data_count: Arc<AtomicUsize>,
    video_format: CodecFormat,
    elevation_requested: bool,
    peer_info: ParsedPeerInfo,
    video_threads: HashMap<usize, VideoThread>,
    chroma: Arc<RwLock<Option<Chroma>>>,
    last_record_state: bool,
    sent_close_reason: bool,
    /// Input that waits for the local clipboard (doc 63 item 3).
    qrd_hold: InputHold,
    /// What we hold down on the other side (doc 63 item 2).
    qrd_held: crate::qrd_held::HeldReporter,
    /// `ClipboardRelaySkip` bits already logged for this session.
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    qrd_relay_logged: u8,
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    qrd_relay_logged_targets: std::collections::HashSet<String>,
}

#[derive(Default)]
struct ParsedPeerInfo {
    platform: String,
    is_installed: bool,
    idd_impl: String,
    support_view_camera: bool,
    support_terminal: bool,
}

impl ParsedPeerInfo {
    fn is_support_virtual_display(&self) -> bool {
        self.is_installed
            && ((self.platform == "Windows"
                && (self.idd_impl == "rustdesk_idd" || self.idd_impl == "amyuni_idd"))
                // QRDesk: macOS virtual displays (CGVirtualDisplay).
                || (self.platform == "Mac OS" && self.idd_impl == "mac_cgvd"))
    }
}

impl<T: InvokeUiSession> Remote<T> {
    /// Hand what this remote device copied to the controller's
    /// other sessions, so devices controlled from one controller share their
    /// clipboard. The owner marker that `update_clipboard(.., Client)` adds
    /// stops the controller's own watcher from sending it on, so it is
    /// forwarded here, once, and never back to the session it came from.
    /// Text and images only; file copy-paste stays per session.
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    fn qrd_relay_clipboard(&mut self, union: message::Union) {
        use crate::flutter::ClipboardRelaySkip;
        if !crate::flutter::qrd_clipboard_relay_enabled() {
            return;
        }
        let source = self.handler.get_id();
        let account = match crate::flutter::qrd_relay_account_devices(&source) {
            Ok(ids) => ids,
            Err(why) => {
                self.qrd_relay_skipped(why, None);
                return;
            }
        };
        let (union, dropped) = crate::flutter::clipboard_relay_payload(union);
        if dropped {
            self.qrd_relay_skipped(ClipboardRelaySkip::TooLarge, None);
        }
        let Some(union) = union else {
            return;
        };
        let mut msg = Message::new();
        msg.union = Some(union);
        for target in
            crate::flutter::send_clipboard_msg_to(msg, false, Some(&source), Some(&account))
        {
            self.qrd_relay_skipped(ClipboardRelaySkip::TargetNotInAccount, Some(target));
        }
    }

    /// Doc 38 B: what `clipboard_get` gives the AI that operates this session.
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    fn qrd_agent_clipboard(&self, clipboards: &[Clipboard]) {
        let link = self.handler.lc.read().unwrap().qrd_agent.clone();
        if !link.is_on() {
            return;
        }
        let text = clipboards
            .iter()
            .find(|c| c.format.enum_value() == Ok(ClipboardFormat::Text));
        if let Some(c) = text {
            let content = if c.compress {
                hbb_common::compress::decompress(&c.content)
            } else {
                c.content.to_vec()
            };
            link.peer_clipboard(String::from_utf8_lossy(&content).into_owned());
        }
    }

    /// Logs (no content) why this session's clipboard was not forwarded, once
    /// per reason, and for a target once per target.
    #[cfg(all(
        feature = "flutter",
        not(any(target_os = "android", target_os = "ios"))
    ))]
    fn qrd_relay_skipped(
        &mut self,
        why: crate::flutter::ClipboardRelaySkip,
        target: Option<String>,
    ) {
        let first = match target {
            Some(t) => {
                let line = format!(" to {t}");
                self.qrd_relay_logged_targets.insert(t).then_some(line)
            }
            None => (self.qrd_relay_logged & why.bit() == 0).then(String::new),
        };
        let Some(to) = first else {
            return;
        };
        self.qrd_relay_logged |= why.bit();
        log::info!(
            "clipboard relay: not forwarding from {}{to}: {}",
            self.handler.get_id(),
            why.reason()
        );
    }

    pub fn new(
        handler: Session<T>,
        receiver: mpsc::UnboundedReceiver<Data>,
        sender: mpsc::UnboundedSender<Data>,
    ) -> Self {
        let qrd_diag = handler.lc.read().unwrap().qrd_diag.clone();
        qrd_diag.new_round();
        Self {
            handler,
            qrd_diag,
            audio_sender: crate::client::start_audio_thread(),
            receiver,
            sender,
            read_jobs: Vec::new(),
            write_jobs: Vec::new(),
            qrd_receive: Default::default(),
            qrd_drop_keeps: false,
            remove_jobs: Default::default(),
            timer: crate::rustdesk_interval(time::interval(SEC30)),
            last_update_jobs_status: (Instant::now(), Default::default()),
            qrd_switching: false,
            qrd_stream_type: "",
            qrd_first_addr: None,
            is_connected: false,
            first_frame: false,
            video_ack: None,
            #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
            client_conn_id: 0,
            data_count: Arc::new(AtomicUsize::new(0)),
            video_format: CodecFormat::Unknown,
            stop_voice_call_sender: None,
            voice_call_request_timestamp: None,
            elevation_requested: false,
            peer_info: Default::default(),
            video_threads: Default::default(),
            chroma: Default::default(),
            last_record_state: false,
            sent_close_reason: false,
            qrd_hold: Default::default(),
            qrd_held: Default::default(),
            #[cfg(all(
                feature = "flutter",
                not(any(target_os = "android", target_os = "ios"))
            ))]
            qrd_relay_logged: 0,
            #[cfg(all(
                feature = "flutter",
                not(any(target_os = "android", target_os = "ios"))
            ))]
            qrd_relay_logged_targets: Default::default(),
        }
    }

    pub async fn io_loop(&mut self, key: &str, token: &str, round: u32) {
        #[cfg(target_os = "windows")]
        let _file_clip_context_holder = {
            // `is_port_forward()` will not reach here, but we still check it for clarity.
            if self.handler.is_default() {
                // It is ok to call this function multiple times.
                ContextSend::enable(true);
                Some(crate::SimpleCallOnReturn {
                    b: true,
                    f: Box::new(|| {
                        // No need to call `enable(false)` for sciter version, because each client of sciter version is a new process.
                        // It's better to check if the peers are windows(support file copy&paste), but it's not necessary.
                        #[cfg(feature = "flutter")]
                        if !crate::flutter::sessions::has_sessions_running(ConnType::DEFAULT_CONN) {
                            ContextSend::enable(false);
                        };
                    }),
                })
            } else {
                None
            }
        };

        let mut received = false;
        let conn_type = if self.handler.is_file_transfer() {
            ConnType::FILE_TRANSFER
        } else if self.handler.is_view_camera() {
            ConnType::VIEW_CAMERA
        } else if self.handler.is_terminal() {
            ConnType::TERMINAL
        } else {
            ConnType::default()
        };

        {
            // Time to first picture: a new round; the click is attributed to the first one only.
            let click = if conn_type == ConnType::DEFAULT_CONN {
                crate::qrd_ttff::take_click(&self.handler.get_id())
            } else {
                None
            };
            let mut lc = self.handler.lc.write().unwrap();
            lc.qrd_ttff.begin(click);
            // Of the last round; sent to the panel every second.
            lc.qrd_frame_size.clear();
            lc.qrd_decode_us.clear();
            lc.qrd_encode_us.clear();
            lc.qrd_card_sizes.clear();
        }
        match Client::start(
            &self.handler.get_id(),
            key,
            token,
            conn_type,
            self.handler.clone(),
        )
        .await
        {
            Ok((
                (mut peer, direct, pk, kcp, stream_type, first_addr),
                (feedback, rendezvous_server),
            )) => {
                self.qrd_stream_type = stream_type;
                self.qrd_first_addr = first_addr;
                self.handler
                    .lc
                    .write()
                    .unwrap()
                    .qrd_ttff
                    .mark_conn(stream_type);
                self.handler
                    .connection_round_state
                    .lock()
                    .unwrap()
                    .set_connected();
                let is_secured = peer.is_secured();
                self.handler
                    .set_connection_type(is_secured, direct, stream_type); // flutter -> connection_ready
                self.handler.qrd_encryption(match peer.enc_version() {
                    0 => "none",
                    1 => "old",
                    _ => "new",
                });

                // Doc 72 §2: before anything goes to a device whose key has changed.
                let identity = client::qrd_identity::check(
                    &self.handler,
                    &mut self.receiver,
                    key,
                    pk.as_deref(),
                    is_secured,
                )
                .await;
                let known = identity.is_some();
                // After a "no", the next round may have put its own there.
                if let Some(identity) = identity {
                    self.handler.lc.write().unwrap().qrd_identity = identity;
                }
                // QRD (doc 29c C-1): a direct IP connection is plaintext too;
                // upstream skipped the prompt for it.
                let insecure = client::QrdInsecure::of(
                    is_secured,
                    crate::common::is_direct_ip_access(&self.handler.get_id()),
                );
                let go_on = match insecure {
                    _ if !known => false,
                    None => true,
                    Some(kind) => {
                        client::confirm_insecure_connection(&self.handler, &mut self.receiver, kind)
                            .await
                    }
                };
                // Doc 30 (b50): a LAN device seen for the first time.
                let go_on =
                    go_on && client::confirm_lan_device(&self.handler, &mut self.receiver).await;
                if !go_on {
                    self.send_close_reason(&mut peer, "").await;
                    if kcp.is_some() {
                        tokio::time::sleep(KCP_CLOSE_REASON_FLUSH_DELAY).await;
                    }
                    self.handle_disconnected(round);
                    return;
                }
                self.handler.update_direct(Some(direct));
                if conn_type == ConnType::DEFAULT_CONN || conn_type == ConnType::VIEW_CAMERA {
                    let fingerprint = crate::common::pk_to_fingerprint(pk.unwrap_or_default());
                    (self.handler.lc.read().unwrap().qrd_agent).set_device(&fingerprint);
                    self.handler.set_fingerprint(fingerprint);
                }

                // just build for now
                #[cfg(not(any(target_os = "windows", feature = "unix-file-copy-paste")))]
                let (_tx_holder, mut rx_clip_client) = mpsc::unbounded_channel::<i32>();

                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                let (_tx_holder, rx) = mpsc::unbounded_channel();
                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                let mut rx_clip_client_holder = (Arc::new(TokioMutex::new(rx)), None);
                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                {
                    if self.handler.is_default() {
                        (self.client_conn_id, rx_clip_client_holder.0) =
                            clipboard::get_rx_cliprdr_client(&self.handler.get_id());
                        log::debug!("get cliprdr client for conn_id {}", self.client_conn_id);
                        let client_conn_id = self.client_conn_id;
                        rx_clip_client_holder.1 = Some(crate::SimpleCallOnReturn {
                            b: true,
                            f: Box::new(move || {
                                clipboard::remove_channel_by_conn_id(client_conn_id);
                            }),
                        });
                    };
                }
                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                let mut rx_clip_client = rx_clip_client_holder.0.lock().await;

                let mut status_timer =
                    crate::rustdesk_interval(time::interval(Duration::new(1, 0)));
                let mut fps_instant = Instant::now();

                let _keep_it = client::hc_connection(feedback, rendezvous_server, token).await;
                let mut last_recv_time = Instant::now();
                let mut heard = crate::qrd_heard::Heard::default();
                let mut net_print = qrd_net_fingerprint();
                let mut net_print_at = Instant::now();
                let mut net_changed_at: Option<Instant> = None;

                loop {
                    tokio::select! {
                        res = heard.next(&mut peer) => {
                            if let Some(res) = res {
                                match res {
                                    Err(err) => {
                                        self.handler.on_establish_connection_error(err.to_string());
                                        break;
                                    }
                                    Ok(ref bytes) => {
                                        last_recv_time = Instant::now();
                                        if !received {
                                            received = true;
                                            self.handler.update_received(true);
                                        }
                                        self.data_count.fetch_add(bytes.len(), Ordering::Relaxed);
                                        if !self.handle_msg_from_peer(bytes, &mut peer).await {
                                            break
                                        }
                                    }
                                }
                            } else {
                                if self.handler.is_restarting_remote_device() {
                                    log::info!("Restart remote device");
                                    let link = self.handler.lc.read().unwrap().qrd_restart_link();
                                    self.handler.msgbox("restarting", "Restarting remote device", "Connection in progress. Please wait.", link);
                                } else {
                                    log::info!("Reset by the peer");
                                    self.handler.msgbox("error", "Connection Error", "Reset by the peer", "");
                                }
                                break;
                            }
                        }
                        d = self.receiver.recv() => {
                            if let Some(d) = d {
                                if !self.handle_msg_from_ui(d, &mut peer).await {
                                    break;
                                }
                            }
                        }
                        _ = self.qrd_hold.ready(), if self.qrd_hold.is_waiting() => {
                            if !self.qrd_send_held_back(&mut peer).await {
                                break;
                            }
                        }
                        _msg = rx_clip_client.recv() => {
                            #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                            self.handle_local_clipboard_msg(&mut peer, _msg).await;
                        }
                        _ = self.timer.tick() => {
                            if heard.is_silent(SEC30, &mut peer).await {
                                self.handler.msgbox("error", "Connection Error", "Timeout", "");
                                break;
                            }
                            if !self.read_jobs.is_empty() {
                                if let Err(err) = fs::handle_read_jobs(&mut self.read_jobs, &mut peer).await {
                                    self.handler.msgbox("error", "Connection Error", &err.to_string(), "");
                                    break;
                                }
                                self.update_jobs_status();
                            } else {
                                self.timer = crate::rustdesk_interval(time::interval_at(Instant::now() + SEC30, SEC30));
                            }
                        }
                        _ = status_timer.tick() => {
                            if self.handler.is_default() {
                                if let Some(msg) = self.qrd_held.report() {
                                    allow_err!(peer.send(&msg).await);
                                }
                            }
                            // Doc 36 A.17: the deferred password box.
                            let due = {
                                let lc = self.handler.lc.read().unwrap();
                                lc.qrd_password_prompt_at.map_or(false, |t| Instant::now() >= t)
                            };
                            if due {
                                self.handler.lc.write().unwrap().qrd_password_prompt_at = None;
                                self.handler.msgbox("input-password", "Password Required", "", "");
                            }
                            if self.handler.is_restarting_remote_device()
                                && last_recv_time.elapsed() >= RESTART_REMOTE_DEVICE_NO_DATA_TIMEOUT
                            {
                                self.handler.msgbox("restarting-show", "Restarting remote device", "Connection in progress. Please wait.", "");
                                break;
                            }
                            if net_print_at.elapsed() >= Duration::from_secs(2) {
                                net_print_at = Instant::now();
                                let now_print = qrd_net_fingerprint();
                                if now_print != net_print {
                                    log::info!("local network changed during the session");
                                    net_print = now_print;
                                    net_changed_at = Some(Instant::now());
                                }
                            }
                            if received
                                && (self.handler.is_default() || self.handler.is_view_camera())
                                && !self.handler.is_restarting_remote_device()
                                && net_changed_at.map_or(false, |t| t.elapsed() < QRD_NET_CHANGE_WINDOW)
                                && last_recv_time.elapsed()
                                    >= if peer.qrd_path_label().is_some() {
                                        // b32: give a resume over the spare path its turn first.
                                        QRD_NET_CHANGE_STALL_MIG
                                    } else {
                                        QRD_NET_CHANGE_STALL
                                    }
                            {
                                log::info!(
                                    "network changed and nothing from the peer for {:?}: reconnecting",
                                    last_recv_time.elapsed()
                                );
                                self.handler.reconnect(false);
                                break;
                            }
                            if received
                                && (self.handler.is_default() || self.handler.is_view_camera())
                                && !self.handler.is_restarting_remote_device()
                                && heard.is_silent(QRD_DEAD_PEER_TIMEOUT, &mut peer).await
                            {
                                log::info!(
                                    "nothing from the peer for {:?}, treating the connection as lost",
                                    last_recv_time.elapsed()
                                );
                                self.handler.msgbox("error", "Connection Error", "Timeout", "");
                                break;
                            }
                            let elapsed = fps_instant.elapsed().as_millis();
                            if elapsed < 1000 {
                                continue;
                            }
                            fps_instant = Instant::now();
                            let mut speed = self.data_count.swap(0, Ordering::Relaxed);
                            speed = speed * 1000 / elapsed as usize;
                            let speed = format!("{:.2}kB/s", speed as f32 / 1024 as f32);

                            let fps = self.video_threads.iter().map(|(k, v)| {
                                // Correcting the inaccuracy of status_timer
                                (k.clone(), (*v.frame_count.read().unwrap() as i32) * 1000 / elapsed as i32)
                            }).collect::<HashMap<usize, i32>>();
                            self.video_threads.iter().for_each(|(_, v)| {
                                *v.frame_count.write().unwrap() = 0;
                            });
                            self.fps_control(direct, fps.clone());
                            let chroma = self.chroma.read().unwrap().clone();
                            let chroma = match chroma {
                                Some(Chroma::I444) => "4:4:4",
                                Some(Chroma::I420) => "4:2:0",
                                None => "-",
                            };
                            let chroma = Some(chroma.to_string());
                            let codec_format = if self.video_format == CodecFormat::Unknown {
                                None
                            } else {
                                Some(self.video_format.clone())
                            };
                            let frame_size = {
                                let lc = self.handler.lc.read().unwrap();
                                let mut v: Vec<_> = lc.qrd_frame_size.iter().collect();
                                v.sort_by_key(|x| *x.0);
                                let s: Vec<String> = v
                                    .iter()
                                    .map(|(d, (w, h))| format!("{d}:{w}x{h}"))
                                    .collect();
                                if s.is_empty() { None } else { Some(s.join(" ")) }
                            };
                            let (decode_ms, encode_ms, ttff_ms, host_event, card_sizes) = {
                                let lc = self.handler.lc.read().unwrap();
                                (
                                    lc.qrd_decode_us
                                        .values()
                                        .max()
                                        .map(|us| format!("{:.1}", *us as f32 / 1000.0)),
                                    lc.qrd_encode_us
                                        .values()
                                        .max()
                                        .map(|us| format!("{:.1}", *us as f32 / 1000.0)),
                                    lc.qrd_ttff.total_ms(),
                                    lc.qrd_host_event.clone(),
                                    lc.qrd_card_sizes
                                        .iter()
                                        .map(|(w, h)| format!("{w}x{h}"))
                                        .collect::<Vec<_>>()
                                        .join(" "),
                                )
                            };
                            self.handler.update_quality_status(QualityStatus {
                                speed: Some(speed),
                                fps,
                                chroma,
                                codec_format,
                                frame_size,
                                decode_ms,
                                encode_ms,
                                ttff_ms,
                                host_event,
                                card_sizes: Some(card_sizes),
                                ..Default::default()
                            });
                        }
                    }
                }
                log::debug!("Exit io_loop of id={}", self.handler.get_id());
                // Stop client audio server.
                if let Some(s) = self.stop_voice_call_sender.take() {
                    s.send(()).ok();
                }
                if kcp.is_some() {
                    // Send the close reason if it hasn't been sent yet, as KCP cannot detect the socket close event.
                    self.send_close_reason(&mut peer, "kcp").await;
                    // KCP does not send messages immediately, so wait to ensure the last message is sent.
                    // 1ms works in my test, but 30ms is more reliable.
                    tokio::time::sleep(KCP_CLOSE_REASON_FLUSH_DELAY).await;
                }
            }
            Err(err) => {
                self.handler.on_establish_connection_error(err.to_string());
            }
        }
        self.handle_disconnected(round);
    }

    fn handle_disconnected(&self, round: u32) {
        // set_disconnected_ok is used to check if new connection round is started.
        let _set_disconnected_ok = self
            .handler
            .connection_round_state
            .lock()
            .unwrap()
            .set_disconnected(round);

        #[cfg(not(target_os = "ios"))]
        if self.handler.is_default() && _set_disconnected_ok {
            Client::try_stop_clipboard();
        }

        #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
        if self.handler.is_default() && _set_disconnected_ok {
            // Linux client cleanup runs synchronously in try_stop_clipboard() before FUSE is
            // unmounted. Keep this async path for other file-clipboard platforms.
            crate::clipboard::try_empty_clipboard_files(ClipboardSide::Client, self.client_conn_id);
        }
    }

    #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
    async fn handle_local_clipboard_msg(
        &self,
        peer: &mut Stream,
        msg: Option<clipboard::ClipboardFile>,
    ) {
        match msg {
            Some(clip) => match clip {
                clipboard::ClipboardFile::NotifyCallback {
                    r#type,
                    title,
                    text,
                } => {
                    self.handler.msgbox(&r#type, &title, &text, "");
                }
                _ => {
                    let is_stopping_allowed = clip.is_stopping_allowed();
                    let server_file_transfer_enabled =
                        *self.handler.server_file_transfer_enabled.read().unwrap();
                    let file_transfer_enabled =
                        self.handler.lc.read().unwrap().enable_file_copy_paste.v;
                    let view_only = self.handler.lc.read().unwrap().qrd_view_only();
                    let stop = is_stopping_allowed
                        && (view_only
                            || !self.is_connected
                            || !(server_file_transfer_enabled && file_transfer_enabled));
                    log::debug!(
                        "Process clipboard message from system, view_only: {}, stop: {}, is_stopping_allowed: {}, server_file_transfer_enabled: {}, file_transfer_enabled: {}",
                        view_only, stop, is_stopping_allowed, server_file_transfer_enabled, file_transfer_enabled
                    );
                    if stop {
                        #[cfg(target_os = "windows")]
                        {
                            ContextSend::set_is_stopped();
                        }
                    } else {
                        #[cfg(target_os = "windows")]
                        if let Err(e) = ContextSend::make_sure_enabled() {
                            log::error!("failed to restart clipboard context: {}", e);
                            // to-do: Show msgbox with "Don't show again" option
                        };
                        log::debug!("Send system clipboard message to remote");
                        let msg = crate::clipboard_file::clip_2_msg(clip);
                        allow_err!(peer.send(&msg).await);
                    }
                }
            },
            None => {
                // unreachable!()
            }
        }
    }

    fn handle_job_status(&mut self, id: i32, file_num: i32, err: Option<String>) {
        if let Some(job) = self.remove_jobs.get_mut(&id) {
            if job.no_confirm {
                let file_num = (file_num + 1) as usize;
                if file_num < job.files.len() {
                    let path = format!("{}{}{}", job.path, job.sep, job.files[file_num].name);
                    self.sender
                        .send(Data::RemoveFile((id, path, file_num as i32, job.is_remote)))
                        .ok();
                    let elapsed = job.last_update_job_status.elapsed().as_millis() as i32;
                    if elapsed >= 1000 {
                        job.last_update_job_status = Instant::now();
                    } else {
                        return;
                    }
                } else {
                    self.remove_jobs.remove(&id);
                }
            }
        }
        if let Some(err) = err {
            self.handler.job_error(id, err, file_num);
        } else {
            self.handler.job_done(id, file_num);
        }
    }

    fn stop_voice_call(&mut self) {
        let voice_call_sender = std::mem::replace(&mut self.stop_voice_call_sender, None);
        if let Some(stopper) = voice_call_sender {
            let _ = stopper.send(());
        }
    }

    // Start a voice call recorder, records audio and send to remote
    fn start_voice_call(&mut self) -> Option<std::sync::mpsc::Sender<()>> {
        if self.handler.is_file_transfer()
            || self.handler.is_port_forward()
            || self.handler.is_terminal()
        {
            return None;
        }
        // iOS does not have this server.
        #[cfg(not(any(target_os = "ios")))]
        {
            // NOTE:
            // The client server and --server both use the same sound input device.
            // It's better to distinguish the server side and client side.
            // But it' not necessary for now, because it's not a common case.
            // And it is immediately known when the input device is changed.
            crate::audio_service::set_voice_call_input_device(get_default_sound_input(), false);
            // Create a channel to receive error or closed message
            let (tx, rx) = std::sync::mpsc::channel();
            let (tx_audio_data, mut rx_audio_data) =
                hbb_common::tokio::sync::mpsc::unbounded_channel();
            // Create a stand-alone inner, add subscribe to audio service
            let conn_id = CLIENT_SERVER.write().unwrap().get_new_id();
            let client_conn_inner = ConnInner::new(conn_id.clone(), Some(tx_audio_data), None);
            // now we subscribe
            CLIENT_SERVER.write().unwrap().subscribe(
                audio_service::NAME,
                client_conn_inner.clone(),
                true,
            );
            let tx_audio = self.sender.clone();
            std::thread::spawn(move || {
                loop {
                    // check if client is closed
                    match rx.try_recv() {
                        Ok(_) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            log::debug!("Exit voice call audio service of client");
                            // unsubscribe
                            CLIENT_SERVER.write().unwrap().subscribe(
                                audio_service::NAME,
                                client_conn_inner,
                                false,
                            );
                            crate::audio_service::set_voice_call_input_device(None, true);
                            break;
                        }
                        _ => {}
                    }
                    match rx_audio_data.try_recv() {
                        Ok((_instant, msg)) => match &msg.union {
                            Some(message::Union::AudioFrame(frame)) => {
                                let mut msg = Message::new();
                                msg.set_audio_frame(frame.clone());
                                tx_audio.send(Data::Message(msg)).ok();
                            }
                            Some(message::Union::Misc(misc)) => {
                                let mut msg = Message::new();
                                msg.set_misc(misc.clone());
                                tx_audio.send(Data::Message(msg)).ok();
                            }
                            _ => {}
                        },
                        Err(err) => {
                            if err == TryRecvError::Empty {
                                // ignore
                            } else {
                                log::debug!("Failed to record local audio channel: {}", err);
                            }
                        }
                    }
                }
            });
            return Some(tx);
        }
        #[cfg(target_os = "ios")]
        {
            None
        }
    }

    async fn send_close_reason(&mut self, peer: &mut Stream, reason: &str) {
        if self.sent_close_reason {
            return;
        }
        let mut misc = Misc::new();
        misc.set_close_reason(reason.to_owned());
        let mut msg = Message::new();
        msg.set_misc(misc);
        allow_err!(peer.send(&msg).await);
        self.sent_close_reason = true;
    }

    /// The message if it may go now; input may have to wait for the local clipboard.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_hold_input(&mut self, msg: Message) -> Option<Message> {
        let handler = &self.handler;
        self.qrd_hold.pass(
            msg,
            || handler.peer_platform(),
            || Self::qrd_copy_synced(handler),
        )
    }

    /// This session gets the local clipboard. An AI sets the other side's clipboard itself.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn qrd_copy_synced(handler: &Session<T>) -> bool {
        handler.is_default()
            && handler.is_text_clipboard_required()
            && !handler.lc.read().unwrap().qrd_agent.is_on()
            && InputHold::enabled()
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn qrd_copy_synced(_handler: &Session<T>) -> bool {
        false
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn qrd_hold_input(&mut self, msg: Message) -> Option<Message> {
        Some(msg)
    }

    /// The clipboard that input waited for is in our queue by now, or it took too long.
    async fn qrd_send_held_back(&mut self, peer: &mut Stream) -> bool {
        // The clipboard goes first; input behind it still joins what is kept.
        while let Ok(d) = self.receiver.try_recv() {
            if !self.handle_msg_from_ui(d, peer).await {
                return false;
            }
        }
        let handler = &self.handler;
        for msg in self.qrd_hold.release(|| Self::qrd_copy_synced(handler)) {
            self.qrd_send_from_ui(msg, peer).await;
        }
        true
    }

    async fn qrd_send_from_ui(&mut self, mut msg: Message, peer: &mut Stream) {
        match &mut msg.union {
            Some(message::Union::MouseEvent(me)) => self.qrd_diag.tag_mouse(me),
            Some(message::Union::Misc(misc)) => match misc.union {
                Some(misc::Union::RefreshVideo(_)) => {
                    self.video_threads.iter().for_each(|(_, v)| {
                        *v.discard_queue.write().unwrap() = true;
                    });
                }
                Some(misc::Union::RefreshVideoDisplay(display)) => {
                    if let Some(v) = self.video_threads.get_mut(&(display as usize)) {
                        *v.discard_queue.write().unwrap() = true;
                    }
                }
                _ => {}
            },
            _ => {}
        }
        for up in self.qrd_held.before(&msg) {
            allow_err!(peer.send(&up).await);
        }
        self.qrd_held.on_sent(&msg);
        allow_err!(peer.send(&msg).await);
    }

    async fn handle_msg_from_ui(&mut self, data: Data, peer: &mut Stream) -> bool {
        match data {
            Data::Close => {
                self.send_close_reason(peer, "").await;
                return false;
            }
            Data::Login((os_username, os_password, password, remember)) => {
                self.handler
                    .handle_login_from_ui(os_username, os_password, password, remember, peer)
                    .await;
            }
            #[cfg(all(target_os = "windows", not(feature = "flutter")))]
            Data::ToggleClipboardFile => {
                self.check_clipboard_file_context();
            }
            Data::Message(msg) => {
                if let Some(msg) = self.qrd_hold_input(msg) {
                    self.qrd_send_from_ui(msg, peer).await;
                }
            }
            Data::SendFiles((id, r#type, path, to, file_num, include_hidden, is_remote)) => {
                log::info!("send files, is remote {}", is_remote);
                self.qrd_receive.started(id);
                let od = can_enable_overwrite_detection(self.handler.lc.read().unwrap().version);
                let refused = (is_remote && r#type == fs::JobType::Generic)
                    .then(|| fs::check_new_target(Path::new(&to)))
                    .flatten();
                if let Some(failure) = refused {
                    let error = fs::write_refused_text(&failure);
                    self.handle_job_status(id, -1, Some(error));
                } else if is_remote {
                    log::debug!("New job {}, write to {} from remote {}", id, to, path);
                    let to = match r#type {
                        fs::JobType::Generic => fs::DataSource::FilePath(PathBuf::from(&to)),
                        fs::JobType::Printer => {
                            fs::DataSource::MemoryCursor(std::io::Cursor::new(Vec::new()))
                        }
                    };
                    self.write_jobs.push(fs::TransferJob::new_write(
                        id,
                        r#type,
                        path.clone(),
                        to,
                        file_num,
                        include_hidden,
                        is_remote,
                        od,
                    ));
                    allow_err!(
                        peer.send(&fs::new_send(id, r#type, path, file_num, include_hidden))
                            .await
                    );
                } else {
                    match fs::TransferJob::new_read(
                        id,
                        r#type,
                        to.clone(),
                        fs::DataSource::FilePath(PathBuf::from(&path)),
                        file_num,
                        include_hidden,
                        is_remote,
                        od,
                    ) {
                        Err(err) => {
                            self.handle_job_status(id, -1, Some(err.to_string()));
                        }
                        Ok(job) if self.qrd_drop_mixes(&job).is_some() => {
                            let name = self.qrd_drop_mixes(&job).unwrap_or_default();
                            let err = format!("qrd_drop_bad_name:{name}");
                            self.handle_job_status(id, -1, Some(err));
                        }
                        Ok(mut job) => {
                            job.qrd_goes_on = self.qrd_drop_keeps;
                            log::debug!(
                                "New job {}, read {} to remote {}, {} files",
                                id,
                                fs::qrd_name_for_log(&path),
                                fs::qrd_name_for_log(&to),
                                job.files().len()
                            );
                            self.handler.update_folder_files(
                                job.id(),
                                job.files(),
                                path,
                                !is_remote,
                                true,
                            );
                            self.handler.qrd_files_skipped(job.id(), &job.skipped);
                            #[cfg(not(windows))]
                            let files = job.files().clone();
                            #[cfg(windows)]
                            let mut files = job.files().clone();
                            #[cfg(windows)]
                            if self.handler.peer_platform() != "Windows" {
                                // peer is not windows, need transform \ to /
                                fs::transform_windows_path(&mut files);
                            }
                            let total_size = job.total_size();
                            self.read_jobs.push(job);
                            self.timer = crate::rustdesk_interval(time::interval(MILLI1));
                            allow_err!(
                                peer.send(&fs::new_receive(id, to, file_num, files, total_size))
                                    .await
                            );
                        }
                    }
                }
            }
            Data::AddJob((id, r#type, path, to, file_num, include_hidden, is_remote)) => {
                self.qrd_receive.started(id);
                let od = can_enable_overwrite_detection(self.handler.lc.read().unwrap().version);
                if is_remote {
                    log::debug!(
                        "new write waiting job {}, write to {} from remote {}",
                        id,
                        fs::qrd_name_for_log(&to),
                        fs::qrd_name_for_log(&path)
                    );
                    let mut job = fs::TransferJob::new_write(
                        id,
                        r#type,
                        path.clone(),
                        fs::DataSource::FilePath(PathBuf::from(&to)),
                        file_num,
                        include_hidden,
                        is_remote,
                        od,
                    );
                    job.is_last_job = true;
                    if let Some(meta) = self.qrd_saved_download(&job) {
                        job.restore_failures(&meta);
                    }
                    self.write_jobs.push(job);
                } else {
                    match fs::TransferJob::new_read(
                        id,
                        r#type,
                        to.clone(),
                        fs::DataSource::FilePath(PathBuf::from(&path)),
                        file_num,
                        include_hidden,
                        is_remote,
                        od,
                    ) {
                        Err(err) => {
                            self.handle_job_status(id, -1, Some(err.to_string()));
                        }
                        Ok(mut job) => {
                            log::debug!(
                                "new read waiting job {}, read {} to remote {}, {} files",
                                id,
                                fs::qrd_name_for_log(&path),
                                fs::qrd_name_for_log(&to),
                                job.files().len()
                            );
                            self.handler.update_folder_files(
                                job.id(),
                                job.files(),
                                path,
                                !is_remote,
                                true,
                            );
                            self.handler.qrd_files_skipped(job.id(), &job.skipped);
                            job.is_last_job = true;
                            job.qrd_goes_on = self.qrd_drop_keeps;
                            self.read_jobs.push(job);
                            self.timer = crate::rustdesk_interval(time::interval(MILLI1));
                        }
                    }
                }
            }
            Data::ResumeJob((id, is_remote)) => {
                self.qrd_receive.started(id);
                if is_remote {
                    let refused = match fs::get_job_immutable(id, &self.write_jobs) {
                        Some(fs::TransferJob {
                            data_source: fs::DataSource::FilePath(to),
                            ..
                        }) => fs::check_new_target(to),
                        _ => None,
                    };
                    if let Some(failure) = refused {
                        let ended = self.qrd_receive.refuse(&mut self.write_jobs, id, &failure);
                        // The peer has not been asked for it yet.
                        self.handle_job_status(id, ended.file_num, Some(ended.error));
                    } else if let Some(job) = get_job(id, &mut self.write_jobs) {
                        job.is_last_job = false;
                        job.is_resume = true;
                        allow_err!(
                            peer.send(&fs::new_send(
                                id,
                                fs::JobType::Generic,
                                job.remote.clone(),
                                job.file_num,
                                job.show_hidden
                            ))
                            .await
                        );
                    }
                } else {
                    if let Some(job) = get_job(id, &mut self.read_jobs) {
                        match &job.data_source {
                            fs::DataSource::FilePath(_p) => {
                                job.is_last_job = false;
                                job.is_resume = true;
                                job.set_finished_size_on_resume();
                                #[cfg(not(windows))]
                                let files = job.files().clone();
                                #[cfg(windows)]
                                let mut files = job.files().clone();
                                #[cfg(windows)]
                                if self.handler.peer_platform() != "Windows" {
                                    // peer is not windows, need transform \ to /
                                    fs::transform_windows_path(&mut files);
                                }
                                allow_err!(
                                    peer.send(&fs::new_receive(
                                        id,
                                        job.remote.clone(),
                                        job.file_num,
                                        files,
                                        job.total_size(),
                                    ))
                                    .await
                                );
                            }
                            fs::DataSource::MemoryCursor(_) => {
                                // unreachable!()
                                log::error!("Resume job with memory cursor");
                            }
                        }
                    }
                }
            }
            Data::SetNoConfirm(id) => {
                if let Some(job) = self.remove_jobs.get_mut(&id) {
                    job.no_confirm = true;
                }
            }
            Data::ConfirmDeleteFiles((id, file_num)) => {
                if let Some(job) = self.remove_jobs.get_mut(&id) {
                    let i = file_num as usize;
                    if i < job.files.len() {
                        self.handler.ui_handler.confirm_delete_files(
                            id,
                            file_num,
                            job.files[i].name.clone(),
                        );
                    }
                }
            }
            Data::SetConfirmOverrideFile((id, file_num, need_override, remember, is_upload)) => {
                if is_upload {
                    if let Some(job) = fs::get_job(id, &mut self.read_jobs) {
                        if remember {
                            job.set_overwrite_strategy(Some(need_override));
                        }
                        job.confirm(&FileTransferSendConfirmRequest {
                            id,
                            file_num,
                            union: if need_override {
                                Some(file_transfer_send_confirm_request::Union::OffsetBlk(0))
                            } else {
                                Some(file_transfer_send_confirm_request::Union::Skip(true))
                            },
                            ..Default::default()
                        })
                        .await;
                    }
                } else {
                    if let Some(job) = fs::get_job(id, &mut self.write_jobs) {
                        if remember {
                            job.set_overwrite_strategy(Some(need_override));
                        }
                        let mut msg = Message::new();
                        let mut file_action = FileAction::new();
                        let req = FileTransferSendConfirmRequest {
                            id,
                            file_num,
                            union: if need_override {
                                Some(file_transfer_send_confirm_request::Union::OffsetBlk(0))
                            } else {
                                Some(file_transfer_send_confirm_request::Union::Skip(true))
                            },
                            ..Default::default()
                        };
                        job.confirm(&req).await;
                        file_action.set_send_confirm(req);
                        msg.set_file_action(file_action);
                        allow_err!(peer.send(&msg).await);
                    }
                }
            }
            Data::RemoveDirAll((id, path, is_remote, include_hidden)) => {
                let sep = self.handler.get_path_sep(is_remote);
                if is_remote {
                    let mut msg_out = Message::new();
                    let mut file_action = FileAction::new();
                    file_action.set_all_files(ReadAllFiles {
                        id,
                        path: path.clone(),
                        include_hidden,
                        ..Default::default()
                    });
                    msg_out.set_file_action(file_action);
                    allow_err!(peer.send(&msg_out).await);
                    self.remove_jobs
                        .insert(id, RemoveJob::new(Vec::new(), path, sep, is_remote));
                } else {
                    match fs::get_recursive_files(&path, include_hidden) {
                        Ok(entries) => {
                            self.handler.update_folder_files(
                                id,
                                &entries,
                                path.clone(),
                                !is_remote,
                                false,
                            );
                            self.remove_jobs
                                .insert(id, RemoveJob::new(entries, path, sep, is_remote));
                        }
                        Err(err) => {
                            self.handle_job_status(id, -1, Some(err.to_string()));
                        }
                    }
                }
            }
            Data::CancelJob(id) => {
                self.cancel_transfer_job(id, peer).await;
            }
            Data::RemoveDir((id, path)) => {
                let mut msg_out = Message::new();
                let mut file_action = FileAction::new();
                file_action.set_remove_dir(FileRemoveDir {
                    id,
                    path,
                    recursive: true,
                    ..Default::default()
                });
                msg_out.set_file_action(file_action);
                allow_err!(peer.send(&msg_out).await);
            }
            Data::RemoveFile((id, path, file_num, is_remote)) => {
                if is_remote {
                    let mut msg_out = Message::new();
                    let mut file_action = FileAction::new();
                    file_action.set_remove_file(FileRemoveFile {
                        id,
                        path,
                        file_num,
                        ..Default::default()
                    });
                    msg_out.set_file_action(file_action);
                    allow_err!(peer.send(&msg_out).await);
                } else {
                    match fs::remove_file(&path) {
                        Err(err) => {
                            self.handle_job_status(id, file_num, Some(err.to_string()));
                        }
                        Ok(()) => {
                            self.handle_job_status(id, file_num, None);
                        }
                    }
                }
            }
            Data::CreateDir((id, path, is_remote)) => {
                if is_remote {
                    let mut msg_out = Message::new();
                    let mut file_action = FileAction::new();
                    file_action.set_create(FileDirCreate {
                        id,
                        path,
                        ..Default::default()
                    });
                    msg_out.set_file_action(file_action);
                    allow_err!(peer.send(&msg_out).await);
                } else {
                    match fs::create_dir(&path) {
                        Err(err) => {
                            let err = fs::folder_failed_text(&path, &err);
                            self.handle_job_status(id, -1, Some(err));
                        }
                        Ok(()) => {
                            self.handle_job_status(id, -1, None);
                        }
                    }
                }
            }
            Data::RenameFile((id, path, new_name, is_remote)) => {
                if is_remote {
                    let mut msg_out = Message::new();
                    let mut file_action = FileAction::new();
                    file_action.set_rename(FileRename {
                        id,
                        path,
                        new_name,
                        ..Default::default()
                    });
                    msg_out.set_file_action(file_action);
                    allow_err!(peer.send(&msg_out).await);
                } else {
                    let err = fs::rename_file(&path, &new_name)
                        .err()
                        .map(|e| e.to_string());
                    self.handle_job_status(id, -1, err);
                }
            }
            Data::RecordScreen(start) => {
                self.handler.lc.write().unwrap().record_state = start;
                self.update_record_state();
            }
            Data::ElevateDirect => {
                let mut request = ElevationRequest::new();
                request.set_direct(true);
                let mut misc = Misc::new();
                misc.set_elevation_request(request);
                let mut msg = Message::new();
                msg.set_misc(misc);
                allow_err!(peer.send(&msg).await);
                self.elevation_requested = true;
            }
            Data::ElevateWithLogon(username, password) => {
                let mut request = ElevationRequest::new();
                request.set_logon(ElevationRequestWithLogon {
                    username,
                    password,
                    ..Default::default()
                });
                let mut misc = Misc::new();
                misc.set_elevation_request(request);
                let mut msg = Message::new();
                msg.set_misc(misc);
                allow_err!(peer.send(&msg).await);
                self.elevation_requested = true;
            }
            Data::NewVoiceCall => {
                let msg = new_voice_call_request(true);
                // Save the voice call request timestamp for the further validation.
                self.voice_call_request_timestamp = Some(
                    NonZeroI64::new(msg.voice_call_request().req_timestamp)
                        .unwrap_or(NonZeroI64::new(get_time()).unwrap()),
                );
                allow_err!(peer.send(&msg).await);
                self.handler.on_voice_call_waiting();
            }
            Data::CloseVoiceCall => {
                self.stop_voice_call();
                let msg = new_voice_call_request(false);
                self.handler
                    .on_voice_call_closed("Closed manually by the peer");
                allow_err!(peer.send(&msg).await);
            }
            Data::ResetDecoder(display) => match display {
                Some(display) => {
                    if let Some(v) = self.video_threads.get_mut(&display) {
                        v.video_sender.send(MediaData::Reset).ok();
                    }
                }
                None => {
                    for (_, v) in self.video_threads.iter_mut() {
                        v.video_sender.send(MediaData::Reset).ok();
                    }
                }
            },
            Data::TakeScreenshot((display, sid)) => {
                let mut msg = Message::new();
                msg.set_screenshot_request(ScreenshotRequest {
                    display,
                    sid,
                    ..Default::default()
                });
                allow_err!(peer.send(&msg).await);
            }
            _ => {}
        }
        true
    }

    #[inline]
    fn update_job_status(
        job: &fs::TransferJob,
        elapsed: i32,
        last_update_jobs_status: &mut (Instant, HashMap<i32, u64>),
        handler: &Session<T>,
    ) {
        if elapsed <= 0 {
            return;
        }
        let transferred = job.transferred();
        let last_transferred = {
            if let Some(v) = last_update_jobs_status.1.get(&job.id()) {
                v.to_owned()
            } else {
                0
            }
        };
        last_update_jobs_status.1.insert(job.id(), transferred);
        let speed = (transferred - last_transferred) as f64 / (elapsed as f64 / 1000.);
        let file_num = if job.failed_files() > 0 {
            // The window adds one.
            job.written_files() - 1
        } else {
            job.file_num() - 1
        };
        handler.job_progress(job.id(), file_num, speed, job.finished_size() as f64);
    }

    fn update_jobs_status(&mut self) {
        let elapsed = self.last_update_jobs_status.0.elapsed().as_millis() as i32;
        if elapsed >= 1000 {
            for job in self.read_jobs.iter() {
                Self::update_job_status(
                    job,
                    elapsed,
                    &mut self.last_update_jobs_status,
                    &self.handler,
                );
            }
            for job in self.write_jobs.iter() {
                Self::update_job_status(
                    job,
                    elapsed,
                    &mut self.last_update_jobs_status,
                    &mut self.handler,
                );
            }
            self.last_update_jobs_status.0 = Instant::now();
        }
    }

    /// What was saved of a download that goes on in this connection.
    fn qrd_saved_download(&self, job: &fs::TransferJob) -> Option<fs::TransferJobMeta> {
        let new = job.gen_meta();
        let saved = self.handler.lc.read().unwrap().qrd_transfers().write_jobs;
        saved
            .iter()
            .filter_map(|j| serde_json::from_str::<fs::TransferJobMeta>(j).ok())
            .find(|m| m.remote == new.remote && m.to == new.to && m.file_num == new.file_num)
    }

    /// A transfer that ended with an error; the peer may still be at it.
    async fn qrd_download_ended(&mut self, ended: Ended, peer: &mut Stream) {
        allow_err!(peer.send(&ended.message()).await);
        match ended.job_type {
            fs::JobType::Generic => {
                self.handle_job_status(ended.id, ended.file_num, Some(ended.error));
            }
            fs::JobType::Printer => {
                log::error!("Receive print job failed, error {}", ended.error);
            }
        }
    }

    /// A dropped file that an older host would write over another one of the same folder.
    fn qrd_drop_mixes<'a>(&self, job: &'a fs::TransferJob) -> Option<&'a str> {
        let platform = self.handler.peer_platform();
        let ignores_case = platform == "Windows" || platform == "Mac OS";
        let is_drop = self.handler.lc.read().unwrap().qrd_is_drop();
        (is_drop && !self.qrd_drop_keeps && ignores_case)
            .then(|| qrd_drop::same_but_for_case(job.files()))
            .flatten()
    }

    /// Doc 89e §2.2: a dropped file never replaces one, and nobody is asked about it.
    async fn qrd_drop_file_exists(&mut self, digest: FileTransferDigest, peer: &mut Stream) {
        use file_transfer_send_confirm_request::Union;
        let (id, file_num) = (digest.id, digest.file_num);
        let Some(job) = fs::get_job(id, &mut self.read_jobs) else {
            return;
        };
        let is_resume = job.is_resume;
        let answer = qrd_drop::answer(is_resume, digest.is_identical, digest.transferred_size);
        log::info!("file {file_num} of job {id} exists over there: {answer:?}");
        let union = match answer {
            qrd_drop::Answer::GoOnAt(offset) => Union::OffsetBlk(offset),
            qrd_drop::Answer::Skip => Union::Skip(true),
            qrd_drop::Answer::Stop => {
                self.cancel_transfer_job(id, peer).await;
                self.handle_job_status(
                    id,
                    file_num,
                    Some(qrd_drop::why_stopped(is_resume).to_owned()),
                );
                return;
            }
        };
        let req = FileTransferSendConfirmRequest {
            id,
            file_num,
            union: Some(union),
            ..Default::default()
        };
        job.confirm(&req).await;
        allow_err!(peer.send(&new_send_confirm(req)).await);
    }

    async fn cancel_transfer_job(&mut self, id: i32, peer: &mut Stream) {
        allow_err!(peer.send(&cancel_message(id)).await);
        if let Some(mut job) = fs::remove_job(id, &mut self.write_jobs) {
            job.remove_download_file();
        }
        let _ = fs::remove_job(id, &mut self.read_jobs);
        self.remove_jobs.remove(&id);
    }

    pub async fn sync_jobs_status_to_local(&mut self) -> bool {
        if !self.is_connected {
            return false;
        }
        let mut transfer_metas = TransferSerde::default();
        for job in self.read_jobs.iter() {
            let json_str = serde_json::to_string(&job.gen_meta()).unwrap_or_default();
            transfer_metas.read_jobs.push(json_str);
        }
        for job in self.write_jobs.iter() {
            let json_str = serde_json::to_string(&job.gen_meta()).unwrap_or_default();
            transfer_metas.write_jobs.push(json_str);
        }
        // Only how many: they hold the paths of both sides.
        log::info!(
            "unfinished transfers: {} read, {} write",
            transfer_metas.read_jobs.len(),
            transfer_metas.write_jobs.len()
        );
        let mut lc = self.handler.lc.write().unwrap();
        lc.qrd_save_transfers(transfer_metas);
        true
    }

    async fn send_toggle_virtual_display_msg(&self, peer: &mut Stream) {
        if self.handler.is_view_camera() {
            return;
        }
        if !self.peer_info.is_support_virtual_display() {
            return;
        }
        let lc = self.handler.lc.read().unwrap();
        let displays = lc.get_option("virtual-display");
        for d in displays.split(',') {
            if let Ok(index) = d.parse::<i32>() {
                let mut misc = Misc::new();
                misc.set_toggle_virtual_display(ToggleVirtualDisplay {
                    display: index,
                    on: true,
                    ..Default::default()
                });
                let mut msg_out = Message::new();
                msg_out.set_misc(misc);
                allow_err!(peer.send(&msg_out).await);
            }
        }
    }

    async fn send_toggle_privacy_mode_msg(&self, peer: &mut Stream) {
        if self.handler.is_view_camera() {
            return;
        }
        let lc = self.handler.lc.read().unwrap();
        if lc.version >= hbb_common::get_version_number("1.2.4")
            && lc.get_toggle_option("privacy-mode")
        {
            let impl_key = lc.get_option("privacy-mode-impl-key");
            if impl_key == crate::privacy_mode::PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY
                && !self.peer_info.is_support_virtual_display()
            {
                return;
            }
            let mut misc = Misc::new();
            misc.set_toggle_privacy_mode(TogglePrivacyMode {
                impl_key,
                on: true,
                ..Default::default()
            });
            let mut msg_out = Message::new();
            msg_out.set_misc(misc);
            allow_err!(peer.send(&msg_out).await);
        }
    }

    fn contains_key_frame(vf: &VideoFrame) -> bool {
        use video_frame::Union::*;
        match &vf.union {
            Some(vf) => match vf {
                Vp8s(f) | Vp9s(f) | Av1s(f) | H264s(f) | H265s(f) => f.frames.iter().any(|e| e.key),
                _ => false,
            },
            None => false,
        }
    }

    // Currently, this function only considers decoding speed and queue length, not network delay.
    // The controlled end can consider auto fps as the maximum decoding fps.
    #[inline]
    fn fps_control(&mut self, direct: bool, real_fps_map: HashMap<usize, i32>) {
        self.video_threads.iter_mut().for_each(|(k, v)| {
            let real_fps = real_fps_map.get(k).cloned().unwrap_or_default();
            if real_fps == 0 {
                v.fps_control.inactive_counter += 1;
            } else {
                v.fps_control.inactive_counter = 0;
            }
        });
        let custom_fps = self.handler.lc.read().unwrap().custom_fps.clone();
        let custom_fps = custom_fps.lock().unwrap().clone();
        let mut custom_fps = custom_fps.unwrap_or(30);
        if custom_fps < 5 || custom_fps > 120 {
            custom_fps = 30;
        }
        let inactive_threshold = 15;
        let max_queue_len = self
            .video_threads
            .iter()
            .map(|v| v.1.video_queue.read().unwrap().len())
            .max()
            .unwrap_or_default();
        let min_decode_fps = self
            .video_threads
            .iter()
            .filter(|v| v.1.fps_control.inactive_counter < inactive_threshold)
            .map(|v| *v.1.decode_fps.read().unwrap())
            .min()
            .flatten();
        let Some(min_decode_fps) = min_decode_fps else {
            return;
        };
        let mut limited_fps = if direct {
            min_decode_fps * 9 / 10 // 30 got 27
        } else {
            min_decode_fps * 4 / 5 // 30 got 24
        };
        if limited_fps > custom_fps {
            limited_fps = custom_fps;
        }
        let last_auto_fps = self.handler.lc.read().unwrap().last_auto_fps.clone();
        let displays = self.video_threads.keys().cloned().collect::<Vec<_>>();
        let mut fps_trending = |display: usize| {
            let thread = self.video_threads.get_mut(&display)?;
            let ctl = &mut thread.fps_control;
            let len = thread.video_queue.read().unwrap().len();
            let decode_fps = thread.decode_fps.read().unwrap().clone()?;
            let last_auto_fps = last_auto_fps.clone().unwrap_or(custom_fps as _);
            if ctl.inactive_counter > inactive_threshold {
                return None;
            }
            if len > 1 && last_auto_fps > limited_fps || len > std::cmp::max(1, decode_fps / 2) {
                ctl.idle_counter = 0;
                return Some(false);
            }
            if len <= 1 {
                ctl.idle_counter += 1;
                if ctl.idle_counter > 3 && last_auto_fps + 3 <= limited_fps {
                    return Some(true);
                }
            }
            if len > 1 {
                ctl.idle_counter = 0;
            }
            None
        };
        let trendings: Vec<_> = displays.iter().map(|k| fps_trending(*k)).collect();
        let should_decrease = trendings.iter().any(|v| *v == Some(false));
        let should_increase = !should_decrease && trendings.iter().any(|v| *v == Some(true));
        if last_auto_fps.is_none() || should_decrease || should_increase {
            // limited_fps to ensure decoding is faster than encoding
            let mut auto_fps = limited_fps;
            if should_decrease && limited_fps < max_queue_len {
                auto_fps = limited_fps / 2;
            }
            if auto_fps < 1 {
                auto_fps = 1;
            }
            if Some(auto_fps) != last_auto_fps {
                let mut misc = Misc::new();
                misc.set_option(OptionMessage {
                    custom_fps: auto_fps as _,
                    ..Default::default()
                });
                let mut msg = Message::new();
                msg.set_misc(misc);
                self.sender.send(Data::Message(msg)).ok();
                log::info!("Set fps to {}", auto_fps);
                self.handler.lc.write().unwrap().last_auto_fps = Some(auto_fps);
            }
        }
        // send refresh
        for (display, thread) in self.video_threads.iter_mut() {
            let ctl = &mut thread.fps_control;
            let video_queue = thread.video_queue.read().unwrap();
            let tolerable = std::cmp::min(min_decode_fps, video_queue.capacity() / 2);
            if ctl.refresh_times < 20 // enough
                    && (video_queue.len() > tolerable
                            && (ctl.refresh_times == 0 || ctl.last_refresh_instant.map(|t|t.elapsed().as_secs() > 10).unwrap_or(false)))
            {
                // Refresh causes client set_display, left frames cause flickering.
                drop(video_queue);
                self.handler.refresh_video(*display as _);
                log::info!("Refresh display {} to reduce delay", display);
                ctl.refresh_times += 1;
                ctl.last_refresh_instant = Some(Instant::now());
            }
        }
    }

    /// QRDesk: no "upgrade to 1.x" hint here or for the terminal. Those are upstream's version
    /// numbers; a QRDesk device reports 1.0.0 and lacks the feature for another reason.
    fn check_view_camera_support(&self) -> bool {
        if self.peer_info.support_view_camera {
            return true;
        }
        self.handler.on_error("view_camera_unsupported_tip");
        return false;
    }

    fn check_terminal_support(&self) -> bool {
        if self.peer_info.support_terminal {
            return true;
        }
        self.handler
            .on_error("Remote terminal is not supported by the remote side");
        return false;
    }

    async fn handle_msg_from_peer(&mut self, data: &[u8], peer: &mut Stream) -> bool {
        if let Ok(msg_in) = Message::parse_from_bytes(&data) {
            match msg_in.union {
                Some(message::Union::VideoFrame(vf)) => {
                    if !self.first_frame {
                        self.handler
                            .lc
                            .write()
                            .unwrap()
                            .qrd_ttff
                            .mark_first_video(data.len());
                        self.first_frame = true;
                        self.handler.close_success();
                        self.handler.adapt_size();
                        self.send_toggle_virtual_display_msg(peer).await;
                        self.send_toggle_privacy_mode_msg(peer).await;
                    }
                    self.video_format = CodecFormat::from(&vf);
                    self.qrd_diag.video_received();

                    // LOCAL FORK (fast.5): acknowledge on arrival, before the
                    // frame is queued for decoding. What the host must not
                    // outrun is the network; local decode is milliseconds.
                    let video_ack = *self
                        .video_ack
                        .get_or_insert_with(|| self.handler.lc.read().unwrap().video_ack_enabled());
                    if video_ack {
                        let mut misc = Misc::new();
                        misc.set_video_received(true);
                        let mut msg = Message::new();
                        msg.set_misc(misc);
                        allow_err!(peer.send(&msg).await);
                    }

                    let display = vf.display as usize;
                    if !self.video_threads.contains_key(&display) {
                        self.new_video_thread(display);
                    }
                    let Some(thread) = self.video_threads.get_mut(&display) else {
                        return true;
                    };
                    if Self::contains_key_frame(&vf) {
                        thread
                            .video_sender
                            .send(MediaData::VideoFrame(
                                Box::new(vf),
                                std::time::Instant::now(),
                            ))
                            .ok();
                    } else {
                        let video_queue = thread.video_queue.read().unwrap();
                        if video_queue
                            .force_push((vf, std::time::Instant::now()))
                            .is_some()
                        {
                            drop(video_queue);
                            self.handler.refresh_video(display as _);
                        } else {
                            thread.video_sender.send(MediaData::VideoQueue).ok();
                        }
                    }
                }
                Some(message::Union::Hash(hash)) => {
                    self.handler
                        .handle_hash(&self.handler.password.clone(), hash, peer)
                        .await;
                }
                Some(message::Union::LoginResponse(lr)) => {
                    // Doc 36 A.17: the login has an outcome; a deferred password box is moot.
                    self.handler.lc.write().unwrap().qrd_password_prompt_at = None;
                    match lr.union {
                        Some(login_response::Union::Error(err)) => {
                            if err == client::REQUIRE_2FA {
                                self.handler.lc.write().unwrap().enable_trusted_devices =
                                    lr.enable_trusted_devices;
                            }
                            if !self.handler.handle_login_error(&err) {
                                return false;
                            }
                        }
                        Some(login_response::Union::PeerInfo(pi)) => {
                            self.handler.lc.write().unwrap().qrd_ttff.mark_peer_info();
                            // QRDesk 1.0 b32: both sides can move the
                            // session between paths; the path finder takes over.
                            if pi.qrd_path_v >= 1
                                && crate::qrd_pathfinder::enabled()
                                && (self.handler.is_default()
                                    || self.handler.is_view_camera()
                                    || self.handler.is_file_transfer())
                            {
                                if let Some(ctl) = peer.qrd_wrap(self.qrd_stream_type, true) {
                                    // b39: authenticated control frames when the
                                    // peer answered version 2.
                                    ctl.set_version(hbb_common::qrd_mig::negotiate(pi.qrd_path_v));
                                    // A session pinned to the relay stays on it.
                                    let pin_relay = self.handler.is_force_relay();
                                    // 13 P1: the quality bar and padlock follow
                                    // the path the session moved to.
                                    let ui = self.handler.ui_handler.clone();
                                    crate::qrd_pathfinder::spawn_controller(
                                        ctl,
                                        self.handler.get_id(),
                                        self.qrd_stream_type.to_owned(),
                                        self.qrd_first_addr,
                                        pin_relay,
                                        Some(Box::new(move |kind, path| {
                                            ui.qrd_path_changed(kind, path)
                                        })),
                                        self.qrd_diag.clone(),
                                        self.handler.lc.read().unwrap().other_server.is_none(),
                                    );
                                }
                            }
                            let peer_version = pi.version.clone();
                            let peer_platform = pi.platform.clone();
                            self.set_peer_info(&pi);
                            if self.handler.is_view_camera() {
                                if !self.check_view_camera_support() {
                                    self.handler.lc.write().unwrap().handle_peer_info(&pi);
                                    return false;
                                }
                            }
                            if self.handler.is_terminal() {
                                if !self.check_terminal_support() {
                                    self.handler.lc.write().unwrap().handle_peer_info(&pi);
                                    return false;
                                }
                            }
                            self.handler.handle_peer_info(pi);
                            #[cfg(all(target_os = "windows", not(feature = "flutter")))]
                            self.check_clipboard_file_context();
                            if self.handler.is_default() {
                                #[cfg(feature = "flutter")]
                                #[cfg(not(target_os = "ios"))]
                                let rx = Client::try_start_clipboard(None);
                                #[cfg(not(feature = "flutter"))]
                                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                                let rx = Client::try_start_clipboard(Some(
                                    crate::client::ClientClipboardContext {
                                        cfg: self.handler.get_permission_config(),
                                        tx: self.sender.clone(),
                                        #[cfg(feature = "unix-file-copy-paste")]
                                        is_file_supported: crate::is_support_file_copy_paste(
                                            &peer_version,
                                        ),
                                    },
                                ));
                                // To make sure current text clipboard data is updated.
                                #[cfg(not(target_os = "ios"))]
                                if let Some(mut rx) = rx {
                                    timeout(CLIPBOARD_INTERVAL, rx.recv()).await.ok();
                                }

                                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                                if self.handler.lc.read().unwrap().sync_init_clipboard.v {
                                    if let Some(msg_out) =
                                        crate::clipboard::get_current_clipboard_msg(
                                            &peer_version,
                                            &peer_platform,
                                            crate::clipboard::ClipboardSide::Client,
                                        )
                                    {
                                        let sender = self.sender.clone();
                                        let permission_config =
                                            self.handler.get_permission_config();
                                        tokio::spawn(async move {
                                            if permission_config.is_text_clipboard_required() {
                                                sender.send(Data::Message(msg_out)).ok();
                                            }
                                        });
                                    }
                                }
                                // to-do: Android, is `sync_init_clipboard` really needed?
                                // https://github.com/rustdesk/rustdesk/discussions/9010

                                #[cfg(feature = "flutter")]
                                #[cfg(not(target_os = "ios"))]
                                crate::flutter::update_text_clipboard_required();

                                #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
                                crate::flutter::update_file_clipboard_required();
                            }

                            if self.handler.is_file_transfer() {
                                self.handler.load_last_jobs();
                            }

                            self.is_connected = true;
                        }
                        _ => {}
                    }
                }
                Some(message::Union::CursorData(cd)) => {
                    self.handler.set_cursor_data(cd);
                }
                Some(message::Union::CursorId(id)) => {
                    self.handler.set_cursor_id(id.to_string());
                }
                Some(message::Union::CursorPosition(cp)) => {
                    self.handler.set_cursor_position(cp);
                }
                Some(message::Union::Clipboard(cb)) => {
                    let clipboard_allowed = {
                        let lc = self.handler.lc.read().unwrap();
                        !lc.disable_clipboard.v && !lc.qrd_view_only()
                    };
                    if clipboard_allowed {
                        #[cfg(all(
                            feature = "flutter",
                            not(any(target_os = "android", target_os = "ios"))
                        ))]
                        self.qrd_relay_clipboard(message::Union::Clipboard(cb.clone()));
                        #[cfg(all(
                            feature = "flutter",
                            not(any(target_os = "android", target_os = "ios"))
                        ))]
                        self.qrd_agent_clipboard(std::slice::from_ref(&cb));
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        update_clipboard(vec![cb], ClipboardSide::Client);
                        #[cfg(target_os = "ios")]
                        {
                            let content = if cb.compress {
                                hbb_common::compress::decompress(&cb.content)
                            } else {
                                cb.content.into()
                            };
                            if let Ok(content) = String::from_utf8(content) {
                                self.handler.clipboard(content);
                            }
                        }
                        #[cfg(target_os = "android")]
                        crate::clipboard::handle_msg_clipboard(cb);
                    }
                }
                Some(message::Union::MultiClipboards(_mcb)) => {
                    let clipboard_allowed = {
                        let lc = self.handler.lc.read().unwrap();
                        !lc.disable_clipboard.v && !lc.qrd_view_only()
                    };
                    if clipboard_allowed {
                        #[cfg(all(
                            feature = "flutter",
                            not(any(target_os = "android", target_os = "ios"))
                        ))]
                        self.qrd_relay_clipboard(message::Union::MultiClipboards(_mcb.clone()));
                        #[cfg(all(
                            feature = "flutter",
                            not(any(target_os = "android", target_os = "ios"))
                        ))]
                        self.qrd_agent_clipboard(&_mcb.clipboards);
                        #[cfg(not(any(target_os = "android", target_os = "ios")))]
                        update_clipboard(_mcb.clipboards, ClipboardSide::Client);
                        #[cfg(target_os = "ios")]
                        {
                            if let Some(cb) = _mcb
                                .clipboards
                                .iter()
                                .find(|c| c.format.enum_value() == Ok(ClipboardFormat::Text))
                            {
                                let content = if cb.compress {
                                    hbb_common::compress::decompress(&cb.content)
                                } else {
                                    cb.content.to_vec()
                                };
                                if let Ok(content) = String::from_utf8(content) {
                                    self.handler.clipboard(content);
                                }
                            }
                        }
                        #[cfg(target_os = "android")]
                        crate::clipboard::handle_msg_multi_clipboards(_mcb);
                    }
                }
                #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
                Some(message::Union::Cliprdr(clip)) => {
                    self.handle_cliprdr_msg(clip, peer).await;
                }
                Some(message::Union::FileResponse(fr)) => {
                    match fr.union {
                        Some(file_response::Union::EmptyDirs(res)) => {
                            self.handler.update_empty_dirs(res);
                        }
                        Some(file_response::Union::Dir(fd)) => {
                            let mut entries = fd.entries.to_vec();
                            #[cfg(not(windows))]
                            {
                                if self.handler.peer_platform() == "Windows" {
                                    fs::transform_windows_path(&mut entries);
                                }
                            }
                            // We cannot call cancel_transfer_job/handle_job_status while holding
                            // a mutable borrow from fs::get_job(&mut self.write_jobs), so defer
                            // the error handling until after the borrow scope ends.
                            let mut set_files_err = None;
                            let mut refused = None;
                            let (again, ended) =
                                self.qrd_receive
                                    .list_again(&mut self.write_jobs, fd.id, &entries);
                            if let Some(ended) = ended {
                                self.qrd_download_ended(ended, peer).await;
                            } else if again {
                                log::info!("Job {} goes on after a file it cannot get", fd.id);
                            } else if let Some(job) = fs::get_job(fd.id, &mut self.write_jobs) {
                                let size: u64 = entries.iter().map(|e| e.size).sum();
                                log::info!(
                                    "job {} set_files: {} files, {size} bytes",
                                    fd.id,
                                    entries.len()
                                );
                                if let Err(err) = job.set_files(entries) {
                                    set_files_err = Some(err.to_string());
                                } else {
                                    refused = job.check_targets();
                                    job.set_finished_size_on_resume();
                                    self.handler.update_folder_files(
                                        fd.id,
                                        job.files(),
                                        fd.path,
                                        false,
                                        false,
                                    );
                                }
                            } else if let Some(job) = self.remove_jobs.get_mut(&fd.id) {
                                // Intentionally keep raw entries here:
                                // - remote remove flow executes deletions on peer side;
                                // - local remove flow is populated from local get_recursive_files().
                                job.files = entries;
                                self.handler
                                    .update_folder_files(fd.id, &job.files, fd.path, false, false);
                            } else {
                                // A plain listing: its names are later joined to a local
                                // directory (doc 43, FL-01).
                                let dropped = fs::retain_listable_entries(&mut entries);
                                if dropped > 0 {
                                    log::warn!(
                                        "Dropped {} entries with a path for a name from the remote listing",
                                        dropped
                                    );
                                }
                                if self.handler.lc.read().unwrap().qrd_is_drop() {
                                    let downloads = fd.qrd_downloads.then_some(&*fd.qrd_error);
                                    // Only the first list says so, the answer to the login.
                                    self.qrd_drop_keeps |= downloads.is_some();
                                    self.handler.qrd_drop_dir(&fd.path, &entries, downloads);
                                } else {
                                    self.handler.update_folder_files(
                                        fd.id, &entries, fd.path, false, false,
                                    );
                                }
                            }
                            if let Some(err) = set_files_err {
                                log::warn!(
                                    "Rejected unsafe file list from remote peer for job {}: {}",
                                    fd.id,
                                    err
                                );
                                self.cancel_transfer_job(fd.id, peer).await;
                                self.qrd_receive.ended(fd.id);
                                self.handle_job_status(fd.id, -1, Some(err));
                            } else if let Some(failure) = refused {
                                let ended =
                                    self.qrd_receive
                                        .refuse(&mut self.write_jobs, fd.id, &failure);
                                self.qrd_download_ended(ended, peer).await;
                            }
                        }
                        Some(file_response::Union::QrdRenamed(r)) => {
                            if fs::is_relative_name(&r.name) {
                                self.handler.qrd_file_renamed(r.id, &r.name);
                                // Doc 92 B4: the file got another name where it arrived.
                                // What the job says it sends to must follow, or a resume
                                // asks for the old name again and the file lands there a
                                // second time under it.
                                //
                                // 文档 92 B4：文件在对方那里改了名。任务发送的目标必须跟着改，否则
                                // 续传又按旧名字要一次，文件以旧名再落一份。
                                if let Some(job) = fs::get_job(r.id, &mut self.read_jobs) {
                                    job.qrd_remote_renamed(&r.name);
                                }
                            }
                        }
                        Some(file_response::Union::Digest(digest)) => {
                            if digest.is_upload && self.handler.lc.read().unwrap().qrd_is_drop() {
                                self.qrd_drop_file_exists(digest, peer).await;
                            } else if digest.is_upload {
                                if let Some(job) = fs::get_job(digest.id, &mut self.read_jobs) {
                                    if let Some(file) = job.files().get(digest.file_num as usize) {
                                        if let fs::DataSource::FilePath(p) = &job.data_source {
                                            let read_path =
                                                get_string(&fs::TransferJob::join(p, &file.name));
                                            let mut overwrite_strategy =
                                                job.default_overwrite_strategy();
                                            let mut offset = 0;
                                            if digest.is_identical && job.is_resume {
                                                if digest.transferred_size > 0 {
                                                    overwrite_strategy = Some(true);
                                                    offset = digest.transferred_size as _;
                                                }
                                            }
                                            if let Some(overwrite) = overwrite_strategy {
                                                let req = FileTransferSendConfirmRequest {
                                                    id: digest.id,
                                                    file_num: digest.file_num,
                                                    union: Some(if overwrite {
                                                        file_transfer_send_confirm_request::Union::OffsetBlk(offset)
                                                    } else {
                                                        file_transfer_send_confirm_request::Union::Skip(
                                                            true,
                                                        )
                                                    }),
                                                    ..Default::default()
                                                };
                                                job.confirm(&req).await;
                                                let msg = new_send_confirm(req);
                                                allow_err!(peer.send(&msg).await);
                                            } else {
                                                self.handler.override_file_confirm(
                                                    digest.id,
                                                    digest.file_num,
                                                    read_path,
                                                    true,
                                                    digest.is_identical,
                                                );
                                            }
                                        }
                                    }
                                }
                            } else {
                                let (id, file_num) = (digest.id, digest.file_num);
                                let mut digest_err = None;
                                let current =
                                    self.qrd_receive.asked(&mut self.write_jobs, id, file_num);
                                if let Some(job) =
                                    fs::get_job(digest.id, &mut self.write_jobs).filter(|_| current)
                                {
                                    if let Some(file) = job.files().get(digest.file_num as usize) {
                                        if let fs::DataSource::FilePath(p) = &job.data_source {
                                            let write_path =
                                                get_string(&fs::TransferJob::join(p, &file.name));
                                            job.set_digest(digest.file_size, digest.last_modified);
                                            let peer_ver = self.handler.lc.read().unwrap().version;
                                            let is_support_resume =
                                                crate::is_support_file_transfer_resume_num(
                                                    peer_ver,
                                                );
                                            match fs::is_write_need_confirmation(
                                                is_support_resume && job.is_resume,
                                                &write_path,
                                                &digest,
                                            ) {
                                                Ok(res) => match res {
                                                    DigestCheckResult::IsSame => {
                                                        let req = FileTransferSendConfirmRequest {
                                                            id: digest.id,
                                                            file_num: digest.file_num,
                                                            union: Some(file_transfer_send_confirm_request::Union::Skip(true)),
                                                            ..Default::default()
                                                        };
                                                        job.confirm(&req).await;
                                                        let msg = new_send_confirm(req);
                                                        allow_err!(peer.send(&msg).await);
                                                    }
                                                    DigestCheckResult::NeedConfirm(digest) => {
                                                        let mut overwrite_strategy =
                                                            job.default_overwrite_strategy();
                                                        let mut offset = 0;
                                                        if digest.is_identical
                                                            && job.is_resume
                                                            && digest.transferred_size > 0
                                                        {
                                                            overwrite_strategy = Some(true);
                                                            offset = digest.transferred_size as _;
                                                        }
                                                        if let Some(overwrite) = overwrite_strategy
                                                        {
                                                            let req =
                                                                FileTransferSendConfirmRequest {
                                                                    id: digest.id,
                                                                    file_num: digest.file_num,
                                                                    union: Some(if overwrite {
                                                                        file_transfer_send_confirm_request::Union::OffsetBlk(offset)
                                                                    } else {
                                                                        file_transfer_send_confirm_request::Union::Skip(true)
                                                                    }),
                                                                    ..Default::default()
                                                                };
                                                            job.confirm(&req).await;
                                                            let msg = new_send_confirm(req);
                                                            allow_err!(peer.send(&msg).await);
                                                        } else {
                                                            self.handler.override_file_confirm(
                                                                digest.id,
                                                                digest.file_num,
                                                                write_path,
                                                                false,
                                                                digest.is_identical,
                                                            );
                                                        }
                                                    }
                                                    DigestCheckResult::NoSuchFile => {
                                                        let req = FileTransferSendConfirmRequest {
                                                        id: digest.id,
                                                        file_num: digest.file_num,
                                                        union: Some(file_transfer_send_confirm_request::Union::OffsetBlk(0)),
                                                        ..Default::default()
                                                    };
                                                        job.confirm(&req).await;
                                                        let msg = new_send_confirm(req);
                                                        allow_err!(peer.send(&msg).await);
                                                    }
                                                },
                                                Err(err) => digest_err = Some(err),
                                            }
                                        }
                                    }
                                }
                                if let Some(err) = digest_err {
                                    let res = self
                                        .qrd_receive
                                        .fail_file(&mut self.write_jobs, id, file_num, &err)
                                        .await;
                                    match res {
                                        Ok(answer) => allow_err!(peer.send(&answer).await),
                                        Err(ended) => self.qrd_download_ended(ended, peer).await,
                                    }
                                }
                            }
                        }
                        Some(file_response::Union::Block(block)) => {
                            let id = block.id;
                            let ended = self.qrd_receive.block(&mut self.write_jobs, block).await;
                            if let Some(ended) = ended {
                                self.qrd_download_ended(ended, peer).await;
                            } else if fs::get_job_immutable(id, &self.write_jobs)
                                .map_or(false, |job| job.r#type == fs::JobType::Generic)
                            {
                                self.update_jobs_status();
                            }
                        }
                        Some(file_response::Union::Done(d)) => {
                            let mut err: Option<String> = None;
                            let mut job_type = Some(fs::JobType::Generic);
                            let mut printer_data = None;
                            let done = self.qrd_receive.done(&mut self.write_jobs, d.id).await;
                            if let Done::Stale = done {
                                job_type = None;
                            } else if let Done::Job(job, job_err) = done {
                                err = job_err;
                                job_type = Some(job.r#type);
                                printer_data = match job.get_buf_data().await {
                                    Ok(d) => d,
                                    Err(e) => {
                                        log::error!("Failed to get the printer data: {}", e);
                                        None
                                    }
                                };
                            }
                            match job_type {
                                None => {}
                                Some(fs::JobType::Generic) => {
                                    self.handle_job_status(d.id, d.file_num, err);
                                }
                                Some(fs::JobType::Printer) => {
                                    if let Some(err) = err {
                                        log::error!("Receive print job failed, error {err}");
                                    } else {
                                        log::info!(
                                            "Receive print job done, data len: {:?}",
                                            printer_data.as_ref().map(|d| d.len()).unwrap_or(0)
                                        );
                                        #[cfg(target_os = "windows")]
                                        if let Some(data) = printer_data {
                                            let printer_name = self
                                                .handler
                                                .printer_names
                                                .write()
                                                .unwrap()
                                                .remove(&d.id);
                                            // Spawn a new thread to handle the print job.
                                            // Or print job will block the ui thread.
                                            std::thread::spawn(move || {
                                                if let Err(e) =
                                                    crate::platform::send_raw_data_to_printer(
                                                        printer_name,
                                                        data,
                                                    )
                                                {
                                                    log::error!("Print job error: {}", e);
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        Some(file_response::Union::Error(e)) => {
                            // Windows ends the job at every error.
                            let goes_on = self.handler.peer_platform() != "Windows";
                            let res = self
                                .qrd_receive
                                .peer_error(
                                    &mut self.write_jobs,
                                    &mut self.read_jobs,
                                    e.id,
                                    e.file_num,
                                    e.error,
                                    goes_on,
                                )
                                .await;
                            match res {
                                PeerError::Nothing => {}
                                PeerError::Ended(ended) => {
                                    self.qrd_download_ended(ended, peer).await;
                                }
                                PeerError::AskAgain(messages) => {
                                    for msg in messages {
                                        allow_err!(peer.send(&msg).await);
                                    }
                                }
                                PeerError::Other(error) => {
                                    self.handle_job_status(e.id, e.file_num, Some(error));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Some(message::Union::Misc(misc)) => match misc.union {
                    Some(misc::Union::QrdQualityEvent(e)) => {
                        let value = match e.kind.as_str() {
                            "fps" => e.fps.to_string(),
                            "scale" => format!("{}x{}", e.width, e.height),
                            "bandwidth" => e.cap_kbps.to_string(),
                            _ => String::new(),
                        };
                        let mut lc = self.handler.lc.write().unwrap();
                        if e.kind == "scale" {
                            // The same size may have another reason now.
                            let size = (e.width, e.height);
                            lc.qrd_card_sizes.retain(|s| *s != size);
                            if e.reason == "gpu" {
                                lc.qrd_card_sizes.push(size);
                            }
                            // One for each display and a few old ones are enough.
                            let old = lc.qrd_card_sizes.len().saturating_sub(16);
                            lc.qrd_card_sizes.drain(..old);
                        }
                        lc.qrd_host_event_seq = lc.qrd_host_event_seq.wrapping_add(1);
                        lc.qrd_host_event = Some(format!(
                            "{}|{}|{}|{}",
                            lc.qrd_host_event_seq, e.kind, e.reason, value
                        ));
                    }
                    Some(misc::Union::QrdEncodeMs(e)) => {
                        self.handler
                            .lc
                            .write()
                            .unwrap()
                            .qrd_encode_us
                            .insert(e.display as usize, e.avg_us);
                        self.qrd_diag.host_report(e);
                    }
                    Some(misc::Union::QrdInputEcho(e)) => {
                        let lc = self.handler.lc.read().unwrap();
                        lc.qrd_agent.input_done(e.seq);
                        self.qrd_diag.input_echo(e);
                    }
                    Some(misc::Union::AudioFormat(f)) => {
                        self.audio_sender.send(MediaData::AudioFormat(f)).ok();
                    }
                    Some(misc::Union::ChatMessage(c)) => {
                        self.handler.new_message(c.text);
                    }
                    Some(misc::Union::PermissionInfo(p)) => {
                        log::info!("Change permission {:?} -> {}", p.permission, p.enabled);
                        // https://github.com/rustdesk/rustdesk/issues/3703#issuecomment-1474734754
                        match p.permission.enum_value() {
                            Ok(Permission::Keyboard) => {
                                *self.handler.server_keyboard_enabled.write().unwrap() = p.enabled;
                                #[cfg(feature = "flutter")]
                                #[cfg(not(target_os = "ios"))]
                                crate::flutter::update_text_clipboard_required();
                                #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
                                crate::flutter::update_file_clipboard_required();
                                self.handler.set_permission("keyboard", p.enabled);
                            }
                            Ok(Permission::Clipboard) => {
                                *self.handler.server_clipboard_enabled.write().unwrap() = p.enabled;
                                #[cfg(feature = "flutter")]
                                #[cfg(not(target_os = "ios"))]
                                crate::flutter::update_text_clipboard_required();
                                self.handler.set_permission("clipboard", p.enabled);
                            }
                            Ok(Permission::Audio) => {
                                self.handler.set_permission("audio", p.enabled);
                            }
                            Ok(Permission::File) => {
                                *self.handler.server_file_transfer_enabled.write().unwrap() =
                                    p.enabled;
                                if !p.enabled && self.handler.is_file_transfer() {
                                    return true;
                                }
                                #[cfg(all(feature = "flutter", feature = "unix-file-copy-paste"))]
                                crate::flutter::update_file_clipboard_required();
                                self.handler.set_permission("file", p.enabled);
                                #[cfg(feature = "unix-file-copy-paste")]
                                if !p.enabled {
                                    try_empty_clipboard_files(
                                        ClipboardSide::Client,
                                        self.client_conn_id,
                                    );
                                }
                            }
                            Ok(Permission::Restart) => {
                                self.handler.set_permission("restart", p.enabled);
                            }
                            Ok(Permission::Recording) => {
                                self.handler.lc.write().unwrap().record_permission = p.enabled;
                                self.update_record_state();
                                self.handler.set_permission("recording", p.enabled);
                            }
                            Ok(Permission::BlockInput) => {
                                self.handler.set_permission("block_input", p.enabled);
                            }
                            Ok(Permission::PrivacyMode) => {
                                self.handler.set_permission("privacy_mode", p.enabled);
                            }
                            _ => {}
                        }
                    }
                    Some(misc::Union::SwitchDisplay(s)) => {
                        self.handler.handle_peer_switch_display(&s);
                        if let Some(thread) = self.video_threads.get_mut(&(s.display as usize)) {
                            thread.video_sender.send(MediaData::Reset).ok();
                        }

                        let mut scale = 1.0;
                        if let Some(pi) = &self.handler.lc.read().unwrap().peer_info {
                            if let Some(d) = pi.displays.get(s.display as usize) {
                                scale = d.scale;
                            }
                        }

                        if s.width > 0 && s.height > 0 {
                            self.handler.set_display(
                                s.x,
                                s.y,
                                s.width,
                                s.height,
                                s.cursor_embedded,
                                scale,
                            );
                        }
                    }
                    Some(misc::Union::QrdSessionSwitch(s)) if s.phase != 0 => {
                        // Doc 53: the host's session broker is moving the session
                        // to another GUI session (login, logout, user switch); the
                        // connection stays. Keep the last frame and say so.
                        match s.phase {
                            1 | 2 => {
                                if !self.qrd_switching {
                                    self.qrd_switching = true;
                                    log::info!("host session switching (phase {})", s.phase);
                                    self.handler.msgbox(
                                        "qrd-switching",
                                        "qrd_switching_title",
                                        "qrd_switching_text",
                                        "",
                                    );
                                }
                            }
                            _ => {
                                // A ticket and "host restarting" follow.
                                log::info!("host session switch failed");
                                self.qrd_switching = false;
                            }
                        }
                    }
                    Some(misc::Union::QrdSessionResumed(r)) => {
                        log::info!("host session switched: resuming");
                        self.qrd_switching = false;
                        if let Some(pi) = r.peer_info.into_option() {
                            self.set_peer_info(&pi);
                            self.handler.handle_peer_info(pi);
                        }
                        self.handler.msgbox("qrd-switched", "", "", "");
                    }
                    Some(misc::Union::QrdSessionSwitch(s)) => {
                        // 1.0 b63 (doc 52): a macOS host is handing us over from its
                        // login window to the user's desktop. Keep the window and
                        // reconnect with the ticket when this connection drops.
                        log::info!(
                            "host is switching to the user's desktop (about {} s), handover ticket: {}",
                            s.wait_secs,
                            !s.handover.is_empty()
                        );
                        let mut lc = self.handler.lc.write().unwrap();
                        lc.mark_restarting_remote_device();
                        if !s.handover.is_empty() {
                            lc.qrd_handover = Some((s.handover.to_vec(), Instant::now()));
                        }
                    }
                    Some(misc::Union::CloseReason(c)) => {
                        // No reason goes back: the controlled end ended the session. It keeps the
                        // connection open until this end closes, or for a few seconds (doc 70
                        // item 10), and drops whatever it still receives.
                        self.sent_close_reason = true;
                        // The host process is being restarted by its service
                        // (Windows login / logoff / user switch, upgrade): keep
                        // the last frame and reconnect instead of an error box.
                        if c == crate::common::QRD_CLOSE_HOST_RESTARTING {
                            log::info!("host is restarting, reconnecting");
                            self.handler
                                .lc
                                .write()
                                .unwrap()
                                .mark_restarting_remote_device();
                            self.handler.msgbox(
                                "restarting",
                                "Restarting remote device",
                                "Connection in progress. Please wait.",
                                "",
                            );
                            return false;
                        }
                        self.handler.msgbox("error", "Connection Error", &c, "");
                        return false;
                    }
                    Some(misc::Union::BackNotification(notification)) => {
                        if !self.handle_back_notification(notification).await {
                            return false;
                        }
                    }
                    Some(misc::Union::Uac(uac)) => {
                        let keyboard = self.handler.server_keyboard_enabled.read().unwrap().clone();
                        #[cfg(feature = "flutter")]
                        {
                            if uac && keyboard {
                                self.handler.msgbox(
                                    "on-uac",
                                    "Prompt",
                                    "Please wait for confirmation of UAC...",
                                    "",
                                );
                            } else {
                                self.handler.cancel_msgbox("on-uac");
                                self.handler.cancel_msgbox("wait-uac");
                                self.handler.cancel_msgbox("elevation-error");
                            }
                        }
                        #[cfg(not(feature = "flutter"))]
                        {
                            let msgtype = "custom-uac-nocancel";
                            let title = "Prompt";
                            let text = "Please wait for confirmation of UAC...";
                            let link = "";
                            if uac && keyboard {
                                self.handler.msgbox(msgtype, title, text, link);
                            } else {
                                self.handler.cancel_msgbox(&format!(
                                    "{}-{}-{}-{}",
                                    msgtype, title, text, link,
                                ));
                            }
                        }
                    }
                    Some(misc::Union::ForegroundWindowElevated(elevated)) => {
                        let keyboard = self.handler.server_keyboard_enabled.read().unwrap().clone();
                        #[cfg(feature = "flutter")]
                        {
                            if elevated && keyboard {
                                self.handler.msgbox(
                                    "on-foreground-elevated",
                                    "Prompt",
                                    "elevated_foreground_window_tip",
                                    "",
                                );
                            } else {
                                self.handler.cancel_msgbox("on-foreground-elevated");
                                self.handler.cancel_msgbox("wait-uac");
                                self.handler.cancel_msgbox("elevation-error");
                            }
                        }
                        #[cfg(not(feature = "flutter"))]
                        {
                            let msgtype = "custom-elevated-foreground-nocancel";
                            let title = "Prompt";
                            let text = "elevated_foreground_window_tip";
                            let link = "";
                            if elevated && keyboard {
                                self.handler.msgbox(msgtype, title, text, link);
                            } else {
                                self.handler.cancel_msgbox(&format!(
                                    "{}-{}-{}-{}",
                                    msgtype, title, text, link,
                                ));
                            }
                        }
                    }
                    Some(misc::Union::ElevationResponse(err)) => {
                        if err.is_empty() {
                            self.handler.msgbox("wait-uac", "", "", "");
                        } else {
                            self.handler.cancel_msgbox("wait-uac");
                            self.handler
                                .msgbox("elevation-error", "Elevation Error", &err, "");
                        }
                    }
                    Some(misc::Union::QrdOsPasswordResult(r)) => {
                        let result = client::qrd_os_password_result_name(&r);
                        log::info!("OS password: {result}");
                        self.handler.qrd_tell_os_password(result, r.by_hand);
                    }
                    // legacy 1.6.0: answer to a secure restart. On success the
                    // peer restarts in a moment; marking the session as restarting
                    // routes the coming disconnect into the auto-reconnect flow.
                    // legacy 1.8 (FileVault restart): the dialog polls the outcome (session_get_common).
                    Some(misc::Union::QrdAuthRestartResult(r)) => {
                        let mut lc = self.handler.lc.write().unwrap();
                        if r.ok {
                            lc.mark_restarting_remote_device();
                            lc.qrd_auth_restart_state = "accepted".to_owned();
                        } else {
                            lc.qrd_auth_restart_state = format!("failed:{}", r.error);
                        }
                    }
                    Some(misc::Union::PortableServiceRunning(b)) => {
                        self.handler.portable_service_running(b);
                        if self.elevation_requested && b {
                            self.handler.msgbox(
                                "custom-nocancel-success",
                                "Successful",
                                "Elevate successfully",
                                "",
                            );
                        }
                    }
                    #[cfg(feature = "flutter")]
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    Some(misc::Union::SwitchBack(_)) => {
                        let allow_switch_back = self
                            .handler
                            .lc
                            .write()
                            .unwrap()
                            .consume_switch_back_permission();
                        if allow_switch_back {
                            self.handler.switch_back(&self.handler.get_id());
                        } else {
                            log::warn!(
                                "Ignored unsolicited SwitchBack from {}",
                                self.handler.get_id()
                            );
                        }
                    }
                    Some(misc::Union::SupportedEncoding(e)) => {
                        log::info!("update supported encoding:{:?}", e);
                        self.handler.lc.write().unwrap().supported_encoding = e;
                    }
                    Some(misc::Union::FollowCurrentDisplay(d_idx)) => {
                        self.handler.set_current_display(d_idx);
                    }
                    _ => {}
                },
                Some(message::Union::TestDelay(t)) => {
                    self.handler.handle_test_delay(t, peer).await;
                }
                Some(message::Union::AudioFrame(frame)) => {
                    if !self.handler.lc.read().unwrap().disable_audio.v {
                        self.audio_sender
                            .send(MediaData::AudioFrame(Box::new(frame)))
                            .ok();
                    }
                }
                Some(message::Union::FileAction(action)) => match action.union {
                    Some(file_action::Union::Send(_s)) => match _s.file_type.enum_value() {
                        #[cfg(target_os = "windows")]
                        Ok(file_transfer_send_request::FileType::Printer) => {
                            #[cfg(feature = "flutter")]
                            let action = LocalConfig::get_option(
                                config::keys::OPTION_PRINTER_INCOMING_JOB_ACTION,
                            );
                            #[cfg(not(feature = "flutter"))]
                            let action = "";
                            if action == "dismiss" {
                                // Just ignore the incoming print job.
                            } else {
                                let id = fs::get_next_job_id();
                                #[cfg(feature = "flutter")]
                                let allow_auto_print = LocalConfig::get_bool_option(
                                    config::keys::OPTION_PRINTER_ALLOW_AUTO_PRINT,
                                );
                                #[cfg(not(feature = "flutter"))]
                                let allow_auto_print = false;
                                if allow_auto_print {
                                    let printer_name = if action == "" {
                                        "".to_string()
                                    } else {
                                        LocalConfig::get_option(
                                            config::keys::OPTION_PRINTER_SELECTED_NAME,
                                        )
                                    };
                                    self.handler.printer_response(id, _s.path, printer_name);
                                } else {
                                    self.handler.printer_request(id, _s.path);
                                }
                            }
                        }
                        _ => {}
                    },
                    Some(file_action::Union::SendConfirm(c)) => {
                        if let Some(job) = fs::get_job(c.id, &mut self.read_jobs) {
                            job.confirm(&c).await;
                        }
                    }
                    _ => {}
                },
                Some(message::Union::MessageBox(msgbox)) => {
                    #[cfg(not(any(target_os = "android", target_os = "ios")))]
                    if [crate::qrd_paste::SKIPPED, crate::qrd_paste::FAILED]
                        .contains(&msgbox.text.as_str())
                    {
                        self.handler.lc.read().unwrap().qrd_agent.paste_skipped();
                    }
                    let mut link = msgbox.link;
                    if let Some(v) = config::HELPER_URL.get(&link as &str) {
                        link = v.to_string();
                    } else {
                        log::warn!("Message box ignore link {} for security", &link);
                        link = "".to_string();
                    }
                    self.handler
                        .msgbox(&msgbox.msgtype, &msgbox.title, &msgbox.text, &link);
                }
                Some(message::Union::VoiceCallRequest(request)) => {
                    if request.is_connect {
                        // TODO: maybe we will do a voice call from the peer in the future.
                    } else {
                        log::debug!("The remote has requested to close the voice call");
                        if let Some(sender) = self.stop_voice_call_sender.take() {
                            allow_err!(sender.send(()));
                            self.handler.on_voice_call_closed("");
                        }
                    }
                }
                Some(message::Union::VoiceCallResponse(response)) => {
                    let ts = std::mem::replace(&mut self.voice_call_request_timestamp, None);
                    if let Some(ts) = ts {
                        if response.req_timestamp != ts.get() {
                            log::debug!("Possible encountering a voice call attack.");
                        } else {
                            if response.accepted {
                                // The peer accepted the voice call.
                                self.handler.on_voice_call_started();
                                self.stop_voice_call_sender = self.start_voice_call();
                            } else {
                                // The peer refused the voice call.
                                self.handler.on_voice_call_closed("");
                            }
                        }
                    }
                }
                Some(message::Union::PeerInfo(pi)) => {
                    self.handler.set_displays(&pi.displays);
                    (self.handler.lc.read().unwrap().qrd_agent).update_host(&pi.platform_additions);
                    self.handler.set_platform_additions(&pi.platform_additions);
                }
                Some(message::Union::ScreenshotResponse(response)) => {
                    #[cfg(all(
                        feature = "flutter",
                        not(any(target_os = "android", target_os = "ios"))
                    ))]
                    if crate::flutter::qrd_agent_screenshot(
                        &self.handler.get_id(),
                        &response.sid,
                        &response.data,
                    ) {
                        return true;
                    }
                    crate::client::screenshot::set_screenshot(response.data);
                    self.handler
                        .handle_screenshot_resp(response.sid, response.msg);
                }
                Some(message::Union::TerminalResponse(response)) => {
                    use hbb_common::message_proto::terminal_response::Union;
                    if let Some(Union::Opened(opened)) = &response.union {
                        if opened.success && !opened.service_id.is_empty() {
                            let mut lc = self.handler.lc.write().unwrap();
                            lc.qrd_terminal_told(opened.service_id.clone());
                        }
                    }
                    self.handler.handle_terminal_response(response);
                }
                _ => {}
            }
        }
        true
    }

    fn set_peer_info(&mut self, pi: &PeerInfo) {
        self.peer_info.platform = pi.platform.clone();

        // Check features field for terminal support
        if let Some(features) = pi.features.as_ref() {
            self.peer_info.support_terminal = features.terminal;
        }

        if let Ok(platform_additions) =
            serde_json::from_str::<HashMap<String, serde_json::Value>>(&pi.platform_additions)
        {
            self.peer_info.is_installed = platform_additions
                .get("is_installed")
                .map(|v| v.as_bool())
                .flatten()
                .unwrap_or(false);
            self.peer_info.idd_impl = platform_additions
                .get("idd_impl")
                .map(|v| v.as_str())
                .flatten()
                .unwrap_or_default()
                .to_string();
            self.peer_info.support_view_camera = platform_additions
                .get("support_view_camera")
                .map(|v| v.as_bool())
                .flatten()
                .unwrap_or(false);
        }
    }

    async fn handle_back_notification(&mut self, notification: BackNotification) -> bool {
        match notification.union {
            Some(back_notification::Union::BlockInputState(state)) => {
                self.handle_back_msg_block_input(
                    state.enum_value_or(back_notification::BlockInputState::BlkStateUnknown),
                    notification.details,
                )
                .await;
            }
            Some(back_notification::Union::PrivacyModeState(state)) => {
                if !self
                    .handle_back_msg_privacy_mode(
                        state.enum_value_or(back_notification::PrivacyModeState::PrvStateUnknown),
                        notification.details,
                        notification.impl_key,
                    )
                    .await
                {
                    return false;
                }
            }
            _ => {}
        }
        true
    }

    #[inline(always)]
    fn update_block_input_state(&mut self, on: bool) {
        self.handler.update_block_input_state(on);
    }

    async fn handle_back_msg_block_input(
        &mut self,
        state: back_notification::BlockInputState,
        details: String,
    ) {
        match state {
            back_notification::BlockInputState::BlkOnSucceeded => {
                self.update_block_input_state(true);
            }
            back_notification::BlockInputState::BlkOnFailed => {
                self.handler.msgbox(
                    "custom-error",
                    "Block user input",
                    if details.is_empty() {
                        "Failed"
                    } else {
                        &details
                    },
                    "",
                );
                self.update_block_input_state(false);
            }
            back_notification::BlockInputState::BlkOffSucceeded => {
                self.update_block_input_state(false);
            }
            back_notification::BlockInputState::BlkOffFailed => {
                self.handler.msgbox(
                    "custom-error",
                    "Unblock user input",
                    if details.is_empty() {
                        "Failed"
                    } else {
                        &details
                    },
                    "",
                );
            }
            _ => {}
        }
    }

    #[inline(always)]
    fn update_privacy_mode(&mut self, impl_key: String, on: bool) {
        // For compatibility, version < 1.2.4, the default value is 'privacy_mode_impl_mag'.
        let impl_key = if impl_key.is_empty() {
            "privacy_mode_impl_mag".to_string()
        } else {
            impl_key
        };
        let mut lc = self.handler.lc.write().unwrap();
        lc.qrd_privacy_told(on, on.then_some(impl_key));
        drop(lc);

        self.handler.update_privacy_mode();
    }

    async fn handle_back_msg_privacy_mode(
        &mut self,
        state: back_notification::PrivacyModeState,
        details: String,
        impl_key: String,
    ) -> bool {
        match state {
            back_notification::PrivacyModeState::PrvOnByOther => {
                self.handler.msgbox(
                    "error",
                    "Connecting...",
                    "Someone turns on privacy mode, exit",
                    "",
                );
                return false;
            }
            back_notification::PrivacyModeState::PrvNotSupported => {
                self.handler
                    .msgbox("custom-error", "Privacy mode", "Unsupported", "");
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOnSucceeded => {
                self.handler
                    .msgbox("custom-nocancel", "Privacy mode", "Enter privacy mode", "");
                self.update_privacy_mode(impl_key, true);
            }
            back_notification::PrivacyModeState::PrvOnFailedDenied => {
                self.handler
                    .msgbox("custom-error", "Privacy mode", "Peer denied", "");
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOnFailedPlugin => {
                self.handler
                    .msgbox("custom-error", "Privacy mode", "Please install plugins", "");
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOnFailed => {
                self.handler.msgbox(
                    "custom-error",
                    "Privacy mode",
                    if details.is_empty() {
                        "Failed"
                    } else {
                        &details
                    },
                    "",
                );
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOffSucceeded => {
                self.handler
                    .msgbox("custom-nocancel", "Privacy mode", "Exit privacy mode", "");
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOffByPeer => {
                self.handler
                    .msgbox("custom-error", "Privacy mode", "Peer exit", "");
                self.update_privacy_mode(impl_key, false);
            }
            back_notification::PrivacyModeState::PrvOffFailed => {
                self.handler.msgbox(
                    "custom-error",
                    "Privacy mode",
                    if details.is_empty() {
                        "Failed to turn off"
                    } else {
                        &details
                    },
                    "",
                );
            }
            back_notification::PrivacyModeState::PrvOffUnknown => {
                self.handler
                    .msgbox("custom-error", "Privacy mode", "Turned off", "");
                // log::error!("Privacy mode is turned off with unknown reason");
                self.update_privacy_mode(impl_key, false);
            }
            _ => {}
        }
        true
    }

    #[cfg(all(target_os = "windows", not(feature = "flutter")))]
    fn check_clipboard_file_context(&self) {
        let enabled = *self.handler.server_file_transfer_enabled.read().unwrap()
            && self.handler.lc.read().unwrap().enable_file_copy_paste.v;
        ContextSend::enable(enabled);
    }

    #[cfg(any(target_os = "windows", feature = "unix-file-copy-paste"))]
    async fn handle_cliprdr_msg(
        &mut self,
        clip: hbb_common::message_proto::Cliprdr,
        _peer: &mut Stream,
    ) {
        log::debug!("handling cliprdr msg from server peer");
        #[cfg(feature = "flutter")]
        if let Some(hbb_common::message_proto::cliprdr::Union::FormatList(_)) = &clip.union {
            if self.client_conn_id
                != clipboard::get_client_conn_id(&crate::flutter::get_cur_peer_id()).unwrap_or(0)
            {
                return;
            }
        }

        let Some(clip) = crate::clipboard_file::msg_2_clip(clip) else {
            log::warn!("failed to decode cliprdr msg from server peer");
            return;
        };

        let is_stopping_allowed = clip.is_beginning_message();
        let file_transfer_enabled = self.handler.is_file_clipboard_required();
        let stop = is_stopping_allowed && !file_transfer_enabled;
        log::debug!(
                "Process clipboard message from server peer, stop: {}, is_stopping_allowed: {}, file_transfer_enabled: {}",
                stop, is_stopping_allowed, file_transfer_enabled);
        if !stop {
            #[cfg(any(
                target_os = "windows",
                all(target_os = "macos", feature = "unix-file-copy-paste")
            ))]
            if let Err(e) = ContextSend::make_sure_enabled() {
                log::error!("failed to restart clipboard context: {}", e);
            };
            #[cfg(target_os = "windows")]
            {
                let _ = ContextSend::proc(|context| -> ResultType<()> {
                    context
                        .server_clip_file(self.client_conn_id, clip)
                        .map_err(|e| e.into())
                });
            }
            #[cfg(feature = "unix-file-copy-paste")]
            if crate::is_support_file_copy_paste_num(self.handler.lc.read().unwrap().version) {
                let mut out_msgs = vec![];

                #[cfg(target_os = "macos")]
                if clipboard::platform::unix::macos::should_handle_msg(&clip) {
                    if let Err(e) = ContextSend::proc(|context| -> ResultType<()> {
                        context
                            .server_clip_file(self.client_conn_id, clip)
                            .map_err(|e| e.into())
                    }) {
                        log::error!("failed to handle cliprdr msg: {}", e);
                    }
                } else {
                    out_msgs = unix_file_clip::serve_clip_messages(
                        ClipboardSide::Client,
                        clip,
                        self.client_conn_id,
                    );
                }

                #[cfg(not(target_os = "macos"))]
                {
                    out_msgs = unix_file_clip::serve_clip_messages(
                        ClipboardSide::Client,
                        clip,
                        self.client_conn_id,
                    );
                }

                for msg in out_msgs.into_iter() {
                    allow_err!(_peer.send(&msg).await);
                }
            }
        }
    }

    fn new_video_thread(&mut self, display: usize) {
        let video_queue = Arc::new(RwLock::new(ArrayQueue::new(client::VIDEO_QUEUE_SIZE)));
        let (video_sender, video_receiver) = std::sync::mpsc::channel::<MediaData>();
        let decode_fps = Arc::new(RwLock::new(None));
        let frame_count = Arc::new(RwLock::new(0));
        let discard_queue = Arc::new(RwLock::new(false));
        let video_thread = VideoThread {
            video_queue: video_queue.clone(),
            video_sender,
            decode_fps: decode_fps.clone(),
            frame_count: frame_count.clone(),
            fps_control: Default::default(),
            discard_queue: discard_queue.clone(),
        };
        let handler = self.handler.ui_handler.clone();
        crate::client::start_video_thread(
            self.handler.clone(),
            display,
            video_receiver,
            video_queue,
            decode_fps,
            self.chroma.clone(),
            discard_queue,
            move |display: usize,
                  data: &mut scrap::ImageRgb,
                  _texture: *mut c_void,
                  pixelbuffer: bool| {
                *frame_count.write().unwrap() += 1;
                if pixelbuffer {
                    handler.on_rgba(display, data);
                } else {
                    #[cfg(all(feature = "vram", feature = "flutter"))]
                    handler.on_texture(display, _texture);
                }
            },
        );
        self.video_threads.insert(display, video_thread);
        if self.video_threads.len() == 1 {
            let auto_record =
                LocalConfig::get_bool_option(config::keys::OPTION_ALLOW_AUTO_RECORD_OUTGOING);
            self.handler.lc.write().unwrap().record_state = auto_record;
            self.update_record_state();
        }
    }

    fn update_record_state(&mut self) {
        // state
        let permission = self.handler.lc.read().unwrap().record_permission;
        if !permission {
            self.handler.lc.write().unwrap().record_state = false;
        }
        let state = self.handler.lc.read().unwrap().record_state;
        let start = state && permission;
        if self.last_record_state == start {
            return;
        }
        self.last_record_state = start;
        log::info!("record screen start: {start}");
        // update local
        for (_, v) in self.video_threads.iter_mut() {
            v.video_sender.send(MediaData::RecordScreen(start)).ok();
        }
        self.handler.update_record_status(start);
        // update remote
        let mut misc = Misc::new();
        misc.set_client_record_status(start);
        let mut msg = Message::new();
        msg.set_misc(misc);
        self.sender.send(Data::Message(msg)).ok();
    }
}

struct RemoveJob {
    files: Vec<FileEntry>,
    path: String,
    sep: &'static str,
    is_remote: bool,
    no_confirm: bool,
    last_update_job_status: Instant,
}

impl RemoveJob {
    fn new(files: Vec<FileEntry>, path: String, sep: &'static str, is_remote: bool) -> Self {
        Self {
            files,
            path,
            sep,
            is_remote,
            no_confirm: false,
            last_update_job_status: Instant::now(),
        }
    }

    pub fn _gen_meta(&self) -> RemoveJobMeta {
        RemoveJobMeta {
            path: self.path.clone(),
            is_remote: self.is_remote,
            no_confirm: self.no_confirm,
        }
    }
}

#[derive(Debug, Default)]
struct FpsControl {
    refresh_times: usize,
    last_refresh_instant: Option<Instant>,
    idle_counter: usize,
    inactive_counter: usize,
}

struct VideoThread {
    video_queue: Arc<RwLock<ArrayQueue<(VideoFrame, std::time::Instant)>>>,
    video_sender: MediaSender,
    decode_fps: Arc<RwLock<Option<usize>>>,
    frame_count: Arc<RwLock<usize>>,
    discard_queue: Arc<RwLock<bool>>,
    fps_control: FpsControl,
}

impl Drop for VideoThread {
    fn drop(&mut self) {
        // since channels are buffered, messages sent before the disconnect will still be properly received.
        *self.discard_queue.write().unwrap() = true;
    }
}

#[cfg(all(
    test,
    feature = "flutter",
    not(any(target_os = "android", target_os = "ios"))
))]
#[path = "qrd_drop_tests.rs"]
mod qrd_drop_tests;
