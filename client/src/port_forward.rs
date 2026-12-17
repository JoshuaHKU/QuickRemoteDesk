use std::sync::{Arc, RwLock};

use crate::client::*;
use hbb_common::{
    allow_err, bail,
    config::READ_TIMEOUT,
    futures::{SinkExt, StreamExt},
    log,
    message_proto::*,
    protobuf::Message as _,
    rendezvous_proto::ConnType,
    tcp, timeout,
    tokio::{self, net::TcpStream, sync::mpsc},
    tokio_util::codec::{BytesCodec, Framed},
    ResultType, Stream,
};

fn run_rdp(port: u16) {
    std::process::Command::new("cmdkey")
        .arg("/delete:localhost")
        .output()
        .ok();
    let username = std::env::var("rdp_username").unwrap_or_default();
    let password = std::env::var("rdp_password").unwrap_or_default();
    if !username.is_empty() || !password.is_empty() {
        let mut args = vec!["/generic:localhost".to_owned()];
        if !username.is_empty() {
            args.push(format!("/user:{}", username));
        }
        if !password.is_empty() {
            args.push(format!("/pass:{}", password));
        }
        std::process::Command::new("cmdkey")
            .args(&args)
            .output()
            .ok();
    }
    std::process::Command::new("mstsc")
        .arg(format!("/v:localhost:{}", port))
        .spawn()
        .ok();
}

pub async fn listen(
    id: String,
    password: String,
    port: i32,
    interface: impl Interface,
    ui_receiver: mpsc::UnboundedReceiver<Data>,
    key: &str,
    token: &str,
    lc: Arc<RwLock<LoginConfigHandler>>,
    remote_host: String,
    remote_port: i32,
) -> ResultType<()> {
    let listener = tcp::new_listener(format!("127.0.0.1:{}", port), true).await?;
    let addr = listener.local_addr()?;
    log::info!("listening on port {:?}", addr);
    let is_rdp = port == 0;
    if is_rdp {
        run_rdp(addr.port());
    }
    let mut ui_receiver = ui_receiver;
    loop {
        tokio::select! {
            Ok((forward, addr)) = listener.accept() => {
                log::info!("new connection from {:?}", addr);
                lc.write().unwrap().port_forward = (remote_host.clone(), remote_port);
                let id = id.clone();
                let password = password.clone();
                let mut forward = Framed::new(forward, BytesCodec::new());
                let mut close_port_forward = false;
                match connect_and_login(&id, &password, &mut ui_receiver, interface.clone(), &mut forward, key, token, is_rdp, &mut close_port_forward).await {
                    Ok(Some(stream)) => {
                        let interface = interface.clone();
                        tokio::spawn(async move {
                            if let Err(err) = run_forward(forward, stream).await {
                                interface.msgbox("error", "Error", &err.to_string(), "");
                            }
                            log::info!("connection from {:?} closed", addr);
                       });
                    }
                    _ if close_port_forward => {
                        break;
                    }
                    Err(err) => {
                        interface.on_establish_connection_error(err.to_string());
                    }
                    _ => {}
                }
            }
            d = ui_receiver.recv() => {
                match d {
                    Some(Data::Close) => {
                        break;
                    }
                    Some(Data::NewRDP) => {
                        println!("receive run_rdp from ui_receiver");
                        run_rdp(addr.port());
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn connect_and_login(
    id: &str,
    password: &str,
    ui_receiver: &mut mpsc::UnboundedReceiver<Data>,
    interface: impl Interface,
    forward: &mut Framed<TcpStream, BytesCodec>,
    key: &str,
    token: &str,
    is_rdp: bool,
    close_port_forward: &mut bool,
) -> ResultType<Option<Stream>> {
    let conn_type = if is_rdp {
        ConnType::RDP
    } else {
        ConnType::PORT_FORWARD
    };
    let ((mut stream, direct, _pk, _kcp, _stream_type, _first_addr), (feedback, rendezvous_server)) =
        Client::start(id, key, token, conn_type, interface.clone()).await?;
    interface.update_direct(Some(direct));
    match crate::client::QrdInsecure::of(
        stream.is_secured(),
        crate::common::is_direct_ip_access(id),
    ) {
        None => {}
        // QRD (doc 29c C-1): not asked here (as before); logged so that a
        // plaintext forward can at least be found afterwards.
        Some(crate::client::QrdInsecure::DirectIp) => {
            log::warn!("qrd-insecure: port forward to {id} over direct IP is not encrypted")
        }
        Some(kind) => {
            if !confirm_insecure_connection(&interface, ui_receiver, kind).await {
                *close_port_forward = true;
                return Ok(None);
            }
        }
    }
    // Doc 30 (b50): a LAN device seen for the first time.
    if !crate::client::confirm_lan_device(&interface, ui_receiver).await {
        *close_port_forward = true;
        return Ok(None);
    }
    let mut buffer = Vec::new();
    let mut received = false;

    let _keep_it = hc_connection(feedback, rendezvous_server, token).await;

    loop {
        tokio::select! {
            res = timeout(READ_TIMEOUT, stream.next()) => match res {
                Err(_) => {
                    bail!("Timeout");
                }
                Ok(Some(Ok(bytes))) => {
                    if !received {
                        received = true;
                        interface.update_received(true);
                    }
                    let msg_in = Message::parse_from_bytes(&bytes)?;
                    match msg_in.union {
                        Some(message::Union::Hash(hash)) => {
                            interface.handle_hash(password, hash, &mut stream).await;
                        }
                        Some(message::Union::LoginResponse(lr)) => match lr.union {
                            Some(login_response::Union::Error(err)) => {
                                if !interface.handle_login_error(&err) {
                                    return Ok(None);
                                }
                            }
                            Some(login_response::Union::PeerInfo(pi)) => {
                                interface.handle_peer_info(pi);
                                break;
                            }
                            _ => {}
                        }
                        Some(message::Union::TestDelay(t)) => {
                            interface.handle_test_delay(t, &mut stream).await;
                        }
                        _ => {}
                    }
                }
                Ok(Some(Err(err))) => {
                    bail!("Connection closed: {}", err);
                }
                _ => {
                    bail!("Reset by the peer");
                }
            },
            d = ui_receiver.recv() => {
                match d {
                    Some(Data::Login((os_username, os_password, password, remember))) => {
                        interface.handle_login_from_ui(os_username, os_password, password, remember, &mut stream).await;
                    }
                    Some(Data::Message(msg)) => {
                        allow_err!(stream.send(&msg).await);
                    }
                    _ => {}
                }
            },
            res = forward.next() => {
                if let Some(Ok(bytes)) = res {
                    buffer.extend(bytes);
                } else {
                    return Ok(None);
                }
            },
        }
    }
    let encrypted = stream.start_tunnel();
    interface.qrd_encryption(if encrypted { "new" } else { "none" });
    if !encrypted {
        log::warn!("the tunnel to {id} is not encrypted");
    }
    if !buffer.is_empty() {
        allow_err!(stream.send_tunnel(buffer.into()).await);
    }
    Ok(Some(stream))
}

async fn run_forward(forward: Framed<TcpStream, BytesCodec>, stream: Stream) -> ResultType<()> {
    log::info!("new port forwarding connection started");
    let mut forward = forward;
    let mut stream = stream;
    loop {
        tokio::select! {
            res = forward.next() => {
                if let Some(Ok(bytes)) = res {
                    allow_err!(stream.send_tunnel(bytes.into()).await);
                } else {
                    break;
                }
            },
            res = stream.next() => {
                if let Some(Ok(bytes)) = res {
                    allow_err!(forward.send(bytes).await);
                } else {
                    break;
                }
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod qrd_tunnel_tests {
    use super::*;
    use hbb_common::{
        sodiumoxide::crypto::secretbox,
        tcp::Encrypt,
        tokio::io::{AsyncReadExt, AsyncWriteExt},
    };
    use std::sync::Mutex;

    const MARK: &[u8] = b"PLAINTEXT-MARKER";

    /// client <-> run_forward <-> a wire that keeps a copy <-> the controlled
    /// side's loop, which echoes. Returns what went over the wire.
    async fn run(v2: bool, data: Vec<u8>) -> Vec<u8> {
        let wire = Arc::new(Mutex::new(Vec::new()));
        let far = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let far_addr = far.local_addr().unwrap();
        let tap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap.local_addr().unwrap();
        let w = wire.clone();
        tokio::spawn(async move {
            let (a, _) = tap.accept().await.unwrap();
            let b = TcpStream::connect(far_addr).await.unwrap();
            let (ar, aw) = a.into_split();
            let (br, bw) = b.into_split();
            for (mut r, mut out) in [(ar, bw), (br, aw)] {
                let w = w.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    while let Ok(n @ 1..) = r.read(&mut buf).await {
                        w.lock().unwrap().extend_from_slice(&buf[..n]);
                        out.write_all(&buf[..n]).await.unwrap();
                    }
                });
            }
        });
        let key = secretbox::gen_key();
        let enc = |controller| {
            if v2 {
                Encrypt::new_v2(key.clone(), &[b"t"], controller).unwrap()
            } else {
                Encrypt::new(key.clone())
            }
        };
        let (near_enc, far_enc) = (enc(true), enc(false));
        tokio::spawn(async move {
            let (s, a) = far.accept().await.unwrap();
            let mut s = Stream::from(s, a);
            s.set_encrypt(far_enc);
            assert_eq!(s.start_tunnel(), v2);
            while let Some(Ok(b)) = s.next().await {
                s.send_tunnel(b.into()).await.unwrap();
            }
        });
        let s = TcpStream::connect(tap_addr).await.unwrap();
        let mut s = Stream::from(s, tap_addr);
        s.set_encrypt(near_enc);
        assert_eq!(s.start_tunnel(), v2);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (fwd, _) = l.accept().await.unwrap();
        let done = tokio::spawn(run_forward(Framed::new(fwd, BytesCodec::new()), s));
        let (mut ur, mut uw) = user.into_split();
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            uw.write_all(&sent).await.unwrap();
            uw
        });
        let mut back = vec![0u8; data.len()];
        ur.read_exact(&mut back).await.unwrap();
        assert!(back == data, "the same bytes came back");
        // The user's program closes: the tunnel ends.
        drop(writer.await.unwrap());
        drop(ur);
        timeout(5_000, done).await.unwrap().unwrap().unwrap();
        let w = wire.lock().unwrap().clone();
        w
    }

    fn data() -> Vec<u8> {
        let mut d: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        d[1000..1000 + MARK.len()].copy_from_slice(MARK);
        d
    }

    fn seen(wire: &[u8]) -> bool {
        wire.windows(MARK.len()).any(|w| w == MARK)
    }

    #[tokio::test]
    async fn qrd_tunnel_v2_is_encrypted() {
        assert!(!seen(&run(true, data()).await));
    }

    /// Old peers: bare, as before (and the check above can see it).
    #[tokio::test]
    async fn qrd_tunnel_v1_is_bare() {
        assert!(seen(&run(false, data()).await));
    }
}
