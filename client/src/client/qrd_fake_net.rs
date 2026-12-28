//! For tests: an ID server, a relay and addresses of the device that nobody should call, all on
//! this machine. [`Client::start`] goes through them as it would through the real ones.
//!
//! 测试用：本机上的假 ID 服务器、假中继，以及“不该有人来连”的设备地址。[`Client::start`] 走的就是真实的
//! 那条路。

use super::*;
use crate::kcp_stream::diag::note;
use crate::kcp_stream::{KcpStream, QrdKcpOpts};
use crate::qrd_test_accept::accepted;
use hbb_common::{
    rand::Rng,
    sodiumoxide::crypto::sign,
    tokio::{net::TcpListener, sync::mpsc},
};
use std::net::Ipv4Addr;

/// The device's ID at the fake server.
pub const ID: &str = "fake-device";

/// How the server answers a `PunchHoleRequest`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Answer {
    /// The device is behind another exit and offers a relay (`RelayResponse`).
    Relay,
    /// Another exit, and the device's hole is punched (`PunchHoleResponse`).
    Punched,
    /// The same exit: the device's address in the local network.
    Local,
}

/// What came in.
#[derive(Default)]
pub struct Seen {
    pub punches: Vec<PunchHoleRequest>,
    /// Asked of the ID server, not of the relay.
    pub relay_requests: Vec<RequestRelay>,
    /// Attempts at the addresses of the device itself.
    pub direct: Vec<String>,
}

/// The device's end of a relayed connection.
pub struct Leg {
    pub stream: Stream,
    /// Keeps `stream` alive when it is KCP.
    pub kcp: Option<KcpStream>,
}

pub struct FakeNet {
    pub server: String,
    /// The server's public key, as in the settings.
    pub key: String,
    pub seen: Arc<Mutex<Seen>>,
    pub legs: mpsc::UnboundedReceiver<Leg>,
    pub device: (sign::PublicKey, sign::SecretKey),
}

pub struct Setup {
    pub answer: Answer,
    /// Without one its address refuses connections, or is not given at all.
    pub relay: bool,
    /// The relay also answers over UDP.
    pub relay_udp: bool,
    /// The server vouches for the device's key, so that the session is encrypted.
    pub signed: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            answer: Answer::Relay,
            relay: true,
            relay_udp: false,
            signed: false,
        }
    }
}

/// One port for both, chosen by the system.
pub async fn tcp_and_udp(ip: Ipv4Addr) -> (TcpListener, UdpSocket) {
    loop {
        let l = TcpListener::bind((ip, 0)).await.unwrap();
        // Another program may have the same port over UDP.
        if let Ok(u) = UdpSocket::bind(l.local_addr().unwrap()).await {
            return (l, u);
        }
    }
}

/// An address of the device: notes whoever calls there, over TCP or UDP.
async fn trap(ip: Ipv4Addr, seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let (l, udp) = tcp_and_udp(ip).await;
    let addr = l.local_addr().unwrap();
    let s = seen.clone();
    tokio::spawn(async move {
        let mut kept = Vec::new();
        while let Some((c, _)) = accepted(&l).await {
            s.lock().unwrap().direct.push(format!("TCP {addr}"));
            kept.push(c);
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            recv_from(&udp, &mut buf).await;
            seen.lock().unwrap().direct.push(format!("UDP {addr}"));
        }
    });
    addr
}

/// The next datagram, whatever the socket reports before. On Windows one that went to a port that
/// has closed, such as that of a client that is done, makes a later `recv_from` fail
/// (WSAECONNRESET); a loop that ends there leaves everybody else without a relay.
pub async fn recv_from(udp: &UdpSocket, buf: &mut [u8]) -> (usize, SocketAddr) {
    loop {
        match udp.recv_from(buf).await {
            Ok(got) => return got,
            Err(e) => {
                note(format!("{:?}: receiving: {e}", udp.local_addr().ok()));
                tokio::time::sleep(std::time::Duration::from_millis(5)).await
            }
        }
    }
}

/// Which ends of sessions (FIN, RST) got this far, and whether they went on.
fn note_end(d: &[u8], from: SocketAddr, to: SocketAddr, sent: std::io::Result<usize>) {
    let flags = d.get(12).copied().unwrap_or_default();
    if flags & 0x14 != 0 || sent.is_err() {
        note(format!("relay: {from} -> {to}, flags {flags:#x}: {sent:?}"));
    }
}

/// Which connection a datagram begins, by the numbers in its header, or `None` if it is no SYN. A
/// SYN that is sent again has the same.
fn begins(d: &[u8]) -> Option<[u8; 12]> {
    // SYN is 1, ACK is 2.
    (d.get(12)? & 3 == 1).then(|| *d.first_chunk().unwrap())
}

/// One session of a source.
struct Hop {
    /// See [`begins`].
    conn: Option<[u8; 12]>,
    to_device: Arc<UdpSocket>,
    back: tokio::task::AbortHandle,
}

/// One KCP session per source, as at the real relay. The system may give the port of a client that is
/// done to the next one: a new handshake from there is a new session, else it would go to the device's
/// end of the old one, which has closed, and nobody would ever answer.
///
/// 每个来源一条 KCP 会话，与真实中继相同。系统可能把已结束的客户端的端口分给下一个：从同一来源来的新握手要建
/// 新会话，否则会交给旧会话已关闭的那一端，永远没有应答。
async fn relay_udp(udp: UdpSocket, tx: mpsc::UnboundedSender<Leg>) {
    let front = Arc::new(udp);
    let mut hops: HashMap<SocketAddr, Hop> = HashMap::new();
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, from) = recv_from(&front, &mut buf).await;
        let conn = begins(&buf[..n]);
        if let Some(h) = hops.get(&from) {
            if conn.is_none() || conn == h.conn {
                let sent = h.to_device.send(&buf[..n]).await;
                note_end(&buf[..n], from, h.to_device.peer_addr().unwrap(), sent);
                continue;
            }
            note(format!("relay: {from} is another client now"));
            h.back.abort();
        }
        let hop = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let end = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        hop.connect(end.local_addr().unwrap()).await.unwrap();
        end.connect(hop.local_addr().unwrap()).await.unwrap();
        let (front, to_device) = (front.clone(), hop.clone());
        let back = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, end) = recv_from(&hop, &mut buf).await;
                let sent = front.send_to(&buf[..n], from).await;
                note_end(&buf[..n], end, from, sent);
            }
        })
        .abort_handle();
        let session = Hop {
            conn,
            to_device,
            back,
        };
        hops.insert(from, session);
        let (first, tx) = (buf[..n].to_vec(), tx.clone());
        tokio::spawn(async move {
            let opts = QrdKcpOpts {
                fec_k: 0,
                ..Default::default()
            };
            let end = Arc::new(end);
            let wait = std::time::Duration::from_secs(120);
            if let Ok((kcp, s)) = KcpStream::accept_fast(end, wait, &first, opts).await {
                join(s, Some(kcp), tx).await;
            }
        });
    }
}

/// A connection counts once it has asked for the relay: the transport not chosen says nothing.
async fn join(mut stream: Stream, kcp: Option<KcpStream>, tx: mpsc::UnboundedSender<Leg>) {
    if let Some(Ok(b)) = stream.next().await {
        let m = RendezvousMessage::parse_from_bytes(&b).unwrap();
        assert!(m.has_request_relay());
        tx.send(Leg { stream, kcp }).ok();
    }
}

impl FakeNet {
    pub async fn new(setup: Setup) -> Self {
        let seen: Arc<Mutex<Seen>> = Default::default();
        let device = sign::gen_keypair();
        let (pk, sk) = sign::gen_keypair();

        // The relay, over TCP and UDP at one port.
        let (tx, legs) = mpsc::unbounded_channel();
        let (l, udp) = tcp_and_udp(Ipv4Addr::LOCALHOST).await;
        let relay = l.local_addr().unwrap().to_string();
        if setup.relay {
            if setup.relay_udp {
                crate::qrd_relay::PATIENT.with(|p| p.set(true));
                tokio::spawn(relay_udp(udp, tx.clone()));
            }
            tokio::spawn(async move {
                while let Some((s, a)) = accepted(&l).await {
                    tokio::spawn(join(Stream::from(s, a), None, tx.clone()));
                }
            });
        }

        // The device's own addresses. The local one is where a candidate has to be.
        let near = trap(Ipv4Addr::LOCALHOST, seen.clone()).await;
        let mut candidates = Vec::new();
        if let Some(ip) = crate::qrd_candidates::local_private_v4().first() {
            let addr = trap(*ip, seen.clone()).await;
            candidates.push(Bytes::from(AddrMangle::encode(addr)));
        }
        let mut secret = vec![0u8; crate::qrd_candidates::SECRET_LEN];
        hbb_common::rand::thread_rng().fill(&mut secret[..]);

        let signed = if setup.signed {
            let id_pk = IdPk {
                id: ID.to_owned(),
                pk: Bytes::from(device.0 .0.to_vec()),
                ..Default::default()
            };
            sign::sign(&id_pk.write_to_bytes().unwrap(), &sk)
        } else {
            Vec::new()
        };

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = l.local_addr().unwrap().to_string();
        let noted = seen.clone();
        tokio::spawn(async move {
            while let Some((s, a)) = accepted(&l).await {
                let mut s = Stream::from(s, a);
                let (seen, relay) = (noted.clone(), relay.clone());
                let (candidates, secret) = (candidates.clone(), secret.clone());
                let signed = signed.clone();
                tokio::spawn(async move {
                    while let Some(Ok(b)) = s.next().await {
                        let mut out = RendezvousMessage::new();
                        match RendezvousMessage::parse_from_bytes(&b).unwrap().union {
                            Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                                seen.lock().unwrap().punches.push(ph);
                                if setup.answer == Answer::Relay {
                                    let mut rr = RelayResponse {
                                        uuid: "1".to_owned(),
                                        relay_server: relay.clone(),
                                        qrd_candidates: candidates.clone(),
                                        qrd_candidate_secret: secret.clone().into(),
                                        ..Default::default()
                                    };
                                    rr.set_pk(signed.clone().into());
                                    out.set_relay_response(rr);
                                } else {
                                    let mut r = PunchHoleResponse {
                                        socket_addr: AddrMangle::encode(near).into(),
                                        pk: signed.clone().into(),
                                        relay_server: if setup.relay {
                                            relay.clone()
                                        } else {
                                            String::new()
                                        },
                                        qrd_candidates: candidates.clone(),
                                        qrd_candidate_secret: secret.clone().into(),
                                        ..Default::default()
                                    };
                                    if setup.answer == Answer::Local {
                                        r.set_is_local(true);
                                    } else {
                                        r.set_nat_type(NatType::ASYMMETRIC);
                                    }
                                    out.set_punch_hole_response(r);
                                }
                            }
                            Some(rendezvous_message::Union::RequestRelay(rr)) => {
                                seen.lock().unwrap().relay_requests.push(rr);
                                out.set_relay_response(Default::default());
                            }
                            _ => continue,
                        }
                        s.send(&out).await.ok();
                    }
                });
            }
        });
        Self {
            server,
            key: crate::encode64(pk.0),
            seen,
            legs,
            device,
        }
    }

    /// What there is to connect to directly in the answer [`Answer::Relay`].
    pub fn has_candidates() -> bool {
        !crate::qrd_candidates::local_private_v4().is_empty()
    }

    /// Points a session at this server.
    pub fn aim(&self, lc: &RwLock<LoginConfigHandler>) {
        let server = (ID.to_owned(), self.server.clone(), self.key.clone());
        lc.write().unwrap().other_server = Some(server);
    }
}

/// The settings the tests stand in for are back for the next test in this thread.
impl Drop for FakeNet {
    fn drop(&mut self) {
        crate::qrd_relay::PATIENT.with(|p| p.set(false));
        crate::qrd_candidates::PREFER.with(|p| p.set(None));
        qrd_relay_wish::VIA.with(|p| p.set(None));
    }
}

/// The device's half of the handshake.
pub async fn secure(s: &mut Stream, device_sk: &sign::SecretKey) {
    use hbb_common::sodiumoxide::crypto::box_;
    let (pk, sk) = box_::gen_keypair();
    let id_pk = IdPk {
        id: ID.to_owned(),
        pk: Bytes::from(pk.0.to_vec()),
        qrd_enc: hbb_common::tcp::QRD_ENC_VERSION,
        ..Default::default()
    };
    let signed = sign::sign(&id_pk.write_to_bytes().unwrap(), device_sk);
    let mut m = Message::new();
    m.set_signed_id(SignedId {
        id: signed.clone().into(),
        ..Default::default()
    });
    s.send(&m).await.unwrap();
    let b = s.next().await.unwrap().unwrap();
    let Some(message::Union::PublicKey(answer)) = Message::parse_from_bytes(&b).unwrap().union
    else {
        panic!("no session key");
    };
    s.set_encrypt(crate::common::qrd_accept_session_key(&signed, &answer, &sk).unwrap());
}

/// Clients one after the other at the same address: each gets a session of its own.
#[tokio::test]
async fn qrd_fake_relay_gives_a_new_client_at_an_old_port_a_new_session() {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = relay.local_addr().unwrap();
    let (tx, mut legs) = mpsc::unbounded_channel();
    let relay = tokio::spawn(relay_udp(relay, tx));
    let mut port = 0;
    for i in 0..3u8 {
        let start = std::time::Instant::now();
        let udp = loop {
            match UdpSocket::bind(("127.0.0.1", port)).await {
                Ok(udp) => break udp,
                // The one before lets go of it in a task of its own.
                Err(e) => {
                    assert!(start.elapsed().as_secs() < 30, "port {port}: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await
                }
            }
        };
        port = udp.local_addr().unwrap().port();
        udp.connect(to).await.unwrap();
        let wait = std::time::Duration::from_secs(20);
        let opts = QrdKcpOpts {
            fec_k: 0,
            ..Default::default()
        };
        let hello = Bytes::from_static(b"hello");
        let connect = KcpStream::connect_qrd_data(Arc::new(udp), wait, 1, opts, hello);
        let (_kcp, mut stream) = connect.await.unwrap_or_else(|e| panic!("client {i}: {e}"));
        let mut m = RendezvousMessage::new();
        m.set_request_relay(RequestRelay {
            uuid: i.to_string(),
            ..Default::default()
        });
        stream.send(&m).await.unwrap();
        let leg = tokio::time::timeout(wait, legs.recv()).await;
        let mut leg = leg.unwrap_or_else(|_| panic!("no session for client {i}"));
        let leg = leg.as_mut().unwrap();
        leg.stream.send_bytes(vec![i; 9].into()).await.unwrap();
        let back = tokio::time::timeout(wait, stream.next()).await;
        assert_eq!(back.unwrap().unwrap().unwrap()[..], [i; 9]);
    }
    relay.abort();
    assert_eq!(begins(&[7; 5]), None);
    // SYN, SYN-ACK, data.
    for (flag, new) in [(1, true), (3, false), (8, false)] {
        let mut d = [7; 14];
        d[12] = flag;
        assert_eq!(begins(&d), new.then_some([7; 12]));
    }
}
