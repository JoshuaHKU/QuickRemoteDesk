use crate::{bail, bytes_codec::BytesCodec, config::Socks5Server, proxy::Proxy, ResultType};
use anyhow::Context as AnyhowCtx;
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use protobuf::Message;
use sodiumoxide::crypto::{
    box_, generichash,
    secretbox::{self, Key, Nonce},
};
use std::{
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{lookup_host, TcpListener, TcpSocket, ToSocketAddrs},
};
use tokio_socks::IntoTargetAddr;
use tokio_util::codec::Framed;
use zeroize::Zeroizing;

pub trait TcpStreamTrait: AsyncRead + AsyncWrite + Unpin {}
pub struct DynTcpStream(pub Box<dyn TcpStreamTrait + Send + Sync>);

/// Session encryption: XSalsa20-Poly1305 with a frame counter as the nonce.
///
/// Version 1 (upstream) uses one key both ways, so frame n of one direction and
/// frame n of the other share key and nonce. Version 2 (doc 44) has a key per
/// direction and refuses frames too short to carry a tag.
///
/// 会话加密：XSalsa20-Poly1305，以帧计数作随机数。第 1 版（上游）两个方向共用
/// 一把密钥，两边第 n 帧的密钥和随机数相同，这会泄露明文的关系。第 2 版（文档 44）
/// 每个方向各用一把密钥，并拒绝短到放不下校验值的帧。
#[derive(Clone)]
pub struct Encrypt {
    /// The key agreed in the handshake. Version 2 only derives keys from it.
    base: Key,
    tx: Key,
    rx: Key,
    v2: bool,
    /// Frames sealed and opened so far: the last nonce used each way.
    pub sent: u64,
    pub received: u64,
}

/// The session encryption version this build offers (`IdPk.qrd_enc`).
pub const QRD_ENC_VERSION: u32 = 2;

/// Largest piece of tunnel data sealed as one frame.
const TUNNEL_CHUNK: usize = 256 * 1024;
pub(crate) fn tunnel_chunks(mut b: Bytes) -> impl Iterator<Item = Bytes> {
    std::iter::from_fn(move || {
        if b.is_empty() {
            return None;
        }
        let n = b.len().min(TUNNEL_CHUNK);
        Some(b.split_to(n))
    })
}

pub struct FramedStream(
    pub Framed<DynTcpStream, BytesCodec>,
    pub SocketAddr,
    pub Option<Encrypt>,
    pub u64,
);

impl Deref for FramedStream {
    type Target = Framed<DynTcpStream, BytesCodec>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for FramedStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Deref for DynTcpStream {
    type Target = Box<dyn TcpStreamTrait + Send + Sync>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DynTcpStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub(crate) fn new_socket(
    addr: std::net::SocketAddr,
    reuse: bool,
) -> Result<TcpSocket, std::io::Error> {
    let socket = match addr {
        std::net::SocketAddr::V4(..) => TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };
    if reuse {
        // windows has no reuse_port, but its reuse_address
        // almost equals to unix's reuse_port + reuse_address,
        // though may introduce nondeterministic behavior
        // illumos has no support for SO_REUSEPORT
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuseport(true).ok();
        socket.set_reuseaddr(true).ok();
    }
    socket.bind(addr)?;
    Ok(socket)
}

/// legacy 1.9 (send backpressure): unsent bytes the kernel may hold for a TCP socket.
/// Without a limit, several MB of video sit in the send buffer on a congested
/// path: the writer never blocks, so the host's link estimate (fast.6, which
/// watches for blocked sends) never sees the congestion and never lowers the
/// bitrate, while latency grows. 128 KB is a few frames at relay bitrates and
/// does not cap throughput (only data not yet sent counts).
pub const NOTSENT_LOWAT: i32 = 128 * 1024;

/// Applies `NOTSENT_LOWAT` (macOS and Linux; a no-op elsewhere). Best effort.
pub fn set_notsent_lowat(s: &tokio::net::TcpStream) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use std::os::unix::io::AsRawFd;
        #[cfg(target_os = "macos")]
        const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;
        #[cfg(target_os = "linux")]
        const TCP_NOTSENT_LOWAT: libc::c_int = 25;
        let v: libc::c_int = NOTSENT_LOWAT;
        let r = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT,
                &v as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r != 0 {
            log::debug!(
                "TCP_NOTSENT_LOWAT not set: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = s;
}

impl FramedStream {
    pub async fn new<T: ToSocketAddrs + std::fmt::Display>(
        remote_addr: T,
        local_addr: Option<SocketAddr>,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        for remote_addr in lookup_host(&remote_addr).await? {
            let local = if let Some(addr) = local_addr {
                addr
            } else {
                crate::config::Config::get_any_listen_addr(remote_addr.is_ipv4())
            };
            if let Ok(socket) = new_socket(local, true) {
                if let Ok(Ok(stream)) =
                    super::timeout(ms_timeout, socket.connect(remote_addr)).await
                {
                    stream.set_nodelay(true).ok();
                    set_notsent_lowat(&stream);
                    let addr = stream.local_addr()?;
                    return Ok(Self(
                        Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
                        addr,
                        None,
                        0,
                    ));
                }
            }
        }
        bail!(format!("Failed to connect to {remote_addr}"));
    }

    pub async fn connect<'t, T>(
        target: T,
        local_addr: Option<SocketAddr>,
        proxy_conf: &Socks5Server,
        ms_timeout: u64,
    ) -> ResultType<Self>
    where
        T: IntoTargetAddr<'t>,
    {
        let proxy = Proxy::from_conf(proxy_conf, Some(ms_timeout))?;
        proxy.connect::<T>(target, local_addr).await
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.1
    }

    pub fn set_send_timeout(&mut self, ms: u64) {
        self.3 = ms;
    }

    pub fn from(stream: impl TcpStreamTrait + Send + Sync + 'static, addr: SocketAddr) -> Self {
        Self(
            Framed::new(DynTcpStream(Box::new(stream)), BytesCodec::new()),
            addr,
            None,
            0,
        )
    }

    /// QRDesk doc 53: like [`Self::from`], with bytes already read from
    /// `stream` (a frame the peer sent right behind the last one read through
    /// another framing of the same stream). They are read first.
    pub fn from_with_buffered(
        stream: impl TcpStreamTrait + Send + Sync + 'static,
        addr: SocketAddr,
        read_buf: BytesMut,
    ) -> Self {
        let mut parts = tokio_util::codec::FramedParts::new::<Bytes>(
            DynTcpStream(Box::new(stream)),
            BytesCodec::new(),
        );
        parts.read_buf = read_buf;
        Self(Framed::from_parts(parts), addr, None, 0)
    }

    pub fn set_raw(&mut self) {
        self.0.codec_mut().set_raw();
        self.2 = None;
    }

    /// QRD (doc 29c C-2): the largest frame the peer may announce; a bigger
    /// header fails the read with `InvalidData` before anything is buffered.
    /// `usize::MAX` (the default) means no limit.
    ///
    /// 限制对端可以声明的帧长，登录前用小值，防止未登录者让本机分配大块内存。
    pub fn set_max_packet_length(&mut self, n: usize) {
        self.0.codec_mut().set_max_packet_length(n);
    }

    pub fn is_secured(&self) -> bool {
        self.2.is_some()
    }

    #[inline]
    pub async fn send(&mut self, msg: &impl Message) -> ResultType<()> {
        self.send_raw(msg.write_to_bytes()?).await
    }

    #[inline]
    pub async fn send_raw(&mut self, msg: Vec<u8>) -> ResultType<()> {
        let mut msg = msg;
        if let Some(key) = self.2.as_mut() {
            msg = key.enc(&msg);
        }
        self.send_bytes(bytes::Bytes::from(msg)).await?;
        Ok(())
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: Bytes) -> ResultType<()> {
        if self.3 > 0 {
            super::timeout(self.3, self.0.send(bytes)).await??;
        } else {
            self.0.send(bytes).await?;
        }
        Ok(())
    }

    #[inline]
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        let mut res = self.0.next().await;
        if let Some(Ok(bytes)) = res.as_mut() {
            if let Some(key) = self.2.as_mut() {
                if let Err(err) = key.dec(bytes) {
                    return Some(Err(err));
                }
            }
        }
        res
    }

    #[inline]
    pub async fn next_timeout(&mut self, ms: u64) -> Option<Result<BytesMut, Error>> {
        if let Ok(res) = super::timeout(ms, self.next()).await {
            res
        } else {
            None
        }
    }

    pub fn set_key(&mut self, key: Key) {
        self.set_encrypt(Encrypt::new(key));
    }

    pub fn set_encrypt(&mut self, enc: Encrypt) {
        self.2 = Some(enc);
    }

    /// The session encryption version in use; 0 = none.
    pub fn enc_version(&self) -> u32 {
        self.2.as_ref().map_or(0, |e| e.version())
    }

    fn get_nonce(seqnum: u64) -> Nonce {
        let mut nonce = Nonce([0u8; secretbox::NONCEBYTES]);
        nonce.0[..std::mem::size_of_val(&seqnum)].copy_from_slice(&seqnum.to_le_bytes());
        nonce
    }
}

const DEFAULT_BACKLOG: u32 = 128;

pub async fn new_listener<T: ToSocketAddrs>(addr: T, reuse: bool) -> ResultType<TcpListener> {
    if !reuse {
        Ok(TcpListener::bind(addr).await?)
    } else {
        let addr = lookup_host(&addr)
            .await?
            .next()
            .context("could not resolve to any address")?;
        new_socket(addr, true)?
            .listen(DEFAULT_BACKLOG)
            .map_err(anyhow::Error::msg)
    }
}

pub async fn listen_any(port: u16) -> ResultType<TcpListener> {
    if let Ok(mut socket) = TcpSocket::new_v6() {
        #[cfg(unix)]
        {
            // illumos has no support for SO_REUSEPORT
            #[cfg(not(target_os = "illumos"))]
            socket.set_reuseport(true).ok();
            socket.set_reuseaddr(true).ok();
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            let raw_fd = socket.into_raw_fd();
            let sock2 = unsafe { socket2::Socket::from_raw_fd(raw_fd) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_fd(sock2.into_raw_fd()) };
        }
        #[cfg(windows)]
        {
            use std::os::windows::prelude::{FromRawSocket, IntoRawSocket};
            let raw_socket = socket.into_raw_socket();
            let sock2 = unsafe { socket2::Socket::from_raw_socket(raw_socket) };
            sock2.set_only_v6(false).ok();
            socket = unsafe { TcpSocket::from_raw_socket(sock2.into_raw_socket()) };
        }
        if socket
            .bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
            .is_ok()
        {
            if let Ok(l) = socket.listen(DEFAULT_BACKLOG) {
                return Ok(l);
            }
        }
    }
    Ok(new_socket(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        true,
    )?
    .listen(DEFAULT_BACKLOG)?)
}

impl Unpin for DynTcpStream {}

impl AsyncRead for DynTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.0), cx, buf)
    }
}

impl AsyncWrite for DynTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl<R: AsyncRead + AsyncWrite + Unpin> TcpStreamTrait for R {}

impl Encrypt {
    pub fn new(key: Key) -> Self {
        Self {
            base: key.clone(),
            tx: key.clone(),
            rx: key,
            v2: false,
            sent: 0,
            received: 0,
        }
    }

    /// Version 2 (doc 44 §4.2). `transcript`: the handshake values both ends saw,
    /// in order (`SignedId.id`, the controller's public key, the sealed key).
    ///
    /// 由握手内容派生两个方向的密钥：握手中任何一处被改动，两端得到的密钥就不同，会话无法继续。
    pub fn new_v2(key: Key, transcript: &[&[u8]], controller: bool) -> ResultType<Self> {
        // Doc 46 CC-11: the derived bytes are key material; cleared when dropped.
        let hash = |key: Option<&[u8]>, parts: &[&[u8]]| -> ResultType<Zeroizing<Vec<u8>>> {
            let e = |_| anyhow::anyhow!("Handshake failed: key derivation");
            let mut st = generichash::State::new(Some(secretbox::KEYBYTES), key).map_err(e)?;
            for p in parts {
                st.update(p).map_err(e)?;
            }
            Ok(Zeroizing::new(st.finalize().map_err(e)?.as_ref().to_vec()))
        };
        let t = hash(None, transcript)?;
        let derive = |label: &[u8]| -> ResultType<Key> {
            Key::from_slice(&hash(Some(&key.0), &[label, &t])?)
                .context("Handshake failed: key derivation")
        };
        let c2s = derive(b"qrd-enc-2 c2s")?;
        let s2c = derive(b"qrd-enc-2 s2c")?;
        let (tx, rx) = if controller { (c2s, s2c) } else { (s2c, c2s) };
        Ok(Self {
            base: key,
            tx,
            rx,
            v2: true,
            sent: 0,
            received: 0,
        })
    }

    pub fn version(&self) -> u32 {
        if self.v2 {
            2
        } else {
            1
        }
    }

    /// The key agreed in the handshake, to derive other keys from (qrd_mig).
    pub(crate) fn base_key(&self) -> &[u8] {
        &self.base.0
    }

    /// Empty frames are keep-alives and pass as they are; version 1 let 1-byte frames pass
    /// too, and has to for older peers.
    ///
    /// 空帧是保活，原样通过。第 1 版连 1 字节的帧也放行，为兼容旧端只能保留。
    pub fn dec(&mut self, bytes: &mut BytesMut) -> Result<(), Error> {
        if bytes.is_empty() || (bytes.len() == 1 && !self.v2) {
            return Ok(());
        }
        self.received += 1;
        let nonce = FramedStream::get_nonce(self.received);
        match secretbox::open(bytes, &nonce, &self.rx) {
            Ok(res) => {
                bytes.clear();
                bytes.put_slice(&res);
                Ok(())
            }
            Err(()) => Err(Error::new(ErrorKind::Other, "decryption error")),
        }
    }

    /// Seals one frame under the next counter value: this side never uses a
    /// nonce twice (in version 1 the peer's frames share the key, see above).
    ///
    /// 计数先加一再使用，本端绝不重复使用随机数（第 1 版两端共用密钥，见上）。
    pub fn enc(&mut self, data: &[u8]) -> Vec<u8> {
        self.sent += 1;
        let nonce = FramedStream::get_nonce(self.sent);
        secretbox::seal(data, &nonce, &self.tx)
    }

    pub fn decode(
        symmetric_data: &[u8],
        their_pk_b: &[u8],
        our_sk_b: &box_::SecretKey,
    ) -> ResultType<Key> {
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            anyhow::bail!("Handshake failed: pk length {}", their_pk_b.len());
        }
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let mut pk_ = [0u8; box_::PUBLICKEYBYTES];
        pk_[..].copy_from_slice(their_pk_b);
        let their_pk_b = box_::PublicKey(pk_);
        let symmetric_key = box_::open(symmetric_data, &nonce, &their_pk_b, &our_sk_b)
            .map_err(|_| anyhow::anyhow!("Handshake failed: box decryption failure"))?;
        if symmetric_key.len() != secretbox::KEYBYTES {
            anyhow::bail!("Handshake failed: invalid secret key length from peer");
        }
        // Doc 46 CC-11: the opened key and the copy made here are cleared when
        // dropped; only the returned `Key` (zeroed on drop by sodiumoxide) stays.
        let symmetric_key = Zeroizing::new(symmetric_key);
        let mut key = Zeroizing::new([0u8; secretbox::KEYBYTES]);
        key[..].copy_from_slice(&symmetric_key);
        Ok(Key(*key))
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod notsent_tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[tokio::test]
    async fn lowat_is_applied() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        set_notsent_lowat(&c);
        #[cfg(target_os = "macos")]
        const OPT: libc::c_int = 0x201;
        #[cfg(target_os = "linux")]
        const OPT: libc::c_int = 25;
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(
                c.as_raw_fd(),
                libc::IPPROTO_TCP,
                OPT,
                &mut v as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(r, 0);
        assert_eq!(v, NOTSENT_LOWAT);
    }
}

#[cfg(test)]
mod qrd_enc_tests {
    use super::*;

    fn pair() -> (Encrypt, Encrypt) {
        let t: [&[u8]; 3] = [b"signed id", &[1; 32], &[2; 48]];
        let k = Key([7; 32]);
        (
            Encrypt::new_v2(k.clone(), &t, true).unwrap(),
            Encrypt::new_v2(k, &t, false).unwrap(),
        )
    }

    fn open(e: &mut Encrypt, ct: &[u8]) -> Option<Vec<u8>> {
        let mut b = BytesMut::from(ct);
        e.dec(&mut b).ok().map(|_| b.to_vec())
    }

    #[test]
    fn qrd_enc_v2_has_a_key_per_direction() {
        let (mut c, mut s) = pair();
        assert_eq!(c.version(), 2);
        for i in 0..3u8 {
            let up = c.enc(&[i; 40]);
            let down = s.enc(&[i; 40]);
            // Same plaintext, same counter: version 1 gives the same bytes.
            assert_ne!(up, down);
            assert_eq!(open(&mut s, &up).unwrap(), [i; 40]);
            assert_eq!(open(&mut c, &down).unwrap(), [i; 40]);
        }
        // A frame sent back to its sender, and one for version 1.
        let (mut c, _) = pair();
        let ct = c.enc(b"hello");
        assert!(open(&mut c, &ct).is_none());
        assert!(open(&mut Encrypt::new(Key([7; 32])), &ct).is_none());
        let mut v1 = Encrypt::new(Key([7; 32]));
        assert_eq!(v1.enc(b"x"), Encrypt::new(Key([7; 32])).enc(b"x"));
    }

    #[test]
    fn qrd_enc_v2_depends_on_the_handshake() {
        let (mut c, _) = pair();
        let t: [&[u8]; 3] = [b"signed ie", &[1; 32], &[2; 48]];
        let mut other = Encrypt::new_v2(Key([7; 32]), &t, false).unwrap();
        assert!(open(&mut other, &c.enc(b"hello")).is_none());
    }

    #[test]
    fn qrd_enc_short_frames() {
        for n in 1..16 {
            assert!(open(&mut pair().0, &vec![0u8; n]).is_none(), "{n}");
        }
        assert_eq!(open(&mut pair().0, &[]).unwrap(), b"");
        // Version 1 as it always was.
        assert_eq!(open(&mut Encrypt::new(Key([7; 32])), &[5]).unwrap(), [5]);
    }

    /// Fixed input, fixed output: the derivation is part of the protocol.
    #[test]
    fn qrd_enc_v2_vector() {
        let hex = |b: Vec<u8>| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let (mut c, mut s) = pair();
        assert_eq!(hex(c.enc(b"hi")), "556577079b60df616ec2fc8f9909901841e7");
        assert_eq!(hex(s.enc(b"hi")), "66db1ebfc94bd361f9bfd0d55ddb8f6922fe");
    }

    #[test]
    fn qrd_tunnel_data_is_cut_into_frames() {
        let d: Vec<u8> = (0..TUNNEL_CHUNK * 2 + 5).map(|i| i as u8).collect();
        let c: Vec<Bytes> = tunnel_chunks(d.clone().into()).collect();
        assert_eq!(c.len(), 3);
        assert_eq!(c.concat(), d);
        assert_eq!(tunnel_chunks(Bytes::new()).count(), 0);
    }
}
