use crate::ResultType;
use anyhow::{anyhow, Context};
use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use protobuf::Message;
use socket2::{Domain, Socket, Type};
use std::net::SocketAddr;
use tokio::net::{lookup_host, ToSocketAddrs, UdpSocket};
use tokio_socks::{udp::Socks5UdpFramed, IntoTargetAddr, TargetAddr, ToProxyAddrs};
use tokio_util::{codec::BytesCodec, udp::UdpFramed};

/// Whether an error from receiving is about a single datagram, and the socket is as good as before.
///
/// On Windows an earlier datagram that was refused, or that ran out of hops, makes a later receive
/// fail (WSAECONNRESET 10054, WSAENETRESET 10052), even on a socket that is not connected; so does
/// one that is longer than the buffer (WSAEMSGSIZE 10040). Elsewhere only a connected socket
/// reports a refusal. This is left switched on (`SIO_UDP_CONNRESET`): it is also the quickest sign
/// that nobody listens at the other end.
///
/// 接收时的错误是否只关系到某一个数据报，套接字本身没有问题。Windows 上，先前发出的数据报被拒绝或跳数用尽，
/// 会让后面的接收报错（10054、10052），没有 connect 的套接字也一样；数据报比缓冲区长时报 10040。别的系统只有
/// connect 过的套接字才报告被拒绝。不关闭这个行为（`SIO_UDP_CONNRESET`）：它也是发现对端无人监听的最快途径。
pub fn is_about_one_datagram(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionRefused, ConnectionReset};
    matches!(e.kind(), ConnectionReset | ConnectionRefused)
        || (cfg!(windows) && matches!(e.raw_os_error(), Some(10040 | 10052)))
}

/// After such an error: not in a tight loop, should it repeat at once.
const ERROR_PAUSE: std::time::Duration = std::time::Duration::from_millis(5);

pub enum FramedSocket {
    Direct(UdpFramed<BytesCodec>),
    ProxySocks(Socks5UdpFramed),
}

fn new_socket(addr: SocketAddr, reuse: bool, buf_size: usize) -> Result<Socket, std::io::Error> {
    let socket = match addr {
        SocketAddr::V4(..) => Socket::new(Domain::ipv4(), Type::dgram(), None),
        SocketAddr::V6(..) => Socket::new(Domain::ipv6(), Type::dgram(), None),
    }?;
    if reuse {
        // windows has no reuse_port, but its reuse_address
        // almost equals to unix's reuse_port + reuse_address,
        // though may introduce nondeterministic behavior
        // illumos has no support for SO_REUSEPORT
        #[cfg(all(unix, not(target_os = "illumos")))]
        socket.set_reuse_port(true).ok();
        socket.set_reuse_address(true).ok();
    }
    // only nonblocking work with tokio, https://stackoverflow.com/questions/64649405/receiver-on-tokiompscchannel-only-receives-messages-when-buffer-is-full
    socket.set_nonblocking(true)?;
    if buf_size > 0 {
        socket.set_recv_buffer_size(buf_size).ok();
    }
    log::debug!(
        "Receive buf size of udp {}: {:?}",
        addr,
        socket.recv_buffer_size()
    );
    if addr.is_ipv6() && addr.ip().is_unspecified() && addr.port() > 0 {
        socket.set_only_v6(false).ok();
    }
    socket.bind(&addr.into())?;
    Ok(socket)
}

impl FramedSocket {
    pub async fn new<T: ToSocketAddrs>(addr: T) -> ResultType<Self> {
        Self::new_reuse(addr, false, 0).await
    }

    pub async fn new_reuse<T: ToSocketAddrs>(
        addr: T,
        reuse: bool,
        buf_size: usize,
    ) -> ResultType<Self> {
        let addr = lookup_host(&addr)
            .await?
            .next()
            .context("could not resolve to any address")?;
        Ok(Self::Direct(UdpFramed::new(
            UdpSocket::from_std(new_socket(addr, reuse, buf_size)?.into_udp_socket())?,
            BytesCodec::new(),
        )))
    }

    pub async fn new_proxy<'a, 't, P: ToProxyAddrs, T: ToSocketAddrs>(
        proxy: P,
        local: T,
        username: &'a str,
        password: &'a str,
        ms_timeout: u64,
    ) -> ResultType<Self> {
        let framed = if username.trim().is_empty() {
            super::timeout(ms_timeout, Socks5UdpFramed::connect(proxy, Some(local))).await??
        } else {
            super::timeout(
                ms_timeout,
                Socks5UdpFramed::connect_with_password(proxy, Some(local), username, password),
            )
            .await??
        };
        log::trace!(
            "Socks5 udp connected, local addr: {:?}, target addr: {}",
            framed.local_addr(),
            framed.socks_addr()
        );
        Ok(Self::ProxySocks(framed))
    }

    #[inline]
    /// Sends one message.
    ///
    /// The plain socket is used directly, not through `UdpFramed`: that keeps a datagram
    /// the system refused (port 0, no route) and tries it again before every later one, so
    /// a single bad address would silence the socket for good.
    ///
    /// 发送一条消息。直接用底层 socket 而不经 `UdpFramed`：后者会留着系统拒发的数据报（端口 0、
    /// 没有路由），以后每次发送前都先重试它，一个坏地址就能让整个 socket 再也发不出东西。
    pub async fn send(
        &mut self,
        msg: &impl Message,
        addr: impl IntoTargetAddr<'_>,
    ) -> ResultType<()> {
        let addr = addr.into_target_addr()?.to_owned();
        let send_data = Bytes::from(msg.write_to_bytes()?);
        match self {
            Self::Direct(f) => {
                if let TargetAddr::Ip(addr) = addr {
                    f.get_ref().send_to(&send_data, addr).await?;
                }
            }
            Self::ProxySocks(f) => f.send((send_data, addr)).await?,
        };
        Ok(())
    }

    // https://stackoverflow.com/a/68733302/1926020
    #[inline]
    pub async fn send_raw(
        &mut self,
        msg: &'static [u8],
        addr: impl IntoTargetAddr<'static>,
    ) -> ResultType<()> {
        let addr = addr.into_target_addr()?.to_owned();

        match self {
            Self::Direct(f) => {
                if let TargetAddr::Ip(addr) = addr {
                    f.get_ref().send_to(msg, addr).await?;
                }
            }
            Self::ProxySocks(f) => f.send((Bytes::from(msg), addr)).await?,
        };
        Ok(())
    }

    #[inline]
    pub async fn next(&mut self) -> Option<ResultType<(BytesMut, TargetAddr<'static>)>> {
        match self {
            Self::Direct(f) => loop {
                break match f.next().await {
                    Some(Ok((data, addr))) => {
                        Some(Ok((data, addr.into_target_addr().ok()?.to_owned())))
                    }
                    Some(Err(e)) if is_about_one_datagram(&e) => {
                        log::debug!("udp: {e}");
                        tokio::time::sleep(ERROR_PAUSE).await;
                        continue;
                    }
                    Some(Err(e)) => Some(Err(anyhow!(e))),
                    None => None,
                };
            },
            Self::ProxySocks(f) => match f.next().await {
                Some(Ok((data, _))) => Some(Ok((data.data, data.dst_addr))),
                Some(Err(e)) => Some(Err(anyhow!(e))),
                None => None,
            },
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        ms: u64,
    ) -> Option<ResultType<(BytesMut, TargetAddr<'static>)>> {
        if let Ok(res) =
            tokio::time::timeout(std::time::Duration::from_millis(ms), self.next()).await
        {
            res
        } else {
            None
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        if let FramedSocket::Direct(x) = self {
            if let Ok(v) = x.get_ref().local_addr() {
                return Some(v);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rendezvous_proto::RendezvousMessage;

    /// A datagram the system refuses must not stop the ones after it.
    #[tokio::test]
    async fn a_refused_datagram_does_not_block_the_next() {
        let mut s = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut msg = RendezvousMessage::new();
        msg.set_test_nat_request(Default::default());
        let nowhere: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let _ = s.send(&msg, nowhere).await;
        s.send(&msg, peer.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 64];
        let got =
            tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut buf)).await;
        assert!(matches!(got, Ok(Ok(_))));
    }

    /// An address where nobody listens.
    async fn nobody() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap()
    }

    /// Being refused once, as when the server restarts, is no reason to start all over. Connected,
    /// so that every system reports it.
    #[tokio::test]
    async fn a_refusal_does_not_end_receiving() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for connected in [true, false] {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (at, to) = (s.local_addr().unwrap(), nobody().await);
            if connected {
                s.connect(to).await.unwrap();
                s.send(b"x").await.unwrap();
            } else {
                s.send_to(b"x", to).await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let mut s = FramedSocket::Direct(UdpFramed::new(s, BytesCodec::new()));
            // The refusal is there already; nothing else is.
            assert!(s.next_timeout(200).await.is_none(), "connected {connected}");
            if let FramedSocket::Direct(f) = &s {
                f.get_ref()
                    .connect(peer.local_addr().unwrap())
                    .await
                    .unwrap();
            }
            peer.send_to(b"y", at).await.unwrap();
            let got = s.next_timeout(2_000).await.unwrap().unwrap();
            assert_eq!(&got.0[..], b"y");
        }
    }

    /// What Windows really reports, which the code above is made for.
    #[cfg(windows)]
    #[tokio::test]
    async fn qrd_windows_reports_errors_about_single_datagrams() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 16];
        let wait = std::time::Duration::from_secs(5);
        s.send_to(b"x", nobody().await).await.unwrap();
        let got = tokio::time::timeout(wait, s.recv_from(&mut buf)).await;
        let e = got.expect("nothing reported").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(10054));
        assert!(is_about_one_datagram(&e));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        peer.send_to(&[1; 100], at).await.unwrap();
        let got = tokio::time::timeout(wait, s.recv_from(&mut buf)).await;
        let e = got.expect("nothing reported").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(10040));
        assert!(is_about_one_datagram(&e));
        // The socket goes on, and is woken up.
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            peer.send_to(b"y", at).await.unwrap();
        });
        let got = tokio::time::timeout(wait, s.recv_from(&mut buf)).await;
        assert_eq!(got.expect("not woken up").unwrap().0, 1);
    }

    /// Injected, so that it runs everywhere.
    #[test]
    fn errors_about_one_datagram_are_told_apart() {
        use std::io::{Error, ErrorKind};
        assert!(is_about_one_datagram(&ErrorKind::ConnectionReset.into()));
        assert!(is_about_one_datagram(&ErrorKind::ConnectionRefused.into()));
        assert!(!is_about_one_datagram(&ErrorKind::NotConnected.into()));
        for code in [10040, 10052] {
            assert_eq!(
                is_about_one_datagram(&Error::from_raw_os_error(code)),
                cfg!(windows)
            );
        }
    }
}
