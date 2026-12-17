#[cfg(feature = "webrtc")]
use crate::webrtc;
use crate::{config, tcp, websocket, ResultType};
use sodiumoxide::crypto::secretbox::Key;
use std::net::SocketAddr;
use tokio::net::TcpStream;

// support Websocket and tcp.
pub enum Stream {
    #[cfg(feature = "webrtc")]
    WebRTC(webrtc::WebRTCStream),
    WebSocket(websocket::WsFramedStream),
    Tcp(tcp::FramedStream),
    /// QRDesk 1.0 b32: a session that can move between paths.
    Mig(Box<crate::qrd_mig::MigStream>),
}

impl Stream {
    #[inline]
    pub fn set_send_timeout(&mut self, ms: u64) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_send_timeout(ms),
            Stream::WebSocket(s) => s.set_send_timeout(ms),
            Stream::Tcp(s) => s.set_send_timeout(ms),
            Stream::Mig(s) => s.set_send_timeout(ms),
        }
    }

    /// Waits (at most `ms`) until everything sent is written, for the last message before the
    /// stream is dropped. Only a migrating stream queues; the others write in `send`.
    pub async fn flush(&mut self, ms: u64) {
        if let Stream::Mig(s) = self {
            s.flush(ms).await;
        }
    }

    #[inline]
    pub fn set_raw(&mut self) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_raw(),
            Stream::WebSocket(s) => s.set_raw(),
            Stream::Tcp(s) => s.set_raw(),
            Stream::Mig(_) => crate::log::warn!("set_raw on a migrating stream ignored"),
        }
    }

    /// QRD (doc 29c C-2): limit the frame length the peer may announce
    /// (`usize::MAX` = no limit). Only the length-prefixed TCP framing (which
    /// KCP streams use too) needs it: WebSocket frames are bounded by
    /// tungstenite's own message limit, WebRTC is not built, and a migrating
    /// stream exists only after login, when no limit applies.
    #[inline]
    pub fn set_max_packet_length(&mut self, n: usize) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(_) => {}
            Stream::WebSocket(_) => {}
            Stream::Tcp(s) => s.set_max_packet_length(n),
            Stream::Mig(_) => {
                crate::log::warn!("set_max_packet_length on a migrating stream ignored")
            }
        }
    }

    #[inline]
    pub async fn send_bytes(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_bytes(bytes).await,
            Stream::WebSocket(s) => s.send_bytes(bytes).await,
            Stream::Tcp(s) => s.send_bytes(bytes).await,
            Stream::Mig(s) => s.send_bytes(bytes).await,
        }
    }

    #[inline]
    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.send_raw(bytes).await,
            Stream::WebSocket(s) => s.send_raw(bytes).await,
            Stream::Tcp(s) => s.send_raw(bytes).await,
            Stream::Mig(s) => s.send_raw(bytes).await,
        }
    }

    #[inline]
    pub fn set_key(&mut self, key: Key) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_key(key),
            Stream::WebSocket(s) => s.set_key(key),
            Stream::Tcp(s) => s.set_key(key),
            Stream::Mig(_) => crate::log::warn!("set_key on a migrating stream ignored"),
        }
    }

    /// Doc 44: [`Self::set_key`] with the version the handshake agreed on.
    #[inline]
    pub fn set_encrypt(&mut self, enc: tcp::Encrypt) {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.set_encrypt(enc),
            Stream::WebSocket(s) => s.set_encrypt(enc),
            Stream::Tcp(s) => s.set_encrypt(enc),
            Stream::Mig(_) => crate::log::warn!("set_encrypt on a migrating stream ignored"),
        }
    }

    /// The session encryption version in use; 0 = not encrypted.
    #[inline]
    pub fn enc_version(&self) -> u32 {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured() as u32,
            Stream::WebSocket(s) => s.enc_version(),
            Stream::Tcp(s) => s.enc_version(),
            Stream::Mig(s) => s.enc_version(),
        }
    }

    /// Doc 44 §4.4: from here on the stream carries a TCP tunnel's bytes. With
    /// version 2 they stay encrypted; older peers expect them bare. Returns
    /// whether they are encrypted.
    pub fn start_tunnel(&mut self) -> bool {
        let encrypted = self.enc_version() >= 2;
        if !encrypted {
            self.set_raw();
        }
        encrypted
    }

    /// Sends tunnel bytes, after [`Self::start_tunnel`].
    pub async fn send_tunnel(&mut self, bytes: bytes::Bytes) -> ResultType<()> {
        if !self.is_secured() {
            return self.send_bytes(bytes).await;
        }
        for c in tcp::tunnel_chunks(bytes) {
            self.send_raw(c.to_vec()).await?;
        }
        Ok(())
    }

    #[inline]
    pub fn is_secured(&self) -> bool {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.is_secured(),
            Stream::WebSocket(s) => s.is_secured(),
            Stream::Tcp(s) => s.is_secured(),
            Stream::Mig(_) => true,
        }
    }

    #[inline]
    pub async fn next_timeout(
        &mut self,
        timeout: u64,
    ) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Stream::WebRTC(s) => s.next_timeout(timeout).await,
            Stream::WebSocket(s) => s.next_timeout(timeout).await,
            Stream::Tcp(s) => s.next_timeout(timeout).await,
            Stream::Mig(s) => s.next_timeout(timeout).await,
        }
    }

    /// establish connect from websocket
    #[inline]
    pub async fn connect_websocket(
        url: impl AsRef<str>,
        local_addr: Option<SocketAddr>,
        proxy_conf: Option<&config::Socks5Server>,
        timeout_ms: u64,
    ) -> ResultType<Self> {
        let ws_stream =
            websocket::WsFramedStream::new(url, local_addr, proxy_conf, timeout_ms).await?;
        log::debug!("WebSocket connection established");
        Ok(Self::WebSocket(ws_stream))
    }

    /// send message
    #[inline]
    pub async fn send(&mut self, msg: &impl protobuf::Message) -> ResultType<()> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.send(msg).await,
            Self::WebSocket(ws) => ws.send(msg).await,
            Self::Tcp(tcp) => tcp.send(msg).await,
            Self::Mig(s) => s.send(msg).await,
        }
    }

    /// receive message
    #[inline]
    pub async fn next(&mut self) -> Option<Result<bytes::BytesMut, std::io::Error>> {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.next().await,
            Self::WebSocket(ws) => ws.next().await,
            Self::Tcp(tcp) => tcp.next().await,
            Self::Mig(s) => s.next().await,
        }
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(feature = "webrtc")]
            Self::WebRTC(s) => s.local_addr(),
            Self::WebSocket(ws) => ws.local_addr(),
            Self::Tcp(tcp) => tcp.local_addr(),
            Self::Mig(s) => s.local_addr(),
        }
    }

    #[inline]
    pub fn from(stream: TcpStream, stream_addr: SocketAddr) -> Self {
        // legacy 1.9 (send backpressure): accepted sessions get the same send backpressure.
        crate::tcp::set_notsent_lowat(&stream);
        Self::Tcp(tcp::FramedStream::from(stream, stream_addr))
    }

    /// QRDesk 1.0 b32: turns a secured framed stream into a migrating one.
    /// Returns the path finder's handle, or None (stream unchanged) when the
    /// stream cannot migrate (WebSocket, raw, not secured, already wrapped).
    pub fn qrd_wrap(&mut self, label: &str, controller: bool) -> Option<crate::qrd_mig::MigCtl> {
        match self {
            Self::Tcp(fs) if fs.is_secured() => {}
            _ => return None,
        }
        let placeholder = Self::Tcp(tcp::FramedStream::from(
            tokio::io::duplex(1).0,
            config::Config::get_any_listen_addr(true),
        ));
        let Self::Tcp(fs) = std::mem::replace(self, placeholder) else {
            unreachable!()
        };
        match crate::qrd_mig::MigStream::try_wrap(fs, label, controller) {
            Ok((m, ctl)) => {
                *self = Self::Mig(Box::new(m));
                Some(ctl)
            }
            Err((fs, e)) => {
                // Put the session's stream back: the placeholder is dead.
                *self = Self::Tcp(fs);
                crate::log::warn!("path migration not available: {}", e);
                None
            }
        }
    }

    /// Label of the path a migrating session currently uses.
    pub fn qrd_path_label(&self) -> Option<String> {
        match self {
            Self::Mig(s) => Some(s.path_label()),
            _ => None,
        }
    }

    #[inline]
    #[cfg(feature = "webrtc")]
    pub fn get_webrtc_stream(&self) -> Option<webrtc::WebRTCStream> {
        match self {
            Self::WebRTC(s) => Some(s.clone()),
            _ => None,
        }
    }
}
