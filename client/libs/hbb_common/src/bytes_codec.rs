use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio_util::codec::{Decoder, Encoder};

// Bound speculative allocation from untrusted frame headers.
const MAX_PREALLOCATED_PAYLOAD_LEN: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct BytesCodec {
    state: DecodeState,
    raw: bool,
    max_packet_length: usize,
    /// Moves with every read that did not complete a frame.
    partial_reads: Arc<AtomicU64>,
}

#[derive(Debug, Clone, Copy)]
enum DecodeState {
    Head,
    Data(usize),
}

impl Default for BytesCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl BytesCodec {
    pub fn new() -> Self {
        Self {
            state: DecodeState::Head,
            raw: false,
            max_packet_length: usize::MAX,
            partial_reads: Default::default(),
        }
    }

    /// QRDesk doc 63 item 2: a counter that moves while a long frame is still arriving.
    pub fn partial_reads(&self) -> Arc<AtomicU64> {
        self.partial_reads.clone()
    }

    pub fn set_raw(&mut self) {
        self.raw = true;
    }

    /// Whether the header of a frame has been read and not the rest of it.
    pub(crate) fn wants_the_rest(&self) -> bool {
        !self.raw && matches!(self.state, DecodeState::Data(_))
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    fn decode_head(&mut self, src: &mut BytesMut) -> io::Result<Option<usize>> {
        if src.is_empty() {
            return Ok(None);
        }
        let head_len = ((src[0] & 0x3) + 1) as usize;
        if src.len() < head_len {
            return Ok(None);
        }
        let mut n = src[0] as usize;
        if head_len > 1 {
            n |= (src[1] as usize) << 8;
        }
        if head_len > 2 {
            n |= (src[2] as usize) << 16;
        }
        if head_len > 3 {
            n |= (src[3] as usize) << 24;
        }
        n >>= 2;
        if n > self.max_packet_length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Too big packet"));
        }
        src.advance(head_len);
        // Do not reserve the full header-declared length: a peer can advertise a huge
        // frame and force excessive allocation before sending the payload.
        src.reserve(
            n.saturating_sub(src.len())
                .min(MAX_PREALLOCATED_PAYLOAD_LEN),
        );
        Ok(Some(n))
    }

    fn decode_data(&self, n: usize, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if src.len() < n {
            return Ok(None);
        }
        Ok(Some(src.split_to(n)))
    }
}

impl Decoder for BytesCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        if self.raw {
            if !src.is_empty() {
                let len = src.len();
                return Ok(Some(src.split_to(len)));
            } else {
                return Ok(None);
            }
        }
        let n = match self.state {
            DecodeState::Head => match self.decode_head(src)? {
                Some(n) => {
                    self.state = DecodeState::Data(n);
                    n
                }
                None => return Ok(None),
            },
            DecodeState::Data(n) => n,
        };

        match self.decode_data(n, src)? {
            Some(data) => {
                self.state = DecodeState::Head;
                Ok(Some(data))
            }
            None => {
                self.partial_reads.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        }
    }
}

impl Encoder<Bytes> for BytesCodec {
    type Error = io::Error;

    fn encode(&mut self, data: Bytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        if self.raw {
            buf.reserve(data.len());
            buf.put(data);
            return Ok(());
        }
        if data.len() <= 0x3F {
            buf.put_u8((data.len() << 2) as u8);
        } else if data.len() <= 0x3FFF {
            buf.put_u16_le((data.len() << 2) as u16 | 0x1);
        } else if data.len() <= 0x3FFFFF {
            let h = (data.len() << 2) as u32 | 0x2;
            buf.put_u16_le((h & 0xFFFF) as u16);
            buf.put_u8((h >> 16) as u8);
        } else if data.len() <= 0x3FFFFFFF {
            buf.put_u32_le((data.len() << 2) as u32 | 0x3);
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Overflow"));
        }
        buf.extend_from_slice(&data);
        Ok(())
    }
}

/// For every place in `bytes`, its end as well, whether only whole frames follow.
fn whole_from(bytes: &[u8]) -> Vec<bool> {
    let mut whole = vec![false; bytes.len() + 1];
    whole[bytes.len()] = true;
    // Backwards, so that every byte is looked at once: a buffer full of zeros is as many empty frames.
    // 从后往前，每个字节只看一次：全是零的缓冲区，相当于同样多的空帧。
    for n in (0..bytes.len()).rev() {
        let head_len = (bytes[n] & 0x3) as usize + 1;
        let Some(head) = bytes.get(n..n + head_len) else {
            continue;
        };
        let len = head.iter().rev().fold(0, |n, b| n << 8 | *b as usize) >> 2;
        whole[n] = whole.get(n + head_len + len).is_some_and(|w| *w);
    }
    whole
}

/// `unsent` is the rest of a stream of frames, which may begin anywhere in one. Leaves as little of it as
/// makes the stream end in the middle of a frame, whatever has been sent. The first bytes of it are kept
/// where any are needed: a made-up one might complete a frame, with something in it that nobody sent.
///
/// `unsent` 是帧流里还没发出的部分，可能从某一帧的中间开始。只留下必要的最少内容，使整个流停在一帧中间，不管已经发出
/// 了多少。需要留时，留的是它原来开头的字节：凭空补一个字节，可能恰好把上一帧补完整，内容却是没有人发过的。
pub fn cut_mid_frame(unsent: &mut BytesMut) {
    // Frames end where only whole ones follow. Where that is not so, no frame ends.
    // 某处若是帧的结尾，后面必然全是完整的帧；不是这样的地方，就一定不是帧的结尾。
    match whole_from(unsent).iter().position(|whole| !whole) {
        Some(n) => unsent.truncate(n),
        // The first of two bytes of a frame that never comes.
        None => unsent.put_u8(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wherever the system stopped taking the stream: the other end gets no frame that was not sent, and
    /// is left in the middle of one.
    #[test]
    fn qrd_codec_a_stream_is_never_cut_between_frames() {
        let mut codec = BytesCodec::new();
        for lens in [
            &[][..],
            &[0],
            &[0, 0, 0],
            &[1],
            &[1, 0, 1],
            &[2, 63, 64, 0, 300, 1],
            &[600, 1],
        ] {
            for fill in [0, 1, 4, 7] {
                let mut all = BytesMut::new();
                for len in lens {
                    let frame = Bytes::from(vec![fill; *len]);
                    codec.encode(frame, &mut all).unwrap();
                }
                for sent in 0..=all.len() {
                    let mut rest = BytesMut::from(&all[sent..]);
                    cut_mid_frame(&mut rest);
                    let got = [&all[..sent], &rest[..]].concat();
                    assert!(!whole_from(&got)[0], "{:?}, {}: {}", lens, fill, sent);
                    let real = got.len().min(all.len());
                    assert!(got[..real] == all[..real], "{:?}, {}: {}", lens, fill, sent);
                    assert!(got.len() <= all.len() + 1);
                }
            }
        }
        // Nor does it take long, whatever is in it.
        let start = std::time::Instant::now();
        let mut rest = BytesMut::from(&vec![0; 4 << 20][..]);
        cut_mid_frame(&mut rest);
        assert_eq!(rest.len(), (4 << 20) + 1);
        assert!(start.elapsed().as_secs() < 10);
        // Little is left to write.
        let mut rest = BytesMut::new();
        codec.encode(vec![7; 100_000].into(), &mut rest).unwrap();
        cut_mid_frame(&mut rest);
        assert!(rest.len() < 8, "{}", rest.len());
    }

    /// Every frame sent passes here. Taken byte by byte it was slower than the encryption.
    /// The bytes are the same as before.
    #[test]
    fn qrd_codec_takes_a_frame_in_one_piece() {
        for len in [
            0, 1, 0x3F, 0x40, 0x3FFF, 0x4000, 100_000, 0x3F_FFFF, 0x40_0000,
        ] {
            let data: Vec<u8> = (0..len as u32).map(|i| (i % 251) as u8).collect();
            let mut buf = BytesMut::from(&b"before"[..]);
            let mut codec = BytesCodec::new();
            codec.encode(data.clone().into(), &mut buf).unwrap();
            let (n, head) = match len {
                0..=0x3F => (1, 0),
                0x40..=0x3FFF => (2, 1),
                0x4000..=0x3F_FFFF => (3, 2),
                _ => (4, 3),
            };
            let head = &((len as u32) << 2 | head).to_le_bytes()[..n];
            assert!(buf[..] == [b"before", head, &data].concat()[..], "{}", len);
        }
        let data = Bytes::from(vec![7u8; 8 << 20]);
        let best = |work: &mut dyn FnMut()| {
            let once = |_| {
                let start = std::time::Instant::now();
                work();
                start.elapsed()
            };
            (0..7).map(once).min().unwrap()
        };
        let copy = best(&mut || {
            std::hint::black_box(data.to_vec());
        });
        let encode = best(&mut || {
            let mut buf = BytesMut::new();
            BytesCodec::new().encode(data.clone(), &mut buf).unwrap();
            std::hint::black_box(buf);
        });
        assert!(encode < copy * 8, "{:?}, a copy takes {:?}", encode, copy);
    }

    #[test]
    fn qrd_partial_reads_move_while_a_long_frame_arrives() {
        let mut codec = BytesCodec::new();
        let reads = codec.partial_reads();
        let count = || reads.load(Ordering::Relaxed);
        let mut whole = BytesMut::new();
        codec
            .encode(Bytes::from(vec![7u8; 100_000]), &mut whole)
            .unwrap();
        let mut buf = BytesMut::new();
        for n in 1..=3 {
            buf.extend_from_slice(&whole.split_to(30_000));
            assert!(codec.decode(&mut buf).unwrap().is_none());
            assert_eq!(count(), n);
        }
        buf.extend_from_slice(&whole);
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap().len(), 100_000);
        // Complete: a message counts by itself.
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert_eq!(count(), 3);
    }

    #[test]
    fn test_codec1() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F, 1);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3F + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec2() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        assert!(codec.encode("".into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 1);
        bytes.resize(0x3F + 1, 2);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 2 + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0);
        } else {
            panic!();
        }
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F + 1);
            assert_eq!(res[0], 2);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec3() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F - 1, 3);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 1 - 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F - 1);
            assert_eq!(res[0], 3);
        } else {
            panic!();
        }
    }
    #[test]
    fn test_codec4() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFF, 4);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFF + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFF);
            assert_eq!(res[0], 4);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec5() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF, 5);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFFFF + 3);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF);
            assert_eq!(res[0], 5);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec6() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF + 1, 6);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3FFFFF + 4 + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..6]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[6..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
    }

    // QRD (doc 29c C-2): the pre-login frame limit.
    #[test]
    fn max_packet_length_is_inclusive() {
        for n in [0usize, 1, 0x3F, 0x40, 1 << 20] {
            let mut enc = BytesCodec::new();
            let mut ok = BytesMut::new();
            enc.encode(vec![7u8; n].into(), &mut ok).unwrap();
            let mut codec = BytesCodec::new();
            codec.set_max_packet_length(n);
            let got = codec.decode(&mut ok).unwrap().unwrap();
            assert_eq!(got.len(), n);

            let mut big = BytesMut::new();
            enc.encode(vec![7u8; n + 1].into(), &mut big).unwrap();
            let mut codec = BytesCodec::new();
            codec.set_max_packet_length(n);
            let e = codec.decode(&mut big).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "n={n}");
        }
    }

    #[test]
    fn max_packet_length_rejects_on_header_alone() {
        // A 1 GiB announcement is refused as soon as its 4-byte header is in,
        // without waiting for (or buffering) any payload.
        let mut codec = BytesCodec::new();
        codec.set_max_packet_length(1 << 20);
        let mut buf = BytesMut::new();
        buf.put_u32_le((0x3FFF_FFFFu32 << 2) | 0x3);
        assert_eq!(
            codec.decode(&mut buf).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // Lifting the limit again (after login) accepts the same header.
        let mut codec = BytesCodec::new();
        codec.set_max_packet_length(1 << 20);
        codec.set_max_packet_length(usize::MAX);
        let mut buf = BytesMut::new();
        buf.put_u32_le((0x3FFF_FFFFu32 << 2) | 0x3);
        assert!(matches!(codec.decode(&mut buf), Ok(None)));
    }

    #[test]
    fn decode_large_frame_header_caps_preallocation() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let n = 0x3FFFFFFFusize;
        const MAX_REASONABLE_CAPACITY: usize = MAX_PREALLOCATED_PAYLOAD_LEN * 4;

        buf.put_u32_le((n << 2) as u32 | 0x3);

        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        assert!(buf.capacity() <= MAX_REASONABLE_CAPACITY);
    }
}
