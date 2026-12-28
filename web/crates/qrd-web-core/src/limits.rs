//! What a message may cost before it is parsed. Parsing makes a structure of about 100 bytes out
//! of every 2-byte empty entry of a repeated field, and keeps every unknown field, so 16 MiB (the
//! server's limit) could become a gigabyte -- and WebAssembly memory never shrinks. So: a size
//! by step and kind, and a count of the fields, which costs nothing to take.
//!
//! 解析之前先看一条消息会占多少内存。重复字段里每个 2 字节的空条目都会解析成约 100 字节的结构，未知
//! 字段也会全部保留，所以 16 MiB（服务端的上限）可能变成 1 GB，而 WebAssembly 的内存不会缩小。因此按
//! 阶段和种类限制大小，并先数一遍字段个数，这一步不占内存。

/// The first message holds a signed key: some hundred bytes.
pub const HELLO_MAX: usize = 4096;
/// Any message until logged in, and afterwards all but pictures, clipboards and cursors.
pub const SMALL_MAX: usize = 256 * 1024;
/// Fields of one large message, counted at every level.
const FIELDS_MAX: usize = 4096;

/// Fields of the messages below that are messages themselves; everything else is not entered.
struct Shape(&'static [(u64, &'static Shape)]);

const LEAF: Shape = Shape(&[]);
const FRAMES: Shape = Shape(&[(1, &LEAF)]);
const VIDEO: Shape = Shape(&[
    (6, &FRAMES),
    (7, &LEAF),
    (8, &LEAF),
    (10, &FRAMES),
    (11, &FRAMES),
    (12, &FRAMES),
    (13, &FRAMES),
]);
/// Fields of `Message` that may be large.
const LARGE: Shape = Shape(&[
    (6, &VIDEO),
    (12, &LEAF),                 // cursor_data
    (16, &LEAF),                 // clipboard
    (28, &Shape(&[(1, &LEAF)])), // multi_clipboards
]);

/// Whether a decrypted message may be parsed.
pub fn may_parse(b: &[u8]) -> bool {
    b.len() <= SMALL_MAX || {
        let mut left = FIELDS_MAX;
        walk(b, &LARGE, true, &mut left).is_some()
    }
}

/// `None`: too many fields, damaged, or (at the `top`) a kind that is never this large.
fn walk(mut b: &[u8], shape: &Shape, top: bool, left: &mut usize) -> Option<()> {
    while !b.is_empty() {
        *left = left.checked_sub(1)?;
        let tag = varint(&mut b)?;
        let len = match tag & 7 {
            0 => {
                varint(&mut b)?;
                continue;
            }
            1 => 8,
            2 => usize::try_from(varint(&mut b)?).ok()?,
            5 => 4,
            _ => return None,
        };
        let inner = b.get(..len)?;
        b = &b[len..];
        let known = shape.0.iter().find(|(n, _)| *n == tag >> 3);
        match known {
            Some((_, s)) if tag & 7 == 2 => walk(inner, s, false, left)?,
            _ if top && len > SMALL_MAX => return None,
            _ => {}
        }
    }
    Some(())
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(x & 0x7f) << (7 * i);
        if x < 0x80 {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrd_proto::{message::*, protobuf::Message as _};

    fn bytes(u: message::Union) -> Vec<u8> {
        let m = Message {
            union: Some(u),
            ..Default::default()
        };
        m.write_to_bytes().unwrap()
    }

    fn frames(n: usize, size: usize) -> EncodedVideoFrames {
        let f = EncodedVideoFrame {
            data: vec![7; size].into(),
            ..Default::default()
        };
        EncodedVideoFrames {
            frames: vec![f; n],
            ..Default::default()
        }
    }

    #[test]
    fn real_messages_pass() {
        use video_frame::Union::*;
        for make in [Vp8s, Vp9s, Av1s, H264s, H265s] {
            for (n, size, ok) in [
                (1, 8_000_000, true),
                (8, 100_000, true),
                (300_000, 0, false),
            ] {
                let f = VideoFrame {
                    display: 1,
                    union: Some(make(frames(n, size))),
                    ..Default::default()
                };
                assert_eq!(may_parse(&bytes(message::Union::VideoFrame(f))), ok, "{n}");
            }
        }
        let c = Clipboard {
            content: vec![1; 1_000_000].into(),
            ..Default::default()
        };
        assert!(may_parse(&bytes(message::Union::Clipboard(c.clone()))));
        for (n, ok) in [(3, true), (200_000, false)] {
            let mut all = vec![Clipboard::new(); n];
            all[0] = c.clone();
            let m = MultiClipboards {
                clipboards: all,
                ..Default::default()
            };
            assert_eq!(may_parse(&bytes(message::Union::MultiClipboards(m))), ok);
        }
        let c = CursorData {
            colors: vec![1; 300_000].into(),
            ..Default::default()
        };
        assert!(may_parse(&bytes(message::Union::CursorData(c))));
    }

    #[test]
    fn what_grows_does_not() {
        let displays = |n| {
            let p = PeerInfo {
                displays: vec![DisplayInfo::new(); n],
                ..Default::default()
            };
            bytes(message::Union::PeerInfo(p))
        };
        assert!(may_parse(&displays(100)));
        assert!(!may_parse(&displays(200_000)));
        // Unknown fields, each with a number of its own, are kept when parsed.
        let unknown: Vec<u8> = (3000u32..100_000)
            .flat_map(|n| {
                let t = n << 3;
                [t as u8 | 0x80, (t >> 7) as u8 | 0x80, (t >> 14) as u8, 0]
            })
            .collect();
        assert!(unknown.len() > SMALL_MAX && !may_parse(&unknown));
        // Damaged: a length beyond the end, a number without an end, a group.
        for head in [&[0x32, 0xff, 0xff, 0xff, 0x7f][..], &[0xff; 11], &[0x33]] {
            let mut b = head.to_vec();
            b.resize(SMALL_MAX + 1, 0xff);
            assert!(!may_parse(&b));
        }
    }
}
