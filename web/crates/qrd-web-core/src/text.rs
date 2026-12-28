//! Compressed data of the other side: clipboard texts and cursors. Both ends limit the size, so
//! a small frame cannot grow into gigabytes.
//!
//! 对方发来的压缩数据：剪贴板文字和光标。解压有上限，小小一帧不会膨胀到几个 GB。

use qrd_proto::message::{Clipboard, ClipboardFormat, Message};
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{compress_to_vec, CompressionLevel},
};
use std::io::Read;

/// Longest clipboard text either way (doc 63 §3.9).
pub const TEXT_MAX: usize = 1024 * 1024;
/// The server takes at most this from the page in one message, and the protocol has no way to
/// split a clipboard, so a long text has to fit after compression.
pub const FRAME_MAX: usize = 256 * 1024;

/// `None`: damaged, or larger than `limit`.
pub fn unpack(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    StreamingDecoder::new(data)
        .ok()?
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= limit).then_some(out)
}

pub fn read(c: &Clipboard) -> Option<String> {
    if c.format.enum_value() != Ok(ClipboardFormat::Text) {
        return None;
    }
    let b = if c.compress {
        unpack(&c.content, TEXT_MAX)?
    } else if c.content.len() <= TEXT_MAX {
        c.content.to_vec()
    } else {
        return None;
    };
    String::from_utf8(b).ok()
}

/// `None`: too long to send.
pub fn write(text: &str) -> Option<Message> {
    if text.len() > TEXT_MAX {
        return None;
    }
    let packed = (text.len() > 1024)
        .then(|| compress_to_vec(text.as_bytes(), CompressionLevel::Fastest))
        .filter(|p| p.len() < text.len());
    let compress = packed.is_some();
    let content = packed.unwrap_or_else(|| text.as_bytes().to_vec());
    if content.len() > FRAME_MAX - 256 {
        return None;
    }
    let mut m = Message::new();
    m.set_clipboard(Clipboard {
        compress,
        content: content.into(),
        format: ClipboardFormat::Text.into(),
        ..Default::default()
    });
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        for t in ["", "hi", "线\n", &"long text 长文字 ".repeat(20_000)] {
            let m = write(t).unwrap();
            assert_eq!(read(m.clipboard()).as_deref(), Some(t));
        }
        assert!(write(&"x".repeat(TEXT_MAX + 1)).is_none());
    }

    #[test]
    fn too_much_is_refused() {
        // 400 KB that does not compress.
        let mut x = 1u32;
        let noise: String = (0..400_000)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                char::from(33 + (x >> 24) as u8 % 94)
            })
            .collect();
        assert!(write(&noise).is_none());
        // A small frame that unpacks to more than is allowed.
        let bomb = compress_to_vec(&vec![0u8; TEXT_MAX + 1][..], CompressionLevel::Fastest);
        assert!(bomb.len() < 10_000);
        assert_eq!(unpack(&bomb, TEXT_MAX), None);
        assert_eq!(unpack(b"not zstd", TEXT_MAX), None);
    }
}
