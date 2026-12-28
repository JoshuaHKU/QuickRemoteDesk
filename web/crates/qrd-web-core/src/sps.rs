//! H.264 and H.265 parameter sets: the codec name the browser's decoder wants, and one repair.
//!
//! The repair adds "no reordering" to an H.264 SPS (ITU-T H.264 §7.3.2.1.1, Annex E,
//! `bitstream_restriction`). The Mac encoder leaves it out; a browser then holds back up to four
//! frames, and the last ones of a still picture never show (doc 63 §3.8).
//!
//! 给 H.264 的 SPS 补上“不重排”。Mac 编码器没写这一项，浏览器会攒住最多 4 帧，画面静止时最后几帧
//! 一直不显示（设计 63 §3.8）。

/// Longest parameter set looked at; real ones are well under 100 bytes.
const MAX_SPS: usize = 1024;

struct Bits<'a> {
    b: &'a [u8],
    at: usize,
    out: Vec<bool>,
}
impl Bits<'_> {
    /// Reads and copies.
    fn u(&mut self, n: usize) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            let bit = self.b.get(self.at / 8)? >> (7 - self.at % 8) & 1;
            self.at += 1;
            self.out.push(bit == 1);
            v = v << 1 | bit as u32;
        }
        Some(v)
    }
    fn ue(&mut self) -> Option<u32> {
        let mut z = 0;
        while self.u(1)? == 0 {
            z += 1;
            if z > 31 {
                return None;
            }
        }
        Some(((1u64 << z) - 1) as u32 + self.u(z)?)
    }
    fn put(&mut self, v: u32, n: usize) {
        (0..n).rev().for_each(|i| self.out.push(v >> i & 1 == 1));
    }
    fn put_ue(&mut self, v: u32) {
        let n = (32 - (v + 1).leading_zeros()) as usize;
        self.put(0, n - 1);
        self.put(v + 1, n);
    }
}

fn hrd(r: &mut Bits) -> Option<()> {
    let n = r.ue()?;
    if n > 31 {
        return None;
    }
    r.u(8)?;
    for _ in 0..=n {
        r.ue()?;
        r.ue()?;
        r.u(1)?;
    }
    r.u(20).map(|_| ())
}

/// Without the emulation prevention bytes.
fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(nal.len());
    let mut z = 0;
    for &x in nal {
        if z >= 2 && x == 3 {
            z = 0;
            continue;
        }
        z = if x == 0 { z + 1 } else { 0 };
        b.push(x);
    }
    b
}

/// `nal`: one SPS without its start code. `None`: not understood, or already says so.
fn no_reorder(nal: &[u8]) -> Option<Vec<u8>> {
    if nal.len() > MAX_SPS {
        return None;
    }
    let b = unescape(nal);
    let r = &mut Bits {
        b: &b,
        at: 0,
        out: vec![],
    };
    if r.u(8)? & 31 != 7 {
        return None;
    }
    let profile = r.u(8)?;
    r.u(16)?;
    r.ue()?;
    if [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135].contains(&profile) {
        let chroma = r.ue()?;
        if chroma == 3 {
            r.u(1)?;
        }
        r.ue()?;
        r.ue()?;
        r.u(1)?;
        if r.u(1)? == 1 {
            return None; // scaling lists: not seen from our encoders
        }
    }
    r.ue()?;
    match r.ue()? {
        0 => {
            r.ue()?;
        }
        1 => {
            r.u(1)?;
            r.ue()?;
            r.ue()?;
            for _ in 0..r.ue()?.min(255) {
                r.ue()?;
            }
        }
        _ => {}
    }
    let refs = r.ue()?;
    r.u(1)?;
    r.ue()?;
    r.ue()?;
    if r.u(1)? == 0 {
        r.u(1)?;
    }
    r.u(1)?;
    if r.u(1)? == 1 {
        for _ in 0..4 {
            r.ue()?;
        }
    }
    if r.u(1)? == 1 {
        if r.u(1)? == 1 && r.u(8)? == 255 {
            r.u(32)?;
        }
        if r.u(1)? == 1 {
            r.u(1)?;
        }
        if r.u(1)? == 1 {
            r.u(4)?;
            if r.u(1)? == 1 {
                r.u(24)?;
            }
        }
        if r.u(1)? == 1 {
            r.ue()?;
            r.ue()?;
        }
        if r.u(1)? == 1 {
            r.u(32)?;
            r.u(32)?;
            r.u(1)?;
        }
        let nal_hrd = r.u(1)? == 1;
        if nal_hrd {
            hrd(r)?;
        }
        let vcl_hrd = r.u(1)? == 1;
        if vcl_hrd {
            hrd(r)?;
        }
        if nal_hrd || vcl_hrd {
            r.u(1)?;
        }
        r.u(1)?;
        if r.u(1)? == 1 {
            return None; // already has a restriction
        }
        r.out.pop();
    } else {
        // No VUI at all: one that says nothing but the restriction.
        r.out.pop();
        r.put(1, 1);
        r.put(0, 8);
    }
    r.put(0b11, 2); // bitstream_restriction_flag, motion_vectors_over_pic_boundaries_flag
    for v in [2, 1, 16, 16, 0, refs.max(1)] {
        r.put_ue(v); // ..., max_num_reorder_frames = 0, max_dec_frame_buffering
    }
    r.put(1, 1);
    while !r.out.len().is_multiple_of(8) {
        r.put(0, 1);
    }
    let raw = r
        .out
        .chunks(8)
        .map(|c| c.iter().fold(0u8, |v, &x| v << 1 | x as u8));
    let mut o = Vec::with_capacity(nal.len() + 8);
    let mut z = 0;
    for x in raw {
        if z >= 2 && x <= 3 {
            o.push(3);
            z = 0;
        }
        z = if x == 0 { z + 1 } else { 0 };
        o.push(x);
    }
    Some(o)
}

/// The parameter sets sit at the start of a key frame: where each NAL unit near it begins.
fn units(d: &[u8]) -> Vec<usize> {
    (0..d.len().saturating_sub(3).min(MAX_SPS))
        .filter(|&i| d[i..i + 3] == [0, 0, 1])
        .map(|i| i + 3)
        .collect()
}

/// Applies [`no_reorder`] to the SPS of an Annex B key frame; other bytes are untouched.
pub fn fix_annexb(d: &[u8]) -> Option<Vec<u8>> {
    let starts = units(d);
    let i = starts
        .iter()
        .position(|&s| d.get(s).is_some_and(|x| x & 31 == 7))?;
    let (s, mut e) = (starts[i], starts.get(i + 1).map_or(d.len(), |n| n - 3));
    while e > s && d[e - 1] == 0 {
        e -= 1; // the next start code's leading zero
    }
    let sps = no_reorder(&d[s..e])?;
    Some([&d[..s], &sps, &d[e..]].concat())
}

/// `avc1.PPCCLL` (RFC 6381) from the SPS of a key frame.
pub fn h264_name(d: &[u8]) -> Option<String> {
    let s = units(d).into_iter().find(|&s| d[s] & 31 == 7)?;
    let b = d.get(s + 1..s + 4)?;
    Some(format!("avc1.{:02X}{:02X}{:02X}", b[0], b[1], b[2]))
}

/// `hev1.…` (ISO/IEC 14496-15 Annex E.3) from the SPS of a key frame.
pub fn h265_name(d: &[u8]) -> Option<String> {
    let s = units(d).into_iter().find(|&s| d[s] >> 1 & 63 == 33)?;
    // Two bytes of header, one with the layer count, then profile_tier_level.
    let b = unescape(&d[s..d.len().min(s + 32)]);
    let p = b.get(3..15)?;
    let space = ["", "A", "B", "C"][usize::from(p[0] >> 6)];
    let tier = if p[0] >> 5 & 1 == 1 { 'H' } else { 'L' };
    let compat = u32::from_be_bytes([p[1], p[2], p[3], p[4]]).reverse_bits();
    let used = p[5..11].iter().rposition(|x| *x != 0).map_or(0, |i| i + 1);
    let more: String = p[5..5 + used].iter().map(|x| format!(".{x:X}")).collect();
    Some(format!(
        "hev1.{space}{}.{compat:x}.{tier}{}{more}",
        p[0] & 31,
        p[11]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start of a High profile SPS.
    const SPS: [u8; 14] = [
        0x67, 0x64, 0x00, 0x1f, 0xac, 0x56, 0x80, 0x50, 0x05, 0xba, 0x10, 0x00, 0x00, 0x03,
    ];

    #[test]
    fn names() {
        let k = [&[0, 0, 0, 1][..], &SPS, &[0, 0, 1, 0x68, 1, 2, 3, 4]].concat();
        assert_eq!(h264_name(&k).unwrap(), "avc1.64001F");
        // Main profile, level 5.1, as every H.265 encoder here writes it.
        let sps = [
            0x42, 1, 1, 1, 0x60, 0, 0, 3, 0, 0xb0, 0, 0, 3, 0, 0, 3, 0, 153, 0xa0,
        ];
        let k = [&[0, 0, 0, 1][..], &sps].concat();
        assert_eq!(h265_name(&k).unwrap(), "hev1.1.6.L153.B0");
        assert_eq!(h264_name(&[]), None);
        assert_eq!(h265_name(&[0, 0, 1, 0x42]), None);
    }

    /// A repaired SPS says it already, so a second pass changes nothing.
    #[test]
    fn repaired_once() {
        // Baseline, 640x480, VUI absent.
        let k = [
            0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0xda, 0x02, 0x80, 0xf6, 0x40, 0, 0, 0, 1, 0x65, 9,
            9, 9,
        ];
        let once = fix_annexb(&k).expect("an SPS without VUI is repaired");
        assert!(once.len() > k.len());
        assert_eq!(once[once.len() - 8..], k[k.len() - 8..]);
        assert_eq!(fix_annexb(&once), None);
    }

    /// Whatever arrives, no panic.
    #[test]
    fn junk_does_not_panic() {
        let mut x = 1u32;
        for n in 0..4000usize {
            let mut d = vec![0, 0, 1, if n % 2 == 0 { 0x67 } else { 0x42 }];
            for _ in 0..n % 90 {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                d.push((x >> 24) as u8 & if n % 3 == 0 { 3 } else { 255 });
            }
            let _ = (fix_annexb(&d), h264_name(&d), h265_name(&d));
        }
    }
}
