//! How long VP9 takes for one picture of a page of text, for the sizes of doc 89d §9. Run it with
//! `cargo run --release -p scrap --example still_bench` (plus the features of the build).

use hbb_common::ResultType;
use scrap::{
    codec::{Encoder, EncoderCfg},
    EncodeInput, VpxEncoderConfig, VpxVideoCodecId,
};
use std::time::Instant;

#[path = "../src/common/still_page.rs"]
#[allow(dead_code)]
mod still_page;

const QUALITY: f32 = 0.67;

fn main() -> ResultType<()> {
    for (w, h, i444) in [
        (1920, 1080, false),
        (1920, 1080, true),
        (2560, 1440, false),
        (2560, 1440, true),
    ] {
        let config = VpxEncoderConfig {
            width: w as _,
            height: h as _,
            quality: QUALITY,
            codec: VpxVideoCodecId::VP9,
            keyframe_interval: None,
        };
        let mut enc = Encoder::new(EncoderCfg::VPX(config), i444)?;
        let fmt = enc.yuvfmt();
        let page = still_page::text(w, h + 1600, 20);
        let mut yuv = vec![128u8; fmt.v + fmt.stride[2] * fmt.h + 64];
        let (mut moving, mut extra, mut largest) = (vec![], vec![], 0);
        let mut ms = 0;
        // Ten times: scroll, stop, and refine.
        for round in 0..10 {
            for n in 0..10 {
                let top = (round * 160 + n * 16) % 1600;
                for l in 0..h {
                    yuv[l * fmt.stride[0]..][..w].copy_from_slice(&page[(top + l) * w..][..w]);
                }
                ms += 33;
                let begin = Instant::now();
                enc.encode_to_message(EncodeInput::YUV(&yuv), ms).ok();
                moving.push(begin.elapsed());
            }
            enc.set_quality(QUALITY * 2.0)?;
            for _ in 0..5 {
                ms += 100;
                let begin = Instant::now();
                let vf = enc.encode_extra(EncodeInput::YUV(&yuv), ms);
                extra.push(begin.elapsed());
                // An error: the rate control left it out.
                let bytes = vf.map_or(0, |vf| still_page::size(&vf).0);
                largest = largest.max(bytes);
                if bytes >= w * h / 64 {
                    break;
                }
            }
            enc.set_quality(QUALITY)?;
        }
        for (name, mut times) in [("moving", moving), ("extra", extra)] {
            times.sort();
            println!(
                "VP9 {w}x{h} 4:4:4 {i444}, {name}: median {:.1} ms, longest {:.1} ms, {} pictures",
                times[times.len() / 2].as_secs_f64() * 1000.0,
                times[times.len() - 1].as_secs_f64() * 1000.0,
                times.len()
            );
        }
        println!("    the largest extra one: {largest} bytes");
    }
    Ok(())
}
