//! QRDesk (doc 97 P3): when the viewers must be told that the pictures of a display have another size.
//!
//! On Windows the encoder may make its pictures smaller than the display (`qrd_fit_encoder` of scrap),
//! and for the same codec that can differ from one run of the video service to the next, for example
//! when the full size could not be had this time. A viewer keeps its decoder while the codec stays, and
//! some decoders then write the smaller pictures into the corner of the old, larger surface (b106). A
//! `SwitchDisplay` makes every viewer begin with a new decoder. macOS sends its own, see "switch due to
//! capture scale".
//!
//! 什么时候要告诉控制端：某个显示器的画面换了尺寸。Windows 上编码器可能把画面缩得比显示器小（scrap 的
//! `qrd_fit_encoder`），而且同一种编码，两次视频服务的结果可能不同，例如这次按原尺寸没建成。编码不变时控制端
//! 沿用原来的解码器，有些解码器会把小画面写进原来大画面的一角（b106）。发一条 `SwitchDisplay`，控制端就会换新
//! 的解码器。macOS 自己会发，见 "switch due to capture scale"。

use scrap::CodecFormat;
use std::collections::HashMap;
#[cfg(windows)]
use std::sync::Mutex;

/// Codec and size of the pictures of one run.
/// 一次运行中画面的编码格式和尺寸。
type Pictures = (CodecFormat, (usize, usize));

/// Whether the viewers must be told, after a run with `last`. Not after a change of the codec: that
/// gives them a new decoder anyway.
///
/// 上一次是 `last` 时，这次要不要告诉控制端。编码变了不用说：控制端本来就会换新的解码器。
fn must_tell(last: Option<Pictures>, now: Pictures) -> bool {
    last.map_or(false, |last| last.0 == now.0 && last.1 != now.1)
}

/// What the last run of each video service sent.
/// 每个视频服务上一次运行发送的内容。
#[derive(Default)]
struct Runs(HashMap<String, Pictures>);

impl Runs {
    fn begin(&mut self, service: &str, now: Pictures) -> bool {
        must_tell(self.0.insert(service.to_owned(), now), now)
    }

    fn told(&mut self, service: &str) {
        self.0.remove(service);
    }
}

#[cfg(windows)]
lazy_static::lazy_static! {
    static ref RUNS: Mutex<Runs> = Default::default();
}

/// A run of `service` begins with these pictures. True: tell the viewers before the first one.
///
/// `service` 的一次运行开始，画面如参数所示。返回 true 时，要在第一张画面之前告诉控制端。
#[cfg(windows)]
pub fn begin(service: &str, codec: CodecFormat, size: (usize, usize)) -> bool {
    RUNS.lock().unwrap().begin(service, (codec, size))
}

/// The viewers were just told that the display itself changed, so the next run need not do it again.
///
/// 刚刚因为显示器本身变化通知过控制端，下一次运行不用再说一遍。
#[cfg(windows)]
pub fn told(service: &str) {
    RUNS.lock().unwrap().told(service);
}

#[cfg(test)]
mod tests {
    use super::*;
    use CodecFormat::{H264, H265};

    const FULL: (usize, usize) = (5120, 2880);
    const SMALL: (usize, usize) = (4096, 2304);

    #[test]
    fn qrd_viewers_are_told_of_another_size_of_the_same_codec_only() {
        assert!(!must_tell(None, (H265, SMALL)));
        assert!(!must_tell(Some((H265, FULL)), (H265, FULL)));
        assert!(must_tell(Some((H265, FULL)), (H265, SMALL)));
        assert!(must_tell(Some((H265, SMALL)), (H265, FULL)));
        assert!(!must_tell(Some((H264, FULL)), (H265, SMALL)));
        assert!(!must_tell(Some((H264, FULL)), (H265, FULL)));
    }

    #[test]
    fn qrd_each_display_has_its_own_last_size() {
        let mut runs = Runs::default();
        assert!(!runs.begin("monitor0", (H265, FULL)));
        assert!(!runs.begin("monitor1", (H265, SMALL)));
        assert!(!runs.begin("monitor0", (H265, FULL)));
        assert!(runs.begin("monitor0", (H265, SMALL)));
        assert!(!runs.begin("monitor0", (H265, SMALL)));
        assert!(!runs.begin("monitor1", (H265, SMALL)));
        // Only the run before counts: after another codec the decoder is a new one.
        // 只看上一次：中间换过编码，解码器已经是新的。
        assert!(!runs.begin("monitor0", (H264, SMALL)));
        assert!(!runs.begin("monitor0", (H265, FULL)));
    }

    #[test]
    fn qrd_a_changed_display_is_not_told_twice() {
        let mut runs = Runs::default();
        runs.begin("monitor0", (H265, FULL));
        runs.begin("monitor1", (H265, FULL));
        runs.told("monitor0");
        assert!(!runs.begin("monitor0", (H265, SMALL)));
        assert!(runs.begin("monitor0", (H265, FULL)));
        assert!(runs.begin("monitor1", (H265, SMALL)));
    }
}
