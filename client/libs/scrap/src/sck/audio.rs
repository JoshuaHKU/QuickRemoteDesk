//! The sound this Mac plays, from a ScreenCaptureKit stream of its own (design 63, item 5).
//!
//! macOS has no loopback device; since macOS 13 ScreenCaptureKit hands out the mixed sound, under
//! the screen recording permission the host needs anyway. The stream here is separate from the
//! picture: it takes only the audio output, so the picture side costs nothing, and restarting one
//! does not disturb the other. Measured on macOS 26: a picture of 1x1 is refused, 2x2 works, no
//! picture is delivered, and the sound comes as 48 kHz stereo floats, 20 ms at a time, one buffer
//! per channel.

use super::{
    retire, StopFlag, StopReason, SHAREABLE_CONTENT_RETRIES, SHAREABLE_CONTENT_RETRY_DELAY,
};
use screencapturekit::cm::CMTime;
use screencapturekit::prelude::*;
use screencapturekit::stream::configuration::SCStreamConfiguration;
use screencapturekit::stream::delegate_trait::StreamCallbacks;
use std::sync::Arc;

/// Smallest picture the system takes.
const PICTURE: u32 = 2;

/// Running until dropped.
pub struct SystemAudio {
    stream: Option<SCStream>,
    handler_id: Option<usize>,
    stopped: Arc<StopFlag>,
}

impl SystemAudio {
    /// Whether this macOS can do it (13 or later).
    pub fn supported() -> bool {
        macos_major() >= 13
    }

    /// Start. `on_sound` gets interleaved samples of `channels` channels at `rate`, on a system
    /// thread. The sound of this app is left out, all its processes included, so that a viewer
    /// does not hear itself.
    pub fn new<F>(rate: u32, channels: u16, on_sound: F) -> Result<Self, String>
    where
        F: Fn(Vec<f32>) + Send + Sync + 'static,
    {
        if !Self::supported() {
            return Err("needs macOS 13".to_owned());
        }
        let display = any_display()?;
        let filter = SCContentFilter::create()
            .with_display(&display)
            .with_excluding_windows(&[])
            .build();
        let config = configuration(rate, channels);
        let stopped = Arc::new(StopFlag::default());
        let on_error = stopped.clone();
        let mut stream = SCStream::new_with_delegate(
            &filter,
            &config,
            StreamCallbacks::new().on_error(move |e| {
                hbb_common::log::warn!("sck: the sound stream stopped: {e}");
                on_error.error(&e);
            }),
        );
        let handler_id = stream.add_output_handler(
            move |sample: CMSampleBuffer, _| {
                let Some(list) = sample.audio_buffer_list() else {
                    return;
                };
                let buffers: Vec<_> = list.iter().map(|b| (b.number_channels, b.data())).collect();
                if let Some(sound) = interleave(&buffers, channels) {
                    on_sound(sound);
                }
            },
            SCStreamOutputType::Audio,
        );
        if handler_id.is_none() {
            return Err("the audio output was refused".to_owned());
        }
        let this = Self {
            stream: Some(stream),
            handler_id,
            stopped,
        };
        // On failure `this` is dropped, which takes the handler off again.
        this.stream
            .as_ref()
            .map(|s| s.start_capture())
            .transpose()
            .map_err(|e| e.to_string())?;
        Ok(this)
    }

    /// Set once the system ended the stream.
    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stopped.get()
    }
}

impl Drop for SystemAudio {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            self.stopped.ours();
            retire(stream, self.handler_id.take(), SCStreamOutputType::Audio);
        }
    }
}

/// Numbers and switches only. Names of colours, devices and the like are not for the setters of the
/// crate: see `super::set_colours`.
///
/// 只设数值和开关。颜色名之类的指针属性不能用库的设置函数，原因见 `super::set_colours`。
pub(super) fn configuration(rate: u32, channels: u16) -> SCStreamConfiguration {
    SCStreamConfiguration::new()
        .with_width(PICTURE)
        .with_height(PICTURE)
        .with_minimum_frame_interval(&CMTime::new(1, 1))
        .with_captures_audio(true)
        .with_sample_rate(rate as i32)
        .with_channel_count(channels as i32)
        .with_excludes_current_process_audio(true)
}

/// The stream needs some display, whichever it is: the sound is that of the whole system.
fn any_display() -> Result<SCDisplay, String> {
    let mut err = "no display".to_owned();
    for n in 0..SHAREABLE_CONTENT_RETRIES {
        if n > 0 {
            std::thread::sleep(SHAREABLE_CONTENT_RETRY_DELAY);
        }
        match SCShareableContent::get() {
            Ok(content) => {
                if let Some(d) = content.displays().into_iter().next() {
                    return Ok(d);
                }
            }
            // Without the permission, trying again changes nothing.
            Err(e) => {
                err = e.to_string();
                break;
            }
        }
    }
    Err(err)
}

/// One slice of frames from what the system delivers: a buffer per channel, or one buffer that is
/// already interleaved. Each buffer comes with the number of channels in it. `None` when it does
/// not add up to `channels`.
fn interleave(buffers: &[(u32, &[u8])], channels: u16) -> Option<Vec<f32>> {
    let floats = |b: &[u8]| -> Vec<f32> {
        b.chunks_exact(4)
            .map(|c| f32::from_ne_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    };
    let channels = channels as usize;
    match buffers {
        [(n, data)] if *n as usize == channels => Some(floats(data)),
        planes if planes.len() == channels && planes.iter().all(|(n, _)| *n == 1) => {
            let planes: Vec<Vec<f32>> = planes.iter().map(|(_, b)| floats(b)).collect();
            let frames = planes.iter().map(Vec::len).min()?;
            let mut out = Vec::with_capacity(frames * channels);
            for i in 0..frames {
                out.extend(planes.iter().map(|p| p[i]));
            }
            Some(out)
        }
        _ => None,
    }
}

/// The major version of the running macOS, 0 if unknown.
fn macos_major() -> u32 {
    use crate::libc;
    let mut buf = [0u8; 32];
    let mut len = buf.len();
    // SAFETY: the name ends in NUL, `buf` holds `len` bytes, and nothing is written elsewhere.
    let r = unsafe {
        libc::sysctlbyname(
            b"kern.osproductversion\0".as_ptr().cast(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 {
        return 0;
    }
    major(&String::from_utf8_lossy(&buf[..len.min(buf.len())]))
}

fn major(version: &str) -> u32 {
    version
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(v: &[f32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_ne_bytes()).collect()
    }

    #[test]
    fn qrd_two_planes_become_one_interleaved_slice() {
        let (l, r) = (bytes(&[1.0, 2.0, 3.0]), bytes(&[-1.0, -2.0]));
        assert_eq!(
            interleave(&[(1, &l), (1, &r)], 2),
            Some(vec![1.0, -1.0, 2.0, -2.0])
        );
        assert_eq!(interleave(&[(2, &l)], 2), Some(vec![1.0, 2.0, 3.0]));
        assert_eq!(interleave(&[(1, &l)], 2), None);
        assert_eq!(interleave(&[], 2), None);
    }

    #[test]
    fn qrd_macos_version_is_read() {
        assert_eq!((major("13.6.1\0"), major("26"), major("")), (13, 26, 0));
        assert!(macos_major() >= 12);
    }
}
