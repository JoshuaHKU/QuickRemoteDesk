//! Which frames go to the decoder, and when the device hears that they arrived (doc 63 §3.8).
//!
//! A decoder given a frame whose predecessor is missing shows rubbish without an error, so
//! nothing in the middle is ever skipped: once a frame is dropped, all are until the next key
//! frame. The device sends the next frame after the acknowledgement of the last; holding that
//! back while the decoder is behind is what slows it down.

use crate::sps;
use qrd_proto::message::{supported_decoding::PreferCodec, video_frame, SupportedDecoding};

/// Acknowledgements wait while the decoder has more frames than this to do.
const QUEUE_OK: u32 = 2;
/// Past this the picture is too old to be of use: drop to the next key frame.
const QUEUE_MAX: u32 = 30;
/// Key frames are asked for at most this often.
const KEY_EVERY: u64 = 2000;
/// This many errors with nothing decoded in between: this browser cannot do the codec after all.
const GIVE_UP: u32 = 3;
pub const FPS_FULL: u32 = 30;
/// The other rate a user can choose.
pub const FPS_HIGH: u32 = 60;
const FPS_LEAST: u32 = 5;
const SLOWER_EVERY: u64 = 3000;
/// This many frames in a row took longer than they may, with the next one already waiting.
/// Frames that a stalled network delivers all at once are done in no time and do not count.
const SLOW_RUN: u32 = 5;
/// Or the decoder has had too much to do for this long, however few frames came out.
const BEHIND_FOR: u64 = 300;
/// Without trouble for this long: try a higher rate. Doubled, up to the second value, each time
/// the higher rate turns out to be too much.
const FASTER_AFTER: u64 = 5000;
const FASTER_AFTER_MAX: u64 = 60_000;
/// A decoder that gives nothing back for this long is stuck (doc 70 §6.3): the first time, the
/// second, and from then on. Slow computers get more time that way before the codec is given up.
const STUCK_AFTER: [u64; 3] = [2500, 5000, 10_000];
/// Some decoders collect a few frames before the first picture. An empty queue without a picture
/// means something only after this many.
const STUCK_FRAMES: u32 = 10;
/// Waiting for a picture is worth a word after the first, and other words after the second.
const PICTURE_SOON: u64 = 2000;
const PICTURE_LONG: u64 = 8000;
/// Pictures have to come for this long before earlier trouble is forgotten: some decoders manage
/// every key frame and stop at the next one, and would be replaced for ever.
/// 要连续出图这么久，之前的故障才算过去：有的解码器每个关键帧都能解，一到后续帧就停，否则会无限重建。
const GOOD_FOR: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Vp8,
    Vp9,
    Av1,
    H264,
    H265,
}

/// What this browser decodes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Codecs {
    pub vp8: bool,
    pub vp9: bool,
    pub av1: bool,
    pub h264: bool,
    pub h265: bool,
}

impl Codecs {
    pub fn any(self) -> bool {
        self.vp8 || self.vp9 || self.av1 || self.h264 || self.h265
    }

    fn remove(&mut self, c: Codec) {
        *match c {
            Codec::Vp8 => &mut self.vp8,
            Codec::Vp9 => &mut self.vp9,
            Codec::Av1 => &mut self.av1,
            Codec::H264 => &mut self.h264,
            Codec::H265 => &mut self.h265,
        } = false;
    }

    pub fn to_message(self) -> SupportedDecoding {
        SupportedDecoding {
            ability_vp8: self.vp8.into(),
            ability_vp9: self.vp9.into(),
            ability_av1: self.av1.into(),
            ability_h264: self.h264.into(),
            ability_h265: self.h265.into(),
            prefer: PreferCodec::Auto.into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Out {
    Configure(String),
    Decode {
        key: bool,
        data: Vec<u8>,
    },
    /// Throw the decoder away; the next `Configure` makes a new one.
    Reset,
    /// Tell the device that one frame message has arrived.
    Ack,
    AskKey,
    Fps(u32),
    /// The codecs still offered changed.
    Offer(Codecs),
    /// Nothing is left to decode with.
    Hopeless,
}

/// What to tell somebody who looks at an old picture or at none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    No,
    Picture,
    PictureLong,
    /// The decoder was thrown away because it gave nothing back.
    Decoder,
}

pub struct Video {
    codecs: Codecs,
    current: Option<(Codec, String)>,
    need_key: bool,
    asked_key: Option<u64>,
    queue: u32,
    owed: u32,
    errors: u32,
    /// The rate the user wants, and the one asked for: lower while the decoder is too slow.
    full: u32,
    fps: u32,
    /// When the last picture came out, if the next one was waiting already.
    busy_at: Option<u64>,
    slow_run: u32,
    behind_at: Option<u64>,
    /// When the rate last changed or the decoder was last slow.
    calm_from: u64,
    faster_after: u64,
    slowed_at: Option<u64>,
    raised_at: Option<u64>,
    /// Frames given to this decoder since its last picture, and when the first of them was.
    fed: u32,
    fed_at: u64,
    /// When the queue was last empty, grew shorter or a picture came out.
    moved_at: u64,
    /// How often in a row the decoder was stuck.
    stuck: usize,
    /// Since when a new picture is due; `None` once it has come.
    waiting: Option<u64>,
    /// The one more try of a wait has been used.
    retried: bool,
    /// When the decoder was last thrown away for giving nothing back; `None` once a picture came.
    recovering: Option<u64>,
    /// Since when this decoder has given pictures.
    good_from: Option<u64>,
    /// For the connection details.
    pictures: u64,
    restarts: u32,
}

impl Video {
    pub fn new(codecs: Codecs, full: u32) -> Self {
        Self {
            codecs,
            current: None,
            need_key: true,
            asked_key: None,
            queue: 0,
            owed: 0,
            errors: 0,
            full,
            fps: full,
            busy_at: None,
            slow_run: 0,
            behind_at: None,
            calm_from: 0,
            faster_after: FASTER_AFTER,
            slowed_at: None,
            raised_at: None,
            fed: 0,
            fed_at: 0,
            moved_at: 0,
            stuck: 0,
            waiting: None,
            retried: false,
            recovering: None,
            good_from: None,
            pictures: 0,
            restarts: 0,
        }
    }

    /// Name of the codec in use, pictures so far, frames waiting, decoders thrown away.
    pub fn counts(&self) -> (&'static str, u64, u32, u32) {
        let name = match self.current.as_ref().map(|c| c.0) {
            Some(Codec::Vp8) => "VP8",
            Some(Codec::Vp9) => "VP9",
            Some(Codec::Av1) => "AV1",
            Some(Codec::H264) => "H.264",
            Some(Codec::H265) => "H.265",
            None => "",
        };
        (name, self.pictures, self.queue, self.restarts)
    }

    /// Another rate from now on, tried at once whatever was too fast before.
    pub fn set_full(&mut self, now: u64, full: u32, out: &mut Vec<Out>) {
        if full != self.full {
            self.full = full;
            self.fps = full;
            self.calm_from = now;
            self.faster_after = FASTER_AFTER;
            self.raised_at = None;
            out.push(Out::Fps(full));
        }
    }

    pub fn codecs(&self) -> Codecs {
        self.codecs
    }

    /// The picture starts over: another display, another size, or shown again. `ask`: do not count
    /// on the device to begin with a key frame by itself.
    pub fn restart(&mut self, now: u64, ask: bool, out: &mut Vec<Out>) {
        self.drop_to_key(out);
        // `stuck` and `errors` stay: the decoder is no better for another display.
        self.recovering = None;
        self.retried = false;
        self.waiting = Some(now);
        self.asked_key = Some(now);
        if ask {
            out.push(Out::AskKey);
        }
    }

    /// Nobody looks any more. The device sends to all viewers at the lowest rate anyone asked
    /// for, so a low one must not stay behind.
    pub fn hide(&mut self, out: &mut Vec<Out>) {
        if self.fps < self.full {
            self.fps = self.full;
            out.push(Out::Fps(self.fps));
        }
        self.faster_after = FASTER_AFTER;
        self.waiting = None;
        self.recovering = None;
        self.drop_to_key(out);
    }

    fn drop_to_key(&mut self, out: &mut Vec<Out>) {
        self.need_key = true;
        self.queue = 0;
        self.busy_at = None;
        self.slow_run = 0;
        self.behind_at = None;
        self.fed = 0;
        self.good_from = None;
        if self.current.take().is_some() {
            self.restarts += 1;
            out.push(Out::Reset);
        }
        self.settle(out);
    }

    fn ask_key(&mut self, now: u64, out: &mut Vec<Out>) {
        if self.asked_key.is_none_or(|t| now >= t + KEY_EVERY) {
            self.asked_key = Some(now);
            out.push(Out::AskKey);
        }
    }

    /// Acknowledges what is owed, if the decoder keeps up.
    fn settle(&mut self, out: &mut Vec<Out>) {
        if self.queue <= QUEUE_OK {
            out.extend((0..std::mem::take(&mut self.owed)).map(|_| Out::Ack));
        }
    }

    /// One message with frames of the display being shown. `pixels`: its size, for the level.
    pub fn on_frames(
        &mut self,
        now: u64,
        frames: video_frame::Union,
        pixels: u64,
        out: &mut Vec<Out>,
    ) {
        use video_frame::Union::*;
        self.owed += 1;
        let (codec, frames) = match frames {
            Vp8s(f) => (Codec::Vp8, f.frames),
            Vp9s(f) => (Codec::Vp9, f.frames),
            Av1s(f) => (Codec::Av1, f.frames),
            H264s(f) => (Codec::H264, f.frames),
            H265s(f) => (Codec::H265, f.frames),
            _ => return self.settle(out),
        };
        for f in frames {
            if self.current.as_ref().is_some_and(|c| c.0 != codec) {
                self.need_key = true;
            }
            // Hopelessly behind, or one message full of frames: a new start.
            if self.queue >= QUEUE_MAX {
                self.drop_to_key(out);
            }
            if self.need_key && !f.key {
                self.ask_key(now, out);
                continue;
            }
            let mut data: Vec<u8> = f.data.into();
            if f.key {
                let big = pixels > 2_228_224;
                let name = match codec {
                    Codec::Vp8 => Some("vp8".to_owned()),
                    Codec::Vp9 if big => Some("vp09.00.51.08".to_owned()),
                    Codec::Vp9 => Some("vp09.00.40.08".to_owned()),
                    Codec::Av1 if big => Some("av01.0.12M.08".to_owned()),
                    Codec::Av1 => Some("av01.0.08M.08".to_owned()),
                    Codec::H264 => sps::h264_name(&data),
                    Codec::H265 => sps::h265_name(&data),
                };
                let Some(name) = name else {
                    // A key frame without parameter sets cannot start a decoder.
                    self.need_key = true;
                    self.ask_key(now, out);
                    continue;
                };
                if codec == Codec::H264 {
                    if let Some(d) = sps::fix_annexb(&data) {
                        data = d;
                    }
                }
                if self.current.as_ref().map(|c| &c.1) != Some(&name) {
                    out.push(Out::Configure(name.clone()));
                    // A new decoder; what the last one still had is gone.
                    self.queue = 0;
                    self.fed = 0;
                    self.good_from = None;
                    self.current = Some((codec, name));
                }
                self.need_key = false;
                self.asked_key = None;
            }
            if self.queue == 0 {
                self.moved_at = now;
            }
            if self.fed == 0 {
                self.fed_at = now;
            }
            self.queue += 1;
            self.fed += 1;
            out.push(Out::Decode { key: f.key, data });
        }
        self.judge(now, out);
        self.settle(out);
    }

    /// Is the decoder too slow for the rate? Then ask for half of it.
    fn judge(&mut self, now: u64, out: &mut Vec<Out>) {
        if self.queue <= QUEUE_OK {
            self.behind_at = None;
        } else if self.behind_at.is_none() {
            self.behind_at = Some(now);
        }
        let behind = self.behind_at.is_some_and(|t| now >= t + BEHIND_FOR);
        if self.slow_run < SLOW_RUN && !behind {
            return;
        }
        self.slow_run = 0;
        self.behind_at = None;
        if self.fps > FPS_LEAST && self.slowed_at.is_none_or(|t| now >= t + SLOWER_EVERY) {
            // Soon after a rise: that rate is too much, so try it less often.
            if self.raised_at.take().is_some_and(|t| now < t + 10_000) {
                self.faster_after = (self.faster_after * 2).min(FASTER_AFTER_MAX);
            }
            self.slowed_at = Some(now);
            self.fps = (self.fps / 2).max(FPS_LEAST);
            out.push(Out::Fps(self.fps));
        }
        self.calm_from = now;
    }

    /// The decoder has `queue` frames to do; called after every frame it was given or gave back.
    pub fn on_decoder(&mut self, now: u64, queue: u32, decoded: bool, out: &mut Vec<Out>) {
        if decoded || queue < self.queue {
            self.moved_at = now;
        }
        self.queue = queue;
        if decoded {
            self.pictures += 1;
            if now >= *self.good_from.get_or_insert(now) + GOOD_FOR {
                self.errors = 0;
                self.stuck = 0;
            }
            self.fed = 0;
            self.waiting = None;
            self.retried = false;
            self.recovering = None;
            let slow = self
                .busy_at
                .is_some_and(|t| now.saturating_sub(t) > u64::from(1000 / self.fps));
            self.slow_run = if slow { self.slow_run + 1 } else { 0 };
            self.busy_at = (queue > 0).then_some(now);
        }
        self.judge(now, out);
        self.settle(out);
    }

    pub fn on_error(&mut self, now: u64, out: &mut Vec<Out>) {
        self.errors += 1;
        self.waiting.get_or_insert(now);
        let codec = self.current.as_ref().map(|c| c.0);
        self.drop_to_key(out);
        if let (true, Some(c)) = (self.errors >= GIVE_UP, codec) {
            self.errors = 0;
            self.stuck = 0;
            self.codecs.remove(c);
            if !self.codecs.any() {
                return out.push(Out::Hopeless);
            }
            out.push(Out::Offer(self.codecs));
        }
        self.ask_key(now, out);
    }

    /// `heard_at`: when the device last sent anything.
    pub fn on_tick(&mut self, now: u64, heard_at: u64, out: &mut Vec<Out>) {
        self.unstick(now, out);
        // Nothing came since the last request: the answer may be a large picture still on its way,
        // and another request would only bring a second one after it.
        // 上次请求之后什么都没收到，就先不再请求：回应可能是一幅还在路上的大画面，再要只会多来一幅。
        if self.need_key && self.asked_key.is_none_or(|t| heard_at > t) {
            self.ask_key(now, out);
        }
        self.judge(now, out);
        if self.fps < self.full && now >= self.calm_from + self.faster_after {
            self.calm_from = now;
            self.raised_at = Some(now);
            self.fps = (self.fps * 3 / 2).min(self.full);
            out.push(Out::Fps(self.fps));
        }
    }

    /// A decoder may stop without an error, with frames in its queue or after swallowing them all.
    /// The first cure is a new one; the third time in a row it counts like errors do, and another
    /// codec has to serve.
    ///
    /// 解码器可能不报错就停住：帧堆在队列里，或收下了却不出图。先换一个新的；连续第三次与解码出错
    /// 同样处理，改用别的编码。
    fn unstick(&mut self, now: u64, out: &mut Vec<Out>) {
        let limit = STUCK_AFTER[self.stuck.min(STUCK_AFTER.len() - 1)];
        let held = self.queue > 0 && now >= self.moved_at + limit;
        let swallowed = self.fed >= STUCK_FRAMES && now >= self.fed_at + limit;
        if held || swallowed {
            self.stuck += 1;
            self.recovering = Some(now);
            return self.on_error(now, out);
        }
        // Too few frames to tell, but nothing to look at: once for every wait. The time counts from
        // the frame as well, because a large one may itself take that long to arrive.
        // 帧太少，看不出是否卡住，但一直没有画面：每次等待只补救一次。时间也要从收到帧算起，因为一个
        // 大关键帧本身就可能传这么久。
        let long = self.waiting.is_some_and(|t| now >= t + PICTURE_LONG);
        let few = self.queue == 0 && (1..STUCK_FRAMES).contains(&self.fed);
        if long && few && !self.retried && now >= self.fed_at + STUCK_AFTER[0] {
            self.retried = true;
            self.recovering = Some(now);
            self.drop_to_key(out);
            self.ask_key(now, out);
        }
    }

    /// No time passed for the page: the computer slept, or the browser held it back. All waiting
    /// begins anew.
    ///
    /// 这段时间网页没有运行（电脑睡眠，或被浏览器暂停），所有等待重新计时。
    pub fn wake(&mut self, now: u64) {
        self.fed_at = now;
        self.moved_at = now;
        for t in [&mut self.waiting, &mut self.recovering, &mut self.good_from] {
            *t = t.map(|_| now);
        }
    }

    pub fn wait(&self, now: u64) -> Wait {
        let since = |t: u64| now.saturating_sub(t);
        match self.waiting.map(since) {
            Some(_) if self.recovering.is_some_and(|t| since(t) < PICTURE_LONG) => Wait::Decoder,
            Some(PICTURE_LONG..) => Wait::PictureLong,
            Some(PICTURE_SOON..) => Wait::Picture,
            _ => Wait::No,
        }
    }
}
