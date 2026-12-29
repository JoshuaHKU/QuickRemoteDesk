//! When sound is recorded or played again after it stopped, and what the samples become on the way
//! to the encoder (doc 99 §1). Decisions only: time and facts come in as arguments, and nothing
//! here opens a device.
//!
//! 声音停掉之后何时重新录制或播放，以及采样在编码之前怎样转换（文档 99 §1）。这里只做判断：
//! 时间和事实都由参数传入，不打开任何设备。

// Each platform uses its own part.
#![cfg_attr(not(test), allow(dead_code))]

use hbb_common::{log, ResultType};
use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// The first tries come quickly, because around a change of devices or displays the system refuses
/// for a moment; then it is something the user has to fix.
///
/// 前几次重试来得快：设备或显示器变化前后，系统会短暂拒绝；之后就是要用户自己解决的问题了。
const QUICK: Duration = Duration::from_secs(2);
const SLOW: Duration = Duration::from_secs(30);
const QUICK_TRIES: u32 = 3;

/// Sound that lasted this long worked; before that its end counts as a failure, or a
/// system that lets it start and ends it at once would be asked 30 times a second.
///
/// 持续这么久的声音才算正常工作；在此之前结束仍算一次失败，否则一个允许启动、又立刻结束它的系统，会
/// 被每秒请求 30 次。
const WORKS: Duration = Duration::from_secs(5);

/// When to try again, and which viewers know that there is no sound.
///
/// 何时再试，以及哪些控制端已经知道没有声音。
#[derive(Default)]
pub struct Retry {
    fails: u32,
    last: Option<Instant>,
    since: Option<Instant>,
    /// Who listened when somebody at the Mac stopped the sharing in a call from this Mac:
    /// nothing is closed, and the sound just stays off. (A host ends all connections and
    /// takes them off this service, see `qrd_drop_ended`.)
    ///
    /// Mac 前的人在本机发起的通话中停止共享时，正在收听的控制端：不关闭任何东西，声音只是保持关闭。
    /// （被控端会结束所有连接，并把它们从本服务里去掉，见 `qrd_drop_ended`。）
    leaving: HashSet<i32>,
    pub told: HashSet<i32>,
}

impl Retry {
    /// After the sound settings changed: try at once, but what was stopped by hand stays
    /// stopped, for a voice call changes them too.
    ///
    /// 声音设置变化之后：立即重试；但手工停掉的仍保持停止，因为语音通话也会改这些设置。
    pub fn restarted(&mut self) -> Self {
        if self.is_off() {
            std::mem::take(self)
        } else {
            Default::default()
        }
    }

    pub fn started(&mut self, now: Instant) {
        self.since = Some(now);
    }

    /// It is still running.
    /// 仍在运行；运行满 `WORKS` 后一切重新计起。
    pub fn runs(&mut self, now: Instant) {
        if self
            .since
            .map_or(false, |t| now.saturating_duration_since(t) >= WORKS)
        {
            *self = Default::default();
        }
    }

    /// The system ended it. True once it is clear that it will not pass by itself.
    /// 系统结束了它。确定不会自行恢复时返回 true。
    pub fn ended(&mut self, now: Instant) -> bool {
        self.since = None;
        self.failed(now)
    }

    /// Somebody at the Mac stopped the sharing while `listeners` were there.
    /// Mac 前的人在 `listeners` 收听时停止了共享。
    pub fn stopped_by_hand(&mut self, listeners: HashSet<i32>) {
        *self = Self {
            leaving: listeners,
            ..Default::default()
        };
    }

    /// Who listens now. Once all of those have gone, whoever is there came afterwards.
    /// 现在在收听的控制端。原来那些全部离开后，在场的都是之后接入的（声音重新打开）。
    pub fn listeners(&mut self, now: &HashSet<i32>) {
        if self.leaving.is_disjoint(now) {
            self.leaving.clear();
        }
    }

    pub fn is_off(&self) -> bool {
        !self.leaving.is_empty()
    }

    pub fn due(&self, now: Instant) -> bool {
        if self.is_off() {
            return false;
        }
        let wait = if self.fails < QUICK_TRIES {
            QUICK
        } else {
            SLOW
        };
        self.last
            .map_or(true, |t| now.saturating_duration_since(t) >= wait)
    }

    /// Count a failure. True once it is clear that it will not pass by itself.
    /// 记一次失败。确定不会自行恢复时返回 true。
    pub fn failed(&mut self, now: Instant) -> bool {
        self.fails = self.fails.saturating_add(1);
        self.last = Some(now);
        self.fails >= QUICK_TRIES
    }
}

/// What the callbacks of one stream report. Each stream has its own, so that a late callback of the
/// one before cannot speak for the new one.
///
/// 一个音频流的回调报告的情况。每个流各有一份，前一个流迟到的回调就不会被算到新流头上。
#[derive(Default)]
pub struct Signals {
    calls: AtomicU64,
    heard: AtomicU64,
    reported: AtomicBool,
    ended: AtomicBool,
}

impl Signals {
    pub fn called(&self) {
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    /// Recorded samples as they came, before anything is left out or sent.
    /// 录到的原始采样，在丢弃或发送任何部分之前。
    pub fn recorded(&self, data: &[f32]) {
        self.called();
        if data.iter().any(|x| *x != 0.) {
            self.heard.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many blocks had sound in them.
    /// 有多少块含有声音（非零采样）。
    pub fn heard(&self) -> u64 {
        self.heard.load(Ordering::Relaxed)
    }

    /// Runs in the stream's own thread: only leave a note, for dropping the stream here would wait
    /// for this very thread.
    ///
    /// 在音频流自己的线程里运行：只留记录。在这里丢弃流，会等待当前线程自己结束而死锁。
    pub fn failed(&self, what: &dyn std::fmt::Display, for_good: bool) {
        if !self.reported.swap(true, Ordering::Relaxed) {
            log::warn!("a sound stream reported an error: {what}");
        }
        if for_good {
            self.ended.store(true, Ordering::Release);
        }
    }

    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }
}

/// Why a stream that seemed to run is given up.
/// 为何放弃一个看似在运行的音频流。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The stream reported an error.
    /// 音频流报告了错误。
    Ended,
    /// The default output is another device now, or there is none.
    /// 默认播放设备已换成另一个，或已经没有。
    OtherDevice,
    /// The same device, but the system mixes in another format. Streams of the old one are dead.
    /// 同一设备，但系统改用另一种格式混音；旧格式的流已经失效。
    OtherFormat,
    /// Nothing is recorded, and nobody can tell whether something plays.
    /// 什么也没录到，也无从得知是否有声音在播放。
    Lost,
    /// The computer plays something, and none of it is recorded.
    /// 电脑在播放声音，却一点也没录到。
    Deaf,
    /// The system does not ask for sound to play.
    /// 系统不再请求要播放的声音。
    Stuck,
}

/// Waits after the first failures in a row, in seconds, then `SLOW`: shortly after the computer
/// started, its sound may be there only some seconds later.
///
/// 连续失败时前几次的等待（秒），之后按 `SLOW`：电脑刚启动时，声音设备可能要几秒后才就绪。
const WAITS: [u64; 7] = [2, 2, 2, 3, 5, 8, 10];
/// The viewers are told of failures that go on for this long.
/// 失败持续这么久，才告诉控制端。
const TELL: Duration = Duration::from_secs(30);

/// Failures in a row of what `Keeper` starts.
/// `Keeper` 所启动的流的连续失败记录。
#[derive(Default)]
struct Tries {
    fails: usize,
    first: Option<Instant>,
    last: Option<Instant>,
    since: Option<Instant>,
}

impl Tries {
    fn runs(&mut self, now: Instant) {
        if self.since.map_or(false, |t| passed(t, now) >= WORKS) {
            *self = Default::default();
        }
    }

    fn due(&self, now: Instant) -> bool {
        let wait = match self.fails.checked_sub(1).map(|i| WAITS.get(i)) {
            Some(Some(s)) => Duration::from_secs(*s),
            _ => SLOW,
        };
        self.last.map_or(true, |t| passed(t, now) >= wait)
    }

    /// True once it has gone on for so long that it will not pass by itself.
    /// 记一次失败；已持续得足够久、不会自行恢复时返回 true。
    fn failed(&mut self, now: Instant) -> bool {
        self.fails += 1;
        self.since = None;
        self.last = Some(now);
        passed(*self.first.get_or_insert(now), now) >= TELL
    }
}

/// How often the default output is asked for.
/// 多久查询一次默认播放设备。
const LOOK: Duration = Duration::from_secs(2);

/// Follows the default output, and says when to start a stream on it. `D` tells devices apart.
/// 跟随默认播放设备，并决定何时在它上面启动音频流。`D` 用来区分设备。
struct Keeper<D> {
    tries: Tries,
    /// None: not asked yet. Some(None): the computer has no output.
    /// None：还没查过；Some(None)：电脑没有播放设备。
    device: Option<Option<D>>,
    looked: Option<Instant>,
}

impl<D> Default for Keeper<D> {
    fn default() -> Self {
        Self {
            tries: Default::default(),
            device: None,
            looked: None,
        }
    }
}

impl<D: PartialEq> Keeper<D> {
    fn look_due(&mut self, now: Instant) -> bool {
        due(&mut self.looked, now, LOOK)
    }

    /// The default output now. True if that is news: then what runs belongs to another device, and
    /// failures of that one say nothing about this one.
    ///
    /// 现在的默认播放设备。是新情况时返回 true：此时在运行的属于另一个设备，那个设备的失败说明不了
    /// 这个设备（失败计数清零）。
    fn is_other(&mut self, device: Option<D>) -> bool {
        if self.device.as_ref() == Some(&device) {
            return false;
        }
        self.device = Some(device);
        self.tries = Default::default();
        true
    }

    fn may_start(&self, now: Instant) -> bool {
        !matches!(self.device, Some(None)) && self.tries.due(now)
    }

    fn started(&mut self, now: Instant, device: D) {
        self.device = Some(Some(device));
        self.tries.since = Some(now);
    }
}

/// The format in which the system mixes the sound of an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MixFormat {
    pub rate: u32,
    pub channels: u16,
    pub bits: u16,
    /// Which speaker each channel is for, as Windows counts them; 0 if unknown.
    pub mask: u32,
}

/// The default output as `System::look` finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub id: String,
    /// None if the system did not say.
    pub format: Option<MixFormat>,
}

/// What a host asks the system about its sound.
pub trait System {
    /// The default output; none if the computer has none. Takes a new meter of it for `level`: one
    /// from before the device was set up again may answer 0 for ever.
    ///
    /// 默认播放设备；电脑没有播放设备时为空。同时为 `level` 换上新的音量表：设备重新初始化之前取得的
    /// 音量表，可能永远只回答 0。
    fn look(&mut self) -> ResultType<Option<Seen>>;

    /// The loudest sample just now, 0 to 1, none without an answer; and whether the output is muted
    /// or turned down to nothing. Some devices then record silence.
    fn level(&mut self) -> (Option<f32>, bool);
}

/// -60 dB. Below that, what the meter shows may be noise that is not part of any sound.
/// -60 dB。低于此值，音量表显示的可能只是噪声，不属于任何声音。
const LOUD: f32 = 0.001;
/// Sound that is not recorded for this long is a fault.
/// 有声音播放、却这么久没录到，就算故障。
const DEAF: Duration = Duration::from_secs(3);
/// A pause of this length ends what counts as one sound.
/// 停顿这么久，就算一段声音结束了。
const PAUSE: Duration = Duration::from_secs(1);
/// How often the meter is read.
/// 多久读一次音量表。
const SAMPLE: Duration = Duration::from_millis(200);
/// Without an answer of a meter that worked, and of one that never did.
/// 音量表没有回答的时限：前者对应曾经工作过的音量表，后者对应从未工作过的。
const GONE: Duration = Duration::from_secs(3);
const NEVER: Duration = Duration::from_secs(10);
/// After a rebuild, and doubled each time it did not help.
/// 重建之后的最短间隔；每次重建无效就加倍，最多 `AGAIN_MAX`。
const AGAIN: Duration = Duration::from_secs(10);
const AGAIN_MAX: Duration = Duration::from_secs(300);
/// So many times the format may change before rebuilds because of it have to wait.
/// 格式最多可以变这么多次而立即重建，之后因格式变化的重建都要等待。
const FORMATS: u32 = 3;
/// More rebuilds than this do not make the wait longer.
/// 重建次数超过此数，等待不再加长。
const VAIN_MAX: u32 = 6;

/// What to do about the recording now.
/// 现在对录制要做什么。
#[derive(Debug, Default, PartialEq)]
pub struct Check {
    /// The recording has to go.
    /// 录制必须丢弃（之后重建）。
    pub stop: Option<Why>,
    /// The viewers should know that there is no sound.
    /// 应告诉控制端没有声音。
    pub tell: bool,
}

/// Keeps the recording of what a Windows host plays going.
///
/// A recording may run without an error and record nothing. Silence alone is no fault: Windows
/// gives no data at all while nothing plays, so its own meter has to tell. Sound may also stay out
/// for a good reason (protected content, a muted device that records silence), so rebuilds that do
/// not help become rare, and the viewers are not told.
///
/// 让 Windows 被控端对播放声音的录制保持工作。
///
/// 录制可能没有报错、却什么也没录到。只是安静不算故障：没有声音播放时 Windows 根本不给数据，所以要看它
/// 自己的音量表。录不到也可能有正当原因（受保护的内容、静音后录到的也是静音的设备），所以重建无效时间隔
/// 会越来越长，也不通知控制端。
#[derive(Default)]
pub struct Recorder {
    keeper: Keeper<String>,
    format: Option<MixFormat>,
    /// Since when Windows does not name the default output.
    /// 从何时起 Windows 说不出默认播放设备。
    no_answer: Option<Instant>,
    sampled: Option<Instant>,
    started_once: bool,
    /// The last start, unless it was the first.
    /// 上一次启动的时间（第一次启动不算）。
    rebuilt: Option<Instant>,
    heard: u64,
    /// The first and the last moment of the sound that plays now.
    /// 正在播放的这段声音的开始与最后时刻。
    loud: Option<(Instant, Instant)>,
    deaf: u32,
    /// Changes of the format that led to a rebuild, and the last one.
    /// 导致重建的格式变化次数，以及最后一次的时间。
    formats: u32,
    reformed: Option<Instant>,
    /// The meter worked with this stream; since when there is no answer; rebuilds because of that.
    /// 这个流上音量表是否工作过；从何时起没有回答；因此而做的重建次数。
    metered: bool,
    blind: Option<Instant>,
    lost: u32,
    /// When `lost` last changed.
    /// `lost` 上次变化的时间。
    eased: Option<Instant>,
    said_blind: bool,
}

impl Recorder {
    /// Looks after the recording whose callbacks report to `stream`, or after the lack of one.
    /// Call it often, on one thread.
    ///
    /// 照看回调向 `stream` 报告的录制，或者照看还没有录制的情况。要经常调用，并且只在同一个线程上调
    /// 用。
    pub fn check(
        &mut self,
        now: Instant,
        stream: Option<&Signals>,
        system: &mut impl System,
    ) -> Check {
        let mut check = Check::default();
        if let Some(stream) = stream {
            if stream.ended() {
                check.stop = Some(Why::Ended);
            } else {
                self.keeper.tries.runs(now);
                if due(&mut self.sampled, now, SAMPLE) {
                    let (level, muted) = system.level();
                    check.stop = self.sample(now, stream.heard(), level, muted);
                }
            }
        }
        if self.keeper.look_due(now) {
            match system.look() {
                Ok(seen) => {
                    self.no_answer = None;
                    if let Some(why) = self.seen(now, seen) {
                        check.stop = Some(why);
                    }
                }
                Err(e) => {
                    let since = *self.no_answer.get_or_insert(now);
                    // It says nothing about a recording that runs.
                    // 这对正在运行的录制说明不了什么。
                    if stream.is_none() {
                        if self.keeper.is_other(None) {
                            log::warn!("Windows does not name a sound output, waiting: {e}");
                        }
                        check.tell = passed(since, now) >= TELL;
                    }
                }
            }
        }
        if stream.is_none() {
            check.stop = None;
        }
        if let Some(why) = check.stop {
            log::warn!("the system sound is recorded anew, because: {why:?}");
            if why == Why::Ended {
                check.tell |= self.keeper.tries.failed(now);
            }
        }
        check
    }

    fn seen(&mut self, now: Instant, seen: Option<Seen>) -> Option<Why> {
        let (id, format) = match seen {
            Some(seen) => (Some(seen.id), seen.format),
            None => (None, None),
        };
        let none = id.is_none();
        if self.keeper.is_other(id) {
            if none {
                log::info!("this computer has no sound output, waiting for one");
            }
            self.format = format;
            (self.deaf, self.formats, self.lost, self.said_blind) = (0, 0, 0, false);
            return Some(Why::OtherDevice);
        }
        let known = self.format;
        if known.is_none() {
            self.format = format;
        }
        if known.is_some() && format.is_some() && format != known && self.may_reform(now) {
            self.format = format;
            return Some(Why::OtherFormat);
        }
        None
    }

    /// Some rebuilds for another format come at once. If it goes on, two programs or a driver may
    /// change it to and fro, and the recording keeps the format it has for longer and longer.
    ///
    /// 因格式变化的前几次重建立即进行。如果一直在变，可能是两个程序或驱动来回改它，录制就保持现有格
    /// 式越来越久。
    fn may_reform(&mut self, now: Instant) -> bool {
        let since = self.reformed.map(|t| passed(t, now));
        if since.map_or(true, |t| t >= 2 * AGAIN_MAX) {
            self.formats = 0;
        }
        let vain = (self.formats + 1).saturating_sub(FORMATS);
        if vain > 0 && since.map_or(false, |t| t < wait(vain)) {
            return false;
        }
        if vain == 0 {
            // Failures with the old format say nothing about this one.
            // 旧格式下的失败与新格式无关。
            self.keeper.tries = Default::default();
        }
        self.formats += 1;
        self.reformed = Some(now);
        true
    }

    pub fn may_start(&self, now: Instant) -> bool {
        self.keeper.may_start(now)
    }

    /// A recording of `seen` runs.
    /// `seen` 的录制已开始运行。
    pub fn started(&mut self, now: Instant, seen: Seen) {
        self.keeper.started(now, seen.id);
        self.format = seen.format;
        if self.started_once {
            self.rebuilt = Some(now);
        }
        self.started_once = true;
        self.heard = 0;
        self.loud = None;
        self.metered = false;
        self.blind = Some(now);
    }

    /// The recording did not start. True if the viewers should know.
    /// 录制没能启动。应告诉控制端时返回 true。
    pub fn failed(&mut self, now: Instant) -> bool {
        self.keeper.tries.failed(now)
    }

    /// One reading of the meter. Sound that plays for `DEAF` while no new block with sound is
    /// recorded asks for a rebuild, but not sooner than `wait` after the last one.
    ///
    /// 读一次音量表。有声音播放满 `DEAF`、而录制没有收到新的有声块时，要求重建；但距上次重建不足
    /// `wait` 时不重建。
    fn sample(&mut self, now: Instant, heard: u64, level: Option<f32>, muted: bool) -> Option<Why> {
        if heard != self.heard {
            self.heard = heard;
            self.loud = None;
            self.blind = None;
            self.deaf = 0;
            self.ease(now);
            return None;
        }
        let Some(level) = level else {
            return self.no_level(now);
        };
        self.metered = true;
        self.blind = None;
        self.ease(now);
        // Sound before a pause, also one in which nobody looked, is not part of this sound.
        // 停顿之前的声音（包括停顿期间没人看的）不算这段声音。
        self.loud = self.loud.filter(|(_, last)| passed(*last, now) < PAUSE);
        if level > LOUD {
            let first = self.loud.map_or(now, |(first, _)| first);
            self.loud = Some((first, now));
        }
        let (first, _) = self.loud?;
        let wait = if muted && self.deaf > 0 {
            AGAIN_MAX
        } else {
            wait(self.deaf)
        };
        if passed(first, now) < DEAF || !self.may_rebuild(now, wait) {
            return None;
        }
        // Rebuilds under a mute prove nothing about the time after it.
        // 静音期间的重建，说明不了静音之后的情况。
        self.deaf = if muted {
            self.deaf.max(1)
        } else {
            self.deaf + 1
        };
        Some(Why::Deaf)
    }

    /// The meter gave no answer. After `GONE` (`NEVER` if it never worked with this stream) the
    /// recording is rebuilt, with longer and longer waits.
    ///
    /// 音量表没有回答。超过 `GONE`（这个流上从未工作过则为 `NEVER`）后重建录制，间隔越来越长。
    fn no_level(&mut self, now: Instant) -> Option<Why> {
        let since = *self.blind.get_or_insert(now);
        let limit = if self.metered { GONE } else { NEVER };
        if passed(since, now) < limit {
            return None;
        }
        if !self.said_blind {
            self.said_blind = true;
            log::warn!("Windows does not say whether sound plays on the output");
        }
        if !self.may_rebuild(now, wait(self.lost)) {
            return None;
        }
        self.lost = (self.lost + 1).min(VAIN_MAX);
        self.eased = Some(now);
        Some(Why::Lost)
    }

    /// All is well now. The wait shrinks only slowly: without a meter each short sound looks like
    /// this, and the next silence like a fault again.
    ///
    /// 现在一切正常。等待只慢慢缩短：没有音量表时，每段短声音都像这样，下一次安静又像故障。
    fn ease(&mut self, now: Instant) {
        if self.lost > 0 && self.eased.map_or(true, |t| passed(t, now) >= AGAIN_MAX) {
            self.lost -= 1;
            self.eased = Some(now);
        }
    }

    fn may_rebuild(&self, now: Instant, wait: Duration) -> bool {
        self.rebuilt.map_or(true, |t| passed(t, now) >= wait)
    }
}

/// How long after a rebuild the next one may come, if `vain` of them did not help.
/// 已有 `vain` 次重建无效时，下一次重建至少要隔多久。
fn wait(vain: u32) -> Duration {
    longer(AGAIN, vain.saturating_sub(1), AGAIN_MAX)
}

fn longer(first: Duration, doubled: u32, most: Duration) -> Duration {
    (first * (1 << doubled.min(8))).min(most)
}

/// Remembers what all have, so that it is only sent again if it changed.
/// 记住所有控制端已有的内容，变了才再发。
pub struct Sent<T>(Option<T>);

impl<T> Default for Sent<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T: PartialEq> Sent<T> {
    pub fn get(&self) -> Option<&T> {
        self.0.as_ref()
    }

    /// True if all have to get it.
    /// 所有控制端都要收到它时返回 true。
    pub fn is_new(&mut self, x: T) -> bool {
        if self.0.as_ref() == Some(&x) {
            return false;
        }
        self.0 = Some(x);
        true
    }
}

/// Until a new playback asks for sound: Bluetooth, or a computer that wakes up, takes its time.
/// 新的播放第一次请求声音之前的时限：蓝牙或刚唤醒的电脑会慢一些。
const FIRST_CALL: Duration = Duration::from_secs(15);
const FIRST_CALL_MAX: Duration = Duration::from_secs(240);
/// Until one that has asked counts as stuck.
/// 请求过声音的播放，停止请求多久算卡住。
const STALL: Duration = Duration::from_secs(3);
const STALL_MAX: Duration = Duration::from_secs(60);
/// A playback that lasted this long is not one of those that get stuck again and again.
/// 持续这么久的播放，不属于反复卡住的那种。
const STEADY: Duration = Duration::from_secs(60);

/// What a viewer has to do about its playback now.
/// 控制端现在对播放要做什么。
#[derive(Debug, Default, PartialEq)]
pub struct Act {
    /// What waits to be played is too old.
    /// 等待播放的内容已经太旧，丢掉。
    pub forget: bool,
    pub start: bool,
}

/// Keeps the playback of a viewer going. `D` tells devices apart.
/// 让控制端的播放保持工作。`D` 用来区分设备。
pub struct Player<D> {
    keeper: Keeper<D>,
    /// Why nothing is played now.
    /// 现在为何没有播放。
    lost: Option<Why>,
    calls: u64,
    called: bool,
    /// The last call, and when it was looked at.
    /// 最后一次回调的时间，以及上次检查的时间。
    moved: Option<Instant>,
    checked: Option<Instant>,
    began: Option<Instant>,
    /// How often in a row one did not ask at all, or stopped asking.
    /// 连续多少次播放根本没有请求声音，或请求后又停了。
    slow: u32,
    stalls: u32,
    /// The last look found no output, although the playback runs.
    /// 上次查询没找到播放设备，尽管播放仍在运行。
    missed: bool,
}

impl<D> Default for Player<D> {
    fn default() -> Self {
        Self {
            keeper: Default::default(),
            lost: None,
            calls: 0,
            called: false,
            moved: None,
            checked: None,
            began: None,
            slow: 0,
            stalls: 0,
            missed: false,
        }
    }
}

impl<D: PartialEq> Player<D> {
    /// Whether sound can go to the output.
    pub fn plays(&self) -> bool {
        self.lost.is_none()
    }

    /// `follows`: watch the default output, which `look` returns, and whether the system keeps
    /// asking for sound. Call it about twice a second on the thread that plays.
    ///
    /// `follows`：跟随默认播放设备（由 `look` 返回），并检查系统是否一直在请求声音。在播放线程上每
    /// 秒调用约两次。
    pub fn check(
        &mut self,
        now: Instant,
        stream: &Signals,
        follows: bool,
        look: impl FnOnce() -> Option<D>,
    ) -> Act {
        let mut why = None;
        let stuck = follows && self.lost.is_none() && self.stuck(now, stream.calls());
        match self.lost {
            None if stream.ended() => why = Some(Why::Ended),
            None if stuck => why = Some(Why::Stuck),
            None if self.called || !follows => self.keeper.tries.runs(now),
            // It only took longer: better than a new one, which would take as long again.
            // 只是慢了：这比新建一个好，新建的也要等同样久。
            Some(Why::Stuck) if !stream.ended() && stream.calls() != self.calls => {
                log::info!("the sound output goes on");
                self.lost = None;
                self.moves(now, stream.calls());
                self.began = Some(now);
                self.keeper.tries.since = Some(now);
            }
            _ => {}
        }
        if follows && self.keeper.look_due(now) {
            let output = look();
            let none = output.is_none();
            // While the system asks for sound, one answer without an output may be a mistake.
            // 系统还在请求声音时，一次“没有播放设备”的回答可能是误报。
            let doubt = none && !self.missed && self.plays() && why.is_none() && self.called;
            self.missed = none;
            if !doubt && self.keeper.is_other(output) {
                why = Some(Why::OtherDevice);
                (self.slow, self.stalls) = (0, 0);
                if none {
                    log::info!("this computer has no sound output for now");
                }
            }
        }
        let mut act = Act::default();
        if let Some(why) = why {
            if self.lost.is_none() {
                log::info!("the sound output is started again, because: {why:?}");
                act.forget = true;
            }
            if why != Why::OtherDevice {
                self.keeper.tries.failed(now);
            }
            self.lost = Some(why);
        }
        act.start = self.lost.is_some() && self.keeper.may_start(now);
        act
    }

    fn moves(&mut self, now: Instant, calls: u64) {
        self.calls = calls;
        self.called = true;
        self.moved = Some(now);
    }

    /// Whether the system stopped asking for sound: no new callback for longer than the limit, which
    /// grows each time it happens.
    ///
    /// 系统是否不再请求声音：超过时限没有新的回调；每发生一次，时限就加长。
    fn stuck(&mut self, now: Instant, calls: u64) -> bool {
        // Not looked at for a while: the computer slept, or this thread was busy.
        // 有一阵没检查：电脑睡眠过，或本线程忙。不算卡住。
        let late = self.checked.map_or(true, |t| passed(t, now) >= PAUSE);
        self.checked = Some(now);
        if calls != self.calls {
            self.moves(now, calls);
            if self.began.map_or(false, |t| passed(t, now) >= STEADY) {
                self.stalls = 0;
            }
            return false;
        }
        if late {
            self.moved = Some(now);
            return false;
        }
        let limit = if self.called {
            longer(STALL, self.stalls, STALL_MAX)
        } else {
            longer(FIRST_CALL, self.slow, FIRST_CALL_MAX)
        };
        let stuck = self.moved.map_or(false, |t| passed(t, now) >= limit);
        if stuck && self.called {
            self.stalls += 1;
        } else if stuck {
            self.slow += 1;
        }
        stuck
    }

    /// A playback on `device` runs.
    /// `device` 上的播放已开始运行。
    pub fn started(&mut self, now: Instant, device: D) {
        self.keeper.started(now, device);
        self.lost = None;
        self.calls = 0;
        self.called = false;
        self.moved = Some(now);
        self.began = Some(now);
        self.missed = false;
    }

    /// The playback did not start.
    /// 播放没能启动。
    pub fn failed(&mut self, now: Instant) {
        self.keeper.tries.failed(now);
        self.lost = Some(Why::Ended);
    }
}

fn passed(since: Instant, now: Instant) -> Duration {
    now.saturating_duration_since(since)
}

fn due(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    if last.map_or(false, |t| passed(t, now) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// -3 dB.
const LESS: f32 = std::f32::consts::FRAC_1_SQRT_2;

/// More than any layout adds up to, with all of it at full level.
const PEAK: f32 = 4.;

/// How much of each channel of an output goes left and right: the front pair as it is, centre and
/// surrounds 3 dB lower, the bass channel not at all. `audio_rechannel` would make all of it 7 to
/// 12 dB quieter. `mask` has a bit for each channel, in their order; without a usable one the order
/// is the usual one of Windows for so many channels.
///
/// 每个声道分到左右各多少：前置左右原样，中置与环绕低 3 dB，低音声道不要。`audio_rechannel` 会使整
/// 体小 7 到 12 dB。`mask` 每个声道一位，按声道顺序；没有可用的 mask 时，按 Windows 对该声道数的常
/// 用顺序。
fn gains(channels: u16, mask: u32) -> Vec<(f32, f32)> {
    const FRONT: u32 = 3;
    let mask = if mask.count_ones() == u32::from(channels) && mask & FRONT == FRONT {
        mask
    } else {
        match channels {
            // FL FR FC
            3 => 0x7,
            // FL FR BL BR
            4 => 0x33,
            // FL FR FC SL SR
            5 => 0x607,
            // FL FR FC LFE BL BR
            6 => 0x3f,
            // FL FR FC LFE BC SL SR
            7 => 0x70f,
            // FL FR FC LFE BL BR SL SR, and more that nobody knows
            _ => 0x63f,
        }
    };
    let speakers = (0..32).filter(|bit| mask & (1 << bit) != 0);
    let known = speakers.map(|bit| match bit {
        0 => (1., 0.),
        1 => (0., 1.),
        // FC, BC, and above the listener TC, TFC, TBC
        2 | 8 | 11 | 13 | 16 => (LESS, LESS),
        // BL, FLC, SL, TFL, TBL
        4 | 6 | 9 | 12 | 15 => (LESS, 0.),
        // BR, FRC, SR, TFR, TBR
        5 | 7 | 10 | 14 | 17 => (0., LESS),
        // LFE, and what is not defined
        _ => (0., 0.),
    });
    known
        .chain(std::iter::repeat((0., 0.)))
        .take(channels.into())
        .collect()
}

fn stereo(x: &[f32], gains: &[(f32, f32)]) -> (f32, f32) {
    x.iter().zip(gains).fold((0., 0.), |(l, r), (x, gain)| {
        let x = x.clamp(-PEAK, PEAK);
        (l + x * gain.0, r + x * gain.1)
    })
}

/// Keeps a mix below full scale. Down at once; up only after `HOLD`, and slowly, so that the level
/// does not go up and down with the sound.
///
/// 让混音保持在满幅以下。立即压低；只在 `HOLD` 之后才慢慢回升，免得音量随声音起伏。
struct Limiter {
    gain: f32,
    hold: u32,
    rate: u32,
}

impl Limiter {
    const HOLD_MS: u32 = 500;
    /// Back from half to full level in this time.
    const UP_S: f32 = 4.;

    fn new(rate: u32) -> Self {
        Self {
            gain: 1.,
            hold: 0,
            rate,
        }
    }

    fn next(&mut self, (left, right): (f32, f32)) -> [f32; 2] {
        // A wild sample must not silence what follows; `clamp` below deals with the rest of it.
        // 一个离谱的采样不能让后面的声音都变小；超出的部分由下面的 `clamp` 处理。
        let peak = left.abs().max(right.abs()).min(PEAK);
        if peak * self.gain > 1. {
            self.gain = 1. / peak;
            self.hold = self.rate / 1000 * Self::HOLD_MS;
        } else if self.hold > 0 {
            // A peak nearly as high as the last one keeps the level where it is.
            if peak * self.gain > 0.9 {
                self.hold = self.rate / 1000 * Self::HOLD_MS;
            } else {
                self.hold -= 1;
            }
        } else if self.gain < 1. {
            self.gain = (self.gain + 0.5 / (Self::UP_S * self.rate as f32)).min(1.);
        }
        // The rounding of 1 / peak must not go over.
        [left, right].map(|x| (x * self.gain).clamp(-1., 1.))
    }
}

/// Makes blocks of exactly 10 ms for the encoder, which refuses others, from what a device gives.
///
/// The channels come first: `audio_resample` knows one and two of them only.
/// 把设备给的数据切成编码器要求的正好 10 毫秒一块（其他长度它拒收）。先转声道：`audio_resample` 只
/// 认一和二声道。
pub struct Blocks {
    device_rate: u32,
    rate: u32,
    device_channels: u16,
    channels: u16,
    /// Samples converted at once.
    take: usize,
    /// For the system sound of more than two channels.
    mix: Option<(Vec<(f32, f32)>, Limiter)>,
    input: Vec<f32>,
    output: Vec<f32>,
}

impl Blocks {
    /// `system`: for what the computer plays, not for a microphone, its `MixFormat::mask`.
    /// `system`：录制电脑播放的声音（不是麦克风）时，为其 `MixFormat::mask`。
    pub fn new(
        device_rate: u32,
        rate: u32,
        device_channels: u16,
        channels: u16,
        system: Option<u32>,
    ) -> Self {
        let mix = system.filter(|_| device_channels > 2 && channels == 2);
        Self {
            device_rate,
            rate,
            device_channels,
            channels,
            take: frames_at_once(device_rate, rate) * device_channels as usize,
            mix: mix.map(|mask| (gains(device_channels, mask), Limiter::new(device_rate))),
            input: Default::default(),
            output: Default::default(),
        }
    }

    pub fn push(&mut self, data: impl IntoIterator<Item = f32>, mut block: impl FnMut(&[f32])) {
        // Anything else would reach the encoder and stay in the limiter.
        // 非有限值会进到编码器，并一直留在限幅器里。
        let data = data.into_iter();
        self.input
            .extend(data.map(|x| if x.is_finite() { x } else { 0. }));
        let whole = self.input.len() / self.take * self.take;
        let rest = self.input.split_off(whole);
        for data in std::mem::replace(&mut self.input, rest).chunks_exact(self.take) {
            let data = self.convert(data);
            self.output.extend(data);
        }
        let size = (self.rate / 100) as usize * self.channels as usize;
        let whole = self.output.len() / size * size;
        self.output[..whole].chunks_exact(size).for_each(&mut block);
        self.output.drain(..whole);
    }

    fn convert(&mut self, data: &[f32]) -> Vec<f32> {
        let data = match &mut self.mix {
            Some((gains, limiter)) => data
                .chunks_exact(self.device_channels as usize)
                .flat_map(|x| limiter.next(stereo(x, gains)))
                .collect(),
            None => crate::common::audio_rechannel(
                data.to_vec(),
                self.device_rate,
                self.device_rate,
                self.device_channels,
                self.channels,
            ),
        };
        if self.device_rate == self.rate {
            return data;
        }
        crate::common::audio_resample(&data, self.device_rate, self.rate, self.channels)
    }
}

/// About 10 ms, but so many that a whole number comes out: `audio_resample` drops the fraction,
/// which would make the sound shorter than it was.
///
/// 约 10 毫秒，但取能整除的帧数：`audio_resample` 会丢掉小数部分，使声音比原来短。
fn frames_at_once(device_rate: u32, rate: u32) -> usize {
    let about = (device_rate / 100).max(1);
    let (mut a, mut b) = (device_rate, rate);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    let unit = device_rate / a.max(1);
    let exact = about.div_ceil(unit.max(1)) * unit;
    // A strange rate: rather a little short than late.
    // 少见的采样率：宁可短一点，也不要延迟。
    (if exact <= device_rate / 20 {
        exact
    } else {
        about
    }) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const S: Duration = Duration::from_secs(1);

    #[test]
    fn qrd_sound_is_retried_quickly_then_slowly() {
        let t0 = Instant::now();
        let mut r = Retry::default();
        assert!(r.due(t0));
        assert!(!r.failed(t0));
        assert!(!r.due(t0 + Duration::from_secs(1)));
        assert!(r.due(t0 + QUICK));
        assert!(!r.failed(t0 + QUICK));
        assert!(r.failed(t0 + 2 * QUICK));
        assert!(!r.due(t0 + 3 * QUICK));
        assert!(r.due(t0 + 2 * QUICK + SLOW));
    }

    /// Rounds of `run`, 33 ms apart, against a system that ends every sound after `lasts`.
    fn starts_in_a_minute(lasts: Duration, by_hand: bool) -> u32 {
        let t0 = Instant::now();
        let mut r = Retry::default();
        let (mut starts, mut running) = (0, None);
        for ms in (0..60_000).step_by(33) {
            let now = t0 + Duration::from_millis(ms);
            if let Some(since) = running {
                if now - since >= lasts {
                    if by_hand {
                        r.stopped_by_hand([1].into());
                    } else {
                        r.ended(now);
                    }
                    running = None;
                } else {
                    r.runs(now);
                }
            }
            if running.is_none() && r.due(now) {
                r.started(now);
                running = Some(now);
                starts += 1;
            }
        }
        starts
    }

    #[test]
    fn qrd_sound_that_ends_at_once_is_not_started_all_the_time() {
        let n = starts_in_a_minute(Duration::from_millis(10), false);
        assert!((3..=5).contains(&n), "{n}");
        // One end after a good while is made up for soon.
        let n = starts_in_a_minute(Duration::from_secs(40), false);
        assert_eq!(n, 2);
    }

    #[test]
    fn qrd_sound_stopped_by_hand_stays_off() {
        for lasts in [Duration::from_millis(10), Duration::from_secs(20)] {
            assert_eq!(starts_in_a_minute(lasts, true), 1);
        }
        let mut r = Retry::default();
        r.stopped_by_hand([1].into());
        assert!(r.restarted().is_off());
        assert!(!Retry::default().restarted().is_off());
    }

    #[test]
    fn qrd_who_connects_after_a_stop_hears_the_sound() {
        let mut r = Retry::default();
        r.stopped_by_hand([1, 2].into());
        r.listeners(&[1, 2, 3].into());
        r.listeners(&[2, 3].into());
        assert!(r.is_off() && !r.due(Instant::now()));
        r.listeners(&[3].into());
        assert!(!r.is_off() && r.due(Instant::now()));
    }

    #[test]
    fn qrd_sound_signals_only_note() {
        let s = Signals::default();
        s.recorded(&[]);
        s.recorded(&[0., -0.]);
        assert_eq!((s.calls(), s.heard()), (2, 0));
        s.recorded(&[0., 1e-6]);
        assert_eq!((s.calls(), s.heard()), (3, 1));
        s.failed(&"a hiccup", false);
        assert!(!s.ended());
        s.failed(&"the end", true);
        assert!(s.ended());
    }

    /// A Windows computer: what it plays, what its meters show and what is recorded.
    struct Pc {
        t0: Instant,
        ms: u32,
        id: Option<&'static str>,
        answers: bool,
        rate: u32,
        has_meter: bool,
        /// Meters taken before this moment answer 0 for ever.
        set_up: u32,
        meter_of: Option<u32>,
        plays: bool,
        muted: bool,
        looks: u32,
    }

    impl Pc {
        fn new() -> Self {
            Self {
                t0: Instant::now(),
                ms: 0,
                id: Some("a"),
                answers: true,
                rate: 48000,
                has_meter: true,
                set_up: 0,
                meter_of: None,
                plays: false,
                muted: false,
                looks: 0,
            }
        }

        fn now(&self) -> Instant {
            self.t0 + self.ms * MS
        }
    }

    impl System for Pc {
        fn look(&mut self) -> ResultType<Option<Seen>> {
            self.looks += 1;
            self.meter_of = None;
            if !self.answers {
                hbb_common::bail!("no answer");
            }
            self.meter_of = (self.has_meter && self.id.is_some()).then_some(self.ms);
            Ok(self.id.map(|id| Seen {
                id: id.to_owned(),
                format: Some(MixFormat {
                    rate: self.rate,
                    channels: 2,
                    bits: 32,
                    mask: 3,
                }),
            }))
        }

        fn level(&mut self) -> (Option<f32>, bool) {
            let level = self.meter_of.map(|t| {
                if self.plays && t >= self.set_up {
                    0.3
                } else {
                    0.
                }
            });
            (level, self.muted)
        }
    }

    /// What `win_system` does with a `Recorder`, without devices.
    struct Host {
        pc: Pc,
        recorder: Recorder,
        stream: Option<Signals>,
        /// Streams start and record.
        starts: bool,
        records: bool,
        stops: Vec<(u32, Why)>,
        tries: u32,
        told: Vec<u32>,
    }

    impl Host {
        fn new() -> Self {
            Self {
                pc: Pc::new(),
                recorder: Default::default(),
                stream: None,
                starts: true,
                records: true,
                stops: vec![],
                tries: 0,
                told: vec![],
            }
        }

        fn run(&mut self, secs: u32) {
            self.run_with(secs, |_| {});
        }

        fn run_with(&mut self, secs: u32, mut each: impl FnMut(&mut Self)) {
            let end = self.pc.ms + secs * 1000;
            while self.pc.ms < end {
                self.pc.ms += 33;
                each(self);
                if let Some(s) = &self.stream {
                    if self.pc.plays && self.records {
                        s.recorded(&[0.1]);
                    }
                }
                let now = self.pc.now();
                let check = self.recorder.check(now, self.stream.as_ref(), &mut self.pc);
                if let Some(why) = check.stop {
                    self.stream = None;
                    self.stops.push((self.pc.ms / 1000, why));
                }
                let mut tell = check.tell;
                if self.stream.is_none() && self.recorder.may_start(now) {
                    self.tries += 1;
                    let seen = self.pc.look().ok().flatten();
                    match seen.filter(|_| self.starts) {
                        Some(seen) => {
                            self.recorder.started(now, seen);
                            self.stream = Some(Default::default());
                        }
                        None => tell |= self.recorder.failed(now),
                    }
                }
                if tell {
                    self.told.push(self.pc.ms / 1000);
                }
            }
        }

        fn whys(&self) -> Vec<Why> {
            self.stops.iter().map(|x| x.1).collect()
        }

        fn gaps(&self) -> Vec<u32> {
            self.stops.windows(2).map(|w| w[1].0 - w[0].0).collect()
        }
    }

    fn near(got: &[u32], expected: &[u32]) -> bool {
        got.len() >= expected.len()
            && got
                .iter()
                .zip(expected)
                .all(|(got, expected)| (*expected..=expected + 3).contains(got))
    }

    #[test]
    fn qrd_silence_is_no_fault() {
        let mut h = Host::new();
        h.run(3600);
        // Played and recorded, with pauses.
        h.run_with(600, |h| h.pc.plays = h.pc.ms / 5000 % 2 == 0);
        // Short sounds far apart do not add up, even if none is recorded.
        h.records = false;
        h.run_with(600, |h| h.pc.plays = h.pc.ms % 20_000 < 1500);
        assert!(h.stops.is_empty() && h.told.is_empty(), "{:?}", h.stops);
        assert_eq!(h.tries, 1);
    }

    #[test]
    fn qrd_a_deaf_recording_is_built_again() {
        let mut h = Host::new();
        h.run(600);
        h.records = false;
        // Speech, with short pauses.
        h.run_with(5, |h| {
            h.pc.plays = h.pc.ms % 1000 < 600;
            h.records = !h.stops.is_empty();
        });
        h.run(100);
        assert_eq!(h.whys(), [Why::Deaf]);
        assert!((603..=604).contains(&h.stops[0].0), "{:?}", h.stops);
    }

    #[test]
    fn qrd_a_recording_set_up_again_by_windows_is_noticed() {
        // The same id and no error, and the old meter and the old stream are silent for ever.
        let mut h = Host::new();
        h.run(31);
        h.pc.set_up = h.pc.ms;
        h.pc.plays = true;
        h.records = false;
        h.run_with(10, |h| h.records = !h.stops.is_empty());
        assert_eq!(h.whys(), [Why::Deaf]);
        assert!(h.stops[0].0 <= 31 + 6, "{:?}", h.stops);
        // Another mix format tells it without any sound.
        h.pc.plays = false;
        h.pc.rate = 44100;
        h.run(100);
        assert_eq!(h.whys(), [Why::Deaf, Why::OtherFormat]);
        assert!(h.told.is_empty());
    }

    #[test]
    fn qrd_rebuilds_in_vain_become_rare_and_quiet() {
        let mut h = Host::new();
        h.pc.plays = true;
        h.records = false;
        h.run(3600);
        assert!(
            near(&h.gaps(), &[10, 20, 40, 80, 160, 300, 300]),
            "{h:?}",
            h = h.stops
        );
        assert!(h.whys().iter().all(|w| *w == Why::Deaf));
        // Protected content is no reason to look for a broken device.
        assert!(h.told.is_empty());
    }

    #[test]
    fn qrd_a_muted_output_is_rebuilt_once_in_a_while() {
        let mut h = Host::new();
        h.pc.plays = true;
        h.pc.muted = true;
        h.records = false;
        h.run(1300);
        assert!(near(&h.gaps(), &[300, 300, 300, 300]), "{:?}", h.stops);
        assert!(h.stops.len() <= 5);
        // Once it is not muted any more, the next one is soon.
        h.run_with(120, |h| h.pc.muted = false);
        assert!(h.stops.len() >= 7, "{:?}", h.stops);
    }

    #[test]
    fn qrd_every_rebuild_is_given_ten_seconds() {
        // Each stream records for a moment and is deaf again.
        let mut h = Host::new();
        h.pc.plays = true;
        h.run_with(120, |h| {
            let heard = h.stream.as_ref().map_or(0, |s| s.heard());
            h.records = heard < 10;
        });
        assert!(h.stops.len() >= 8, "{:?}", h.stops);
        assert!(h.gaps().iter().all(|gap| *gap >= 9), "{:?}", h.stops);
    }

    #[test]
    fn qrd_a_gap_in_looking_is_no_sound() {
        let mut r = Recorder::default();
        let mut pc = Pc::new();
        let seen = pc.look().unwrap().unwrap();
        r.started(pc.now(), seen);
        let t = pc.now();
        assert_eq!(r.sample(t + S, 0, Some(0.3), false), None);
        // The thread was busy, or the computer slept. Another sound begins.
        assert_eq!(r.sample(t + 60 * S, 0, Some(0.3), false), None);
        for i in 1..15 {
            assert_eq!(r.sample(t + 60 * S + i * SAMPLE, 0, Some(0.3), false), None);
        }
        let deaf = r.sample(t + 63 * S, 0, Some(0.3), false);
        assert_eq!(deaf, Some(Why::Deaf));
    }

    #[test]
    fn qrd_without_a_meter_the_recording_is_built_again_now_and_then() {
        // Never one: maybe a silent computer, maybe a dead recording.
        let mut h = Host::new();
        h.pc.has_meter = false;
        h.run(1300);
        assert!(h.whys().iter().all(|w| *w == Why::Lost));
        assert!((10..=11).contains(&h.stops[0].0), "{:?}", h.stops);
        assert!(
            near(&h.gaps(), &[10, 20, 40, 80, 160, 300]),
            "{:?}",
            h.stops
        );
        assert!(h.told.is_empty());
        // While something is recorded, nobody needs a meter.
        let mut h = Host::new();
        h.pc.has_meter = false;
        h.pc.plays = true;
        h.run(600);
        assert!(h.stops.is_empty(), "{:?}", h.stops);
        // One that stops to answer says more.
        let mut h = Host::new();
        h.run(100);
        h.run_with(10, |h| h.pc.has_meter = !h.stops.is_empty());
        assert_eq!(h.whys(), [Why::Lost]);
        assert!(h.stops[0].0 <= 106, "{:?}", h.stops);
    }

    #[test]
    fn qrd_sound_follows_the_default_output() {
        let mut h = Host::new();
        h.pc.plays = true;
        h.run(60);
        // The stream of the headphones ends first, then the default changes.
        h.stream.as_ref().unwrap().failed(&"gone", true);
        h.run(1);
        assert!(h.stream.is_none());
        h.pc.id = Some("b");
        h.run(3);
        assert_eq!(h.whys(), [Why::Ended]);
        assert!(h.stream.is_some());
        h.pc.id = Some("a");
        h.run(3);
        assert_eq!(h.whys(), [Why::Ended, Why::OtherDevice]);
        assert!(h.stream.is_some() && h.told.is_empty());
        // Failures of one device do not keep the next one waiting.
        h.starts = false;
        h.pc.id = Some("c");
        h.run(100);
        h.starts = true;
        h.pc.id = Some("d");
        h.run(3);
        assert!(h.stream.is_some());
    }

    #[test]
    fn qrd_a_computer_without_an_output_waits_quietly() {
        let mut h = Host::new();
        h.pc.id = None;
        h.run(600);
        assert_eq!((h.tries, h.told.len(), h.stops.len()), (0, 0, 0));
        h.pc.id = Some("a");
        h.run(3);
        assert!(h.stream.is_some());
    }

    #[test]
    fn qrd_viewers_are_told_after_half_a_minute() {
        // The sound of a computer that has just started comes some seconds later.
        let mut h = Host::new();
        h.starts = false;
        h.run(15);
        h.starts = true;
        h.run(20);
        assert!(h.stream.is_some() && h.told.is_empty());
        // It never comes. Tried often at first, and then twice a minute.
        let mut h = Host::new();
        h.starts = false;
        h.run(300);
        assert!((30..=40).contains(&h.told[0]), "{:?}", h.told);
        assert!((15..=18).contains(&h.tries), "{}", h.tries);
        // Each stream ends at once.
        let mut h = Host::new();
        h.run_with(300, |h| {
            if let Some(s) = &h.stream {
                s.failed(&"gone", true);
            }
        });
        assert!((30..=40).contains(&h.told[0]) && h.tries <= 18);
        // Windows does not even name an output.
        let mut h = Host::new();
        h.pc.answers = false;
        h.run(29);
        assert!(h.told.is_empty());
        h.run(5);
        assert!(!h.told.is_empty());
    }

    #[test]
    fn qrd_a_format_is_sent_to_all_only_if_it_changed() {
        let mut sent = Sent::default();
        assert_eq!(sent.get(), None);
        assert!(sent.is_new(48000) && !sent.is_new(48000));
        assert!(sent.is_new(24000) && !sent.is_new(24000));
        assert!(sent.is_new(48000));
        assert_eq!(sent.get(), Some(&48000));
    }

    /// What `AudioHandler` does with a `Player`, on an output that asks for sound after `first` ms.
    struct Viewer {
        t0: Instant,
        ms: u32,
        player: Player<&'static str>,
        stream: Signals,
        began: u32,
        first: u32,
        /// The output asks for sound.
        calls: bool,
        output: Option<&'static str>,
        starts: Vec<u32>,
        forgot: u32,
    }

    impl Viewer {
        fn new(first: u32) -> Self {
            let mut v = Self {
                t0: Instant::now(),
                ms: 0,
                player: Default::default(),
                stream: Default::default(),
                began: 0,
                first,
                calls: true,
                output: Some("a"),
                starts: vec![],
                forgot: 0,
            };
            v.start();
            v
        }

        fn start(&mut self) {
            self.starts.push(self.ms / 1000);
            self.began = self.ms;
            self.stream = Default::default();
            let now = self.t0 + self.ms * MS;
            match self.output {
                Some(output) => self.player.started(now, output),
                None => self.player.failed(now),
            }
        }

        fn run(&mut self, secs: u32) {
            for _ in 0..secs * 2 {
                self.ms += 500;
                if self.calls && self.ms - self.began >= self.first {
                    self.stream.called();
                }
                let now = self.t0 + self.ms * MS;
                let output = self.output;
                let act = self.player.check(now, &self.stream, true, || output);
                self.forgot += u32::from(act.forget);
                if act.start {
                    self.start();
                }
            }
        }
    }

    #[test]
    fn qrd_an_output_may_take_its_time_to_begin() {
        for first in [100, 3000, 5000, 14_000] {
            let mut v = Viewer::new(first);
            v.run(600);
            assert_eq!(v.starts, [0], "{first}");
            assert!(v.player.plays() && v.stream.calls() > 1000);
        }
        // It took so long that it was given up; just before the next start it begins after all.
        let mut v = Viewer::new(16_000);
        v.run(600);
        assert_eq!((v.starts.len(), v.forgot), (1, 1));
        assert!(v.player.plays());
        // Slower than the first allowance: the next ones are longer.
        for first in [20_000, 50_000] {
            let mut v = Viewer::new(first);
            v.run(600);
            assert!(v.player.plays() && v.starts.len() <= 3, "{:?}", v.starts);
        }
        // Never: tried again, but less and less often.
        let mut v = Viewer::new(u32::MAX);
        v.run(3600);
        assert!((8..=20).contains(&v.starts.len()), "{:?}", v.starts);
    }

    #[test]
    fn qrd_an_output_that_stops_asking_is_started_again() {
        let mut v = Viewer::new(100);
        v.run(100);
        v.calls = false;
        v.run(4);
        assert!(!v.player.plays());
        assert_eq!(v.forgot, 1);
        // It goes on before the next start is due.
        v.calls = true;
        v.run(100);
        assert!(v.player.plays());
        assert_eq!(v.starts, [0]);
        v.calls = false;
        v.run(6);
        v.calls = true;
        v.run(100);
        assert_eq!(v.starts.len(), 2);
        // The computer slept: nobody asked, and nobody looked.
        v.ms += 600_000;
        v.calls = false;
        v.run(2);
        v.calls = true;
        v.run(100);
        assert_eq!(v.starts.len(), 2);
    }

    #[test]
    fn qrd_one_wrong_answer_does_not_stop_the_playback() {
        let mut v = Viewer::new(100);
        v.run(9);
        for _ in 0..5 {
            // Exactly one look falls into these two seconds.
            v.output = None;
            v.run(2);
            v.output = Some("a");
            v.run(4);
            assert!(v.player.plays());
        }
        assert_eq!((v.starts.len(), v.forgot), (1, 0));
        // The second time in a row it is true.
        v.output = None;
        v.run(5);
        assert!(!v.player.plays());
        v.run(100);
        assert_eq!(v.starts.len(), 1);
        v.output = Some("a");
        v.run(3);
        assert!(v.player.plays() && v.starts.len() == 2);
        // Another output is followed at once.
        v.output = Some("b");
        v.run(3);
        assert!(v.player.plays() && v.starts.len() == 3);
    }

    /// `ms` of a tone of `hz` on the channels in `on`.
    fn tone(rate: u32, channels: u16, on: &[u16], hz: f32, loud: f32, ms: u32) -> Vec<f32> {
        let mut out = vec![];
        for i in 0..(rate as u64 * ms as u64 / 1000) as u32 {
            let turns = f64::from(i) * f64::from(hz) / f64::from(rate);
            let x = loud * (turns.fract() * std::f64::consts::TAU).cos() as f32;
            out.extend((0..channels).map(|c| if on.contains(&c) { x } else { 0. }));
        }
        out
    }

    /// All that comes out, checked to come in blocks of 10 ms.
    fn converted(mut b: Blocks, data: Vec<f32>) -> Vec<f32> {
        let size = (b.rate / 100) as usize * b.channels as usize;
        let mut out = vec![];
        // As a device gives it, not in blocks of ours.
        for part in data.chunks(1111) {
            b.push(part.iter().copied(), |block| {
                assert_eq!(block.len(), size);
                out.extend_from_slice(block);
            });
        }
        out
    }

    fn side(x: &[f32], channels: usize, c: usize) -> Vec<f32> {
        x.iter().skip(c).step_by(channels).copied().collect()
    }

    fn peak(x: &[f32]) -> f32 {
        x.iter().fold(0f32, |m, x| m.max(x.abs()))
    }

    /// The device rates, and those `play` chooses for the encoder.
    const RATES: [(u32, u32); 8] = [
        (11025, 8000),
        (22050, 16000),
        (32000, 24000),
        (44100, 24000),
        (48000, 48000),
        (88200, 48000),
        (96000, 48000),
        (192000, 48000),
    ];

    #[test]
    fn qrd_sound_of_every_layout_reaches_the_encoder() {
        for system in [false, true] {
            for channels in [1u16, 2, 4, 6, 8] {
                for (device_rate, rate) in RATES {
                    let sides = channels.min(2);
                    for on in 0..sides {
                        let what = format!("{on} of {channels} at {device_rate}, {system}");
                        let hz = [400., 1000.][on as usize];
                        let data = tone(device_rate, channels, &[on], hz, 0.5, 1000);
                        let b =
                            Blocks::new(device_rate, rate, channels, sides, system.then_some(0));
                        let out = converted(b, data);
                        // Nothing gets lost: only what does not fill a block yet.
                        let lacks = (rate * u32::from(sides)) as usize - out.len();
                        assert!(lacks <= (rate / 20 * u32::from(sides)) as usize, "{what}");
                        let heard = side(&out, sides.into(), on.into());
                        // The pitch, and the side it comes from.
                        let ups = heard.windows(2).filter(|w| w[0] < 0. && w[1] >= 0.);
                        let secs = heard.len() as f32 / rate as f32;
                        assert!((ups.count() as f32 - hz * secs).abs() <= 1., "{what}");
                        assert!((0.1..=0.501).contains(&peak(&heard)), "{what}");
                        if sides == 2 {
                            let other = side(&out, 2, (1 - on).into());
                            assert!(peak(&other) < 0.7 * peak(&heard), "{what}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn qrd_blocks_join_without_a_step() {
        for (device_rate, rate) in RATES {
            let data = tone(device_rate, 2, &[0, 1], 200., 0.5, 2000);
            let out = converted(Blocks::new(device_rate, rate, 2, 2, Some(0)), data);
            let out = side(&out, 2, 0);
            for (i, x) in out.iter().enumerate() {
                let turns = i as f64 * 200. / f64::from(rate);
                let ideal = 0.5 * (turns.fract() * std::f64::consts::TAU).cos() as f32;
                assert!(
                    (x - ideal).abs() < 0.002,
                    "{device_rate} at {i}: {x} {ideal}"
                );
            }
        }
    }

    #[test]
    fn qrd_the_mix_has_the_right_level() {
        let mix = |channels, on: &[u16], loud| {
            let data = tone(48000, channels, on, 500., loud, 1000);
            let out = converted(Blocks::new(48000, 48000, channels, 2, Some(0)), data);
            (peak(&side(&out, 2, 0)), peak(&side(&out, 2, 1)))
        };
        let same = |a: (f32, f32), b: (f32, f32)| {
            assert!(
                (a.0 - b.0).abs() < 1e-3 && (a.1 - b.1).abs() < 1e-3,
                "{a:?} {b:?}"
            )
        };
        for n in 2..=10 {
            // Stereo comes out as it is, even at full level.
            same(mix(n, &[0, 1], 1.), (1., 1.));
            same(mix(n, &[0], 0.5), (0.5, 0.));
            same(mix(n, &[1], 0.5), (0., 0.5));
            // Everything at once does not go over.
            let all: Vec<u16> = (0..n).collect();
            let (left, right) = mix(n, &all, 1.);
            assert!(left <= 1. && right <= 1. && left > 0.99, "{n}");
        }
        let low = 0.5 * LESS;
        same(mix(4, &[2], 0.5), (low, 0.));
        same(mix(4, &[3], 0.5), (0., low));
        for n in [6, 8] {
            same(mix(n, &[2], 0.5), (low, low));
            same(mix(n, &[3], 0.5), (0., 0.));
            same(mix(n, &[4], 0.5), (low, 0.));
            same(mix(n, &[5], 0.5), (0., low));
        }
        same(mix(8, &[6], 0.5), (low, 0.));
        same(mix(8, &[7], 0.5), (0., low));
    }

    #[test]
    fn qrd_the_limiter_does_not_pump() {
        let mut l = Limiter::new(48000);
        let mut gains = vec![];
        // Loud notes four times a second.
        for i in 0..48000 * 5 {
            let loud = if i / 6000 % 2 == 0 { 1.7 } else { 0.2 };
            let x = loud * (i as f32 * 0.05).sin();
            l.next((x, x));
            gains.push(l.gain);
        }
        let later = &gains[48000..];
        let low = later.iter().fold(1f32, |m, x| m.min(*x));
        let high = later.iter().fold(0f32, |m, x| m.max(*x));
        assert!(high - low < 0.01, "{low} {high}");
        // Then it comes back.
        for _ in 0..48000 * 6 {
            l.next((0.2, 0.2));
        }
        assert_eq!(l.gain, 1.);
    }

    #[test]
    fn qrd_a_recovered_output_starts_with_a_clean_record() {
        let mut v = Viewer::new(100);
        v.run(100);
        for _ in 0..10 {
            v.calls = false;
            while v.player.plays() {
                v.run(1);
            }
            v.calls = true;
            v.run(100);
        }
        assert_eq!(v.starts, [0]);
        // A real error now is the first one.
        let before = v.ms / 1000;
        v.stream.failed(&"gone", true);
        v.run(4);
        assert!(v.player.plays() && v.starts.len() == 2);
        assert!(v.starts[1] <= before + 3, "{:?}", v.starts);
    }

    #[test]
    fn qrd_wild_samples_do_no_harm() {
        for (channels, system) in [
            (2, None),
            (2, Some(0)),
            (4, None),
            (4, Some(0)),
            (8, Some(0)),
        ] {
            let mut data = tone(48000, channels, &[0, 1], 500., 0.5, 1000);
            let at = 100 * channels as usize;
            for (i, x) in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, f32::NAN]
                .into_iter()
                .enumerate()
            {
                data[at + i] = x;
            }
            let clean = converted(
                Blocks::new(48000, 48000, channels, 2, system),
                tone(48000, channels, &[0, 1], 500., 0.5, 1000),
            );
            let out = converted(Blocks::new(48000, 48000, channels, 2, system), data);
            assert!(out.iter().all(|x| x.is_finite()));
            // What comes later is as loud as ever.
            for (a, b) in out.iter().zip(&clean).skip(400) {
                assert!((a - b).abs() < 1e-3, "{channels} {system:?}");
            }
        }
        // Finite but absurd: heard as a click, not as silence after it.
        let mut data = tone(48000, 4, &[0, 1], 500., 0.5, 1000);
        data[400] = f32::MAX;
        data[402] = f32::MIN;
        let out = converted(Blocks::new(48000, 48000, 4, 2, Some(0)), data);
        assert!(out.iter().all(|x| x.abs() <= 1.));
        assert!(peak(&out[1000..3000]) > 0.12);
        let mut l = Limiter::new(48000);
        assert_eq!(l.next((1e30, 0.)), [1., 0.]);
        assert_eq!(l.gain, 1. / PEAK);
    }

    #[test]
    fn qrd_a_format_that_goes_to_and_fro_is_followed_rarely() {
        for starts in [true, false] {
            let mut h = Host::new();
            h.run(60);
            h.starts = starts;
            if !starts {
                h.stream.as_ref().unwrap().failed(&"gone", true);
            }
            let (mut looks, tries) = (h.pc.looks, h.tries);
            h.run_with(3600, |h| {
                if h.pc.looks != looks {
                    looks = h.pc.looks;
                    h.pc.rate = 92100 - h.pc.rate;
                }
            });
            assert!(h.stops.len() <= 25, "{:?}", h.stops);
            // It does not make failures look new either.
            assert!(h.tries - tries <= 140, "{}", h.tries);
            assert_eq!(h.told.is_empty(), starts);
        }
        // One that stays is followed in the end, and a single change at once.
        let mut h = Host::new();
        for i in 0..5 {
            h.run(3);
            h.pc.rate = 44100 + i;
        }
        h.run(60);
        assert_eq!(h.recorder.format.unwrap().rate, 44104);
        h.run(1200);
        h.pc.rate = 48000;
        h.run(3);
        assert_eq!(h.recorder.format.unwrap().rate, 48000);
    }

    #[test]
    fn qrd_short_sounds_without_a_meter_do_not_rebuild_all_the_time() {
        let mut h = Host::new();
        h.pc.has_meter = false;
        h.run_with(3600, |h| h.pc.plays = h.pc.ms % 15_000 < 1000);
        assert!((5..=30).contains(&h.stops.len()), "{:?}", h.stops);
        // After long sound that was recorded it is quick again.
        h.pc.plays = true;
        h.run(3600);
        let before = h.stops.len();
        h.pc.plays = false;
        h.run(33);
        assert_eq!(h.stops.len(), before + 2, "{:?}", h.stops);
    }

    #[test]
    fn qrd_the_channel_mask_decides_before_the_count() {
        let mix = |mask, on: u16| {
            let mask: u32 = mask;
            let n = mask.count_ones() as u16;
            let data = tone(48000, n, &[on], 500., 0.5, 1000);
            let out = converted(Blocks::new(48000, 48000, n, 2, Some(mask)), data);
            let level = |c| (peak(&side(&out, 2, c)) * 1000.).round() as i32;
            (level(0), level(1))
        };
        let (full, low) = (500, (500. * LESS).round() as i32);
        // 3.1: FL FR FC LFE
        assert_eq!(
            [0, 1, 2, 3].map(|on| mix(0xf, on)),
            [(full, 0), (0, full), (low, low), (0, 0)]
        );
        // Quad, and the one with side speakers
        for mask in [0x33, 0x603] {
            assert_eq!([2, 3].map(|on| mix(mask, on)), [(low, 0), (0, low)]);
        }
        // 2.1, and 5.1 with side speakers
        assert_eq!(mix(0xb, 2), (0, 0));
        assert_eq!(
            [3, 4, 5].map(|on| mix(0x60f, on)),
            [(0, 0), (low, 0), (0, low)]
        );
        // None, one for another number of channels, and one without a front pair
        for mask in [0, 0x3f, 0x3c] {
            assert_eq!(gains(4, mask), gains(4, 0x33), "{mask}");
        }
    }
}
