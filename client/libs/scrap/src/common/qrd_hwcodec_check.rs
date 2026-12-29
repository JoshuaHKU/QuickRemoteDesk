//! QRDesk (doc 89h §4b, §6): when the check of the hardware codecs runs, what a run covers and how it
//! ended. The check itself is in `hwcodec.rs`. It runs in a process of its own, because a graphics
//! driver may crash or never return; that used to be tried once per start of the program, and one bad
//! item left the computer with software codecs and nothing in the log. No feature is needed here, so
//! that the tests always run.
//!
//! 硬件编解码检测：什么时候跑、这一次检测哪些内容、怎样结束。检测本身在 `hwcodec.rs`，放在单独的进程里，
//! 因为显卡驱动可能崩溃，也可能一直不返回。以前每次启动只试一次，有一项出问题就只能用软件编解码，日志里也
//! 看不出原因。本文件不依赖任何 feature，测试总会运行。

use hbb_common::log;
use std::{
    process::Child,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const CHECK_ARG: &str = "--check-hwcodec-config";
/// A run gets this long: it can be slow while Windows starts on a weak machine.
/// 一次检测的时限：性能差的机器在 Windows 启动时会很慢。
pub const CHECK_LIMIT: Duration = Duration::from_secs(30);
/// What `watch` can add to a run: it looks for the end every 200 ms, then waits up to 1 s for the
/// result. A process that cannot be ended may take longer; that has no limit.
/// `watch` 在一次检测之外最多再用多久：每 200 毫秒看一次是否结束，之后最多等 1 秒结果。结束不掉的进程可能更久，
/// 那没有上限。
pub const CHECK_AFTER: Duration = Duration::from_secs(2);
/// Between the end of a run and the next one.
/// 上一次结束到下一次开始的间隔。
pub const CHECK_GAP: Duration = Duration::from_secs(5);
/// Runs per start of the program: a driver that fails must not be tried without end.
/// 程序每次启动最多检测几次：驱动有问题时不能没完没了地试。
pub const CHECK_RUNS: usize = 4;
/// The exit code of a check process that finished but could not hand its result over.
/// 检测做完了、结果却交不出去时，检测进程的退出码。
pub const CHECK_NOT_SENT: i32 = 75;

/// How long all runs together can take.
/// 所有检测加起来最多用多久。
pub const fn longest_check_secs() -> u64 {
    CHECK_RUNS as u64 * (CHECK_LIMIT.as_secs() + CHECK_AFTER.as_secs())
        + (CHECK_RUNS as u64 - 1) * CHECK_GAP.as_secs()
}

/// What a run covers. After a run that crashed or hung, the next one leaves out more of the driver, so
/// that one bad item does not take the rest with it.
///
/// 一次检测的范围。上一次崩溃或卡住之后，下一次少碰一部分驱动，不让一项失败毁掉其余结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckScope {
    Full,
    /// No texture encoders. They are the only part that calls the encoders of the vendors' own
    /// libraries directly, and a driver may crash there (doc 95 §4). What is left are the encoders of
    /// FFmpeg that take a frame from memory, one for each format, the first that works: on Windows
    /// `h264_qsv` / `hevc_qsv` (Intel), `h264_nvenc` / `hevc_nvenc` (NVIDIA), `h264_amf` / `hevc_amf`
    /// (AMD). They cost more CPU than texture encoders. Without the `vram` feature (Linux, Mac) there
    /// are no texture encoders, and this is the same as `Full`: a second try.
    ///
    /// 不测纹理编码器。只有它们会直接调用显卡厂商自己库里的编码器，驱动可能在那里崩溃（文档 95 §4）。剩下的是
    /// FFmpeg 里从内存取画面的编码器，每种格式取第一个能用的：Windows 上是 `h264_qsv` / `hevc_qsv`（Intel）、
    /// `h264_nvenc` / `hevc_nvenc`（NVIDIA）、`h264_amf` / `hevc_amf`（AMD），比纹理编码器多用 CPU。没有
    /// `vram` 特性时（Linux、Mac）本来就没有纹理编码器，这一档与 `Full` 相同，等于再试一次。
    RamEncoders,
    /// No encoders.
    /// 不测编码器。
    Decoders,
    /// Only the FFmpeg decoders: nothing of the vendors' own libraries (AMF, MFX, NVENC) is loaded.
    /// 只测 FFmpeg 的解码器，不加载显卡厂商自己的库。
    RamDecoders,
}

impl CheckScope {
    /// The argument after `CHECK_ARG`.
    /// 跟在 `CHECK_ARG` 后面的参数。
    pub fn arg(self) -> Option<&'static str> {
        match self {
            Self::Full => None,
            Self::RamEncoders => Some("ram-encoders"),
            Self::Decoders => Some("decoders"),
            Self::RamDecoders => Some("ram-decoders"),
        }
    }

    pub fn from_arg(arg: Option<&str>) -> Self {
        [Self::RamEncoders, Self::Decoders, Self::RamDecoders]
            .iter()
            .copied()
            .find(|s| s.arg() == arg)
            .unwrap_or(Self::Full)
    }

    pub fn texture_encoders(self) -> bool {
        self == Self::Full
    }

    pub fn texture_decoders(self) -> bool {
        self != Self::RamDecoders
    }

    pub fn ram_encoders(self) -> bool {
        matches!(self, Self::Full | Self::RamEncoders)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckEnd {
    /// This process has the result.
    /// 本进程拿到了结果。
    Delivered,
    /// It ended normally, but the result did not come here: another process may have it.
    /// 正常结束，但结果没有到本进程，可能交给了别的进程。
    Elsewhere,
    NotSent,
    NotStarted,
    /// Crashed, or ended with an error.
    /// 崩溃了，或带错误码结束。
    Failed,
    TimedOut,
}

/// What to run next, or `None` when the result is there or nothing is left to try.
///
/// 下一次检测什么；已经有结果，或没有可试的了，返回 `None`。
pub fn next_scope(history: &[(CheckScope, CheckEnd)]) -> Option<CheckScope> {
    use CheckEnd::*;
    use CheckScope::*;
    if history.len() >= CHECK_RUNS {
        return None;
    }
    let Some(&(scope, end)) = history.last() else {
        return Some(Full);
    };
    match (scope, end) {
        (Full, Delivered) => None,
        // A part is there. If the full run was only too slow (Windows was starting), it can still
        // bring the rest; if it crashed, it would crash again.
        // 已经有了一部分。完整检测若只是太慢（系统正在启动），再跑一次还能补上其余的；若是崩溃，再跑也一样。
        (_, Delivered) => history.contains(&(Full, TimedOut)).then_some(Full),
        (_, Elsewhere | NotSent | NotStarted) => Some(scope),
        // That second full run failed, too. What the smaller one brought stays; it would only bring
        // the same again.
        // 补跑的完整检测也失败了。小范围那次的结果还在，再跑一遍只会得到同样的东西。
        (Full, Failed | TimedOut) if history.iter().any(|h| h.1 == Delivered) => None,
        (Full, Failed | TimedOut) => Some(RamEncoders),
        (RamEncoders, Failed | TimedOut) => Some(Decoders),
        (Decoders, Failed | TimedOut) => Some(RamDecoders),
        (RamDecoders, Failed | TimedOut) => None,
    }
}

/// The runs since the program started. At most one runs at a time, and the next waits
/// `CHECK_GAP` after the end of the last.
///
/// 程序启动以来的检测记录。同一时间最多一个在跑，下一个要在上一个结束 `CHECK_GAP` 之后。
pub struct CheckRuns {
    running: bool,
    ended: Option<Instant>,
    history: Vec<(CheckScope, CheckEnd)>,
}

impl CheckRuns {
    pub const fn new() -> Self {
        Self {
            running: false,
            ended: None,
            history: Vec::new(),
        }
    }

    /// `None`: one is running, the last one ended just now, or there is nothing left to try.
    /// Otherwise the caller must run it: nobody else can until `end`.
    ///
    /// 返回 `None` 表示正在检测、刚检测完或没有可试的了；否则由调用者去跑，在 `end` 之前别人不能再跑。
    fn begin(&mut self, now: Instant) -> Option<CheckScope> {
        if self.running
            || self
                .ended
                .map_or(false, |t| now.saturating_duration_since(t) < CHECK_GAP)
        {
            return None;
        }
        let scope = next_scope(&self.history)?;
        self.running = true;
        Some(scope)
    }

    /// The run that `begin` gave out has ended; others may begin again.
    ///
    /// `begin` 交出的那次检测结束了，别人又可以开始。
    fn end(&mut self, scope: CheckScope, end: CheckEnd, now: Instant) {
        self.running = false;
        self.ended = Some(now);
        self.history.push((scope, end));
    }
}

/// Runs the check until there is a result or nothing is left to try. Returns at once if it is
/// running already. `results`: how many results this process was given so far.
///
/// 一直检测到有结果，或没有可试的为止。已经在检测时立即返回。`results` 是本进程至今收到的结果个数。
pub fn check(
    runs: &Mutex<CheckRuns>,
    mut run: impl FnMut(CheckScope) -> CheckEnd,
    mut pause: impl FnMut(Duration),
    wanted: impl Fn() -> bool,
    results: impl Fn() -> usize,
) {
    loop {
        let Some(scope) = runs.lock().unwrap().begin(Instant::now()) else {
            return;
        };
        let before = results();
        let end = run(scope);
        let next = {
            let mut runs = runs.lock().unwrap();
            runs.end(scope, end, Instant::now());
            next_scope(&runs.history)
        };
        if next.is_none() && end != CheckEnd::Delivered {
            log::warn!("hwcodec check: given up until the next start");
        }
        // The process that has the result will say so; run again only if somebody asks here.
        // 结果可能在别的进程里；只有再有人来问时才重跑。
        if next.is_none() || end == CheckEnd::Elsewhere {
            return;
        }
        pause(CHECK_GAP);
        // The result came after all: a smaller run now would put less in its place.
        // 结果还是到了：这时再跑范围更小的检测，会用不完整的结果盖掉它。
        if end != CheckEnd::Delivered && results() != before {
            let mut runs = runs.lock().unwrap();
            if let Some(last) = runs.history.last_mut() {
                last.1 = CheckEnd::Delivered;
            }
            log::info!("hwcodec check ({scope:?}): the result came late");
            if next_scope(&runs.history).is_none() {
                return;
            }
        }
        if !wanted() {
            return;
        }
    }
}

/// A result that came wins over how the process ended: it may crash on the way out.
///
/// 结果到了就算交付，不管进程怎样结束：它可能在退出途中崩溃。
fn end_of(delivered: bool, timed_out: bool, code: Option<i32>) -> CheckEnd {
    match code {
        _ if delivered => CheckEnd::Delivered,
        _ if timed_out => CheckEnd::TimedOut,
        Some(0) => CheckEnd::Elsewhere,
        Some(CHECK_NOT_SENT) => CheckEnd::NotSent,
        _ => CheckEnd::Failed,
    }
}

/// Waits for the check process, ends it at `limit`, and logs how it ended.
///
/// 等检测进程结束，到时限就结束它，并把退出码、用时、是否超时写进日志。
pub fn watch(
    child: &mut Child,
    scope: CheckScope,
    limit: Duration,
    delivered: impl Fn() -> bool,
) -> CheckEnd {
    let start = Instant::now();
    let mut status = None;
    while status.is_none() && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(200));
        status = child.try_wait().ok().flatten();
    }
    let timed_out = status.is_none();
    if timed_out {
        log::warn!("hwcodec check ({scope:?}): not finished after {limit:?}, ending it");
        if let Err(e) = child.kill() {
            log::error!("hwcodec check: cannot end the process: {e}");
        }
        // A process that hangs in a driver may not go away. Waiting here also keeps a second one
        // from starting beside it.
        // 卡在驱动里的进程可能结束不掉。在这里等着，也就不会在它旁边再起一个。
        match child.wait() {
            Ok(s) => status = Some(s),
            Err(e) => log::error!("hwcodec check: cannot wait for the process: {e}"),
        }
    }
    let took = start.elapsed();
    // It sends the result and exits; the thread that receives it may be a little later. That is so
    // however it ended: a driver can crash or hang on the way out.
    // 它发出结果就退出，接收结果的线程可能稍晚一点。不管怎样结束都要等：驱动可能在退出途中崩溃或卡住。
    let code = status.and_then(|s| s.code());
    for _ in 0..10 {
        if delivered() || code == Some(CHECK_NOT_SENT) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let end = end_of(delivered(), timed_out, code);
    let status = status.map_or("unknown".to_owned(), |s| s.to_string());
    if end == CheckEnd::Delivered {
        log::info!("hwcodec check ({scope:?}): done after {took:?}, {status}");
    } else {
        log::warn!(
            "hwcodec check ({scope:?}): no result, {end:?} after {took:?}, {status}; the last lines of the check-hwcodec-config log show the item it was at"
        );
    }
    end
}

#[cfg(test)]
mod tests {
    use super::{CheckEnd::*, CheckScope::*, *};

    /// The scopes that are run when the runs end like this.
    fn runs(ends: &[CheckEnd]) -> Vec<CheckScope> {
        let mut history = vec![];
        for end in ends {
            let Some(scope) = next_scope(&history) else {
                break;
            };
            history.push((scope, *end));
        }
        history.iter().map(|h| h.0).collect()
    }

    #[test]
    fn qrd_hwcodec_check_a_result_ends_it() {
        assert_eq!(runs(&[Delivered; 5]), [Full]);
    }

    #[test]
    fn qrd_hwcodec_check_one_bad_item_does_not_take_the_decoders_along() {
        // A texture encoder crashes.
        assert_eq!(runs(&[Failed, Delivered, Failed]), [Full, RamEncoders]);
        // The encoders of FFmpeg, too.
        assert_eq!(
            runs(&[Failed, Failed, Delivered, Failed]),
            [Full, RamEncoders, Decoders]
        );
        // The vendor's library crashes for the decoders, too.
        assert_eq!(
            runs(&[Failed, TimedOut, Failed, Delivered, Failed]),
            [Full, RamEncoders, Decoders, RamDecoders]
        );
        // Nothing wrong with the drivers.
        assert_eq!(runs(&[NotSent, NotStarted, Delivered]), [Full; 3]);
    }

    #[test]
    fn qrd_hwcodec_check_only_slow_gets_a_second_full_run() {
        assert_eq!(
            runs(&[TimedOut, Delivered, Delivered, Failed]),
            [Full, RamEncoders, Full]
        );
        assert_eq!(
            runs(&[TimedOut, Failed, Delivered, Delivered]),
            [Full, RamEncoders, Decoders, Full]
        );
        // It fails again: what the smaller run brought is kept, and it is not run twice.
        for end in [Failed, TimedOut] {
            assert_eq!(
                runs(&[TimedOut, Delivered, end, Delivered]),
                [Full, RamEncoders, Full],
                "{end:?}"
            );
        }
    }

    #[test]
    fn qrd_hwcodec_check_every_scope_leaves_out_more() {
        let parts = |s: CheckScope| (s.texture_encoders(), s.ram_encoders(), s.texture_decoders());
        assert_eq!(parts(Full), (true, true, true));
        assert_eq!(parts(RamEncoders), (false, true, true));
        assert_eq!(parts(Decoders), (false, false, true));
        assert_eq!(parts(RamDecoders), (false, false, false));
    }

    #[test]
    fn qrd_hwcodec_check_is_bounded() {
        for end in [Elsewhere, NotSent, NotStarted, Failed, TimedOut] {
            assert_eq!(runs(&[end; 10]).len(), CHECK_RUNS, "{end:?}");
        }
    }

    #[test]
    fn qrd_hwcodec_check_never_two_at_once_nor_right_after() {
        let mut r = CheckRuns::new();
        let t = Instant::now();
        assert_eq!(r.begin(t), Some(Full));
        assert_eq!(r.begin(t + CHECK_LIMIT * 4), None, "one is running");
        r.end(Full, Failed, t);
        assert_eq!(r.begin(t + CHECK_GAP / 2), None, "too soon");
        assert_eq!(r.begin(t + CHECK_GAP), Some(RamEncoders));
        assert_eq!(r.begin(t + CHECK_GAP * 9), None, "one is running");
    }

    #[test]
    fn qrd_hwcodec_check_runs_again_until_there_is_a_result() {
        // The pause is the real one minus the waiting.
        let runs = Mutex::new(CheckRuns::new());
        let mut ran = vec![];
        let pause = |d: Duration| {
            let mut r = runs.lock().unwrap();
            r.ended = r.ended.and_then(|t| t.checked_sub(d));
        };
        let run = |s| {
            // Somebody asks meanwhile.
            check(&runs, |_| panic!("two at once"), |_| {}, || true, || 0);
            ran.push(s);
            [TimedOut, Failed, Failed, Delivered][ran.len() - 1]
        };
        check(&runs, run, pause, || true, || 0);
        assert_eq!(ran, [Full, RamEncoders, Decoders, RamDecoders]);
        pause(CHECK_GAP);
        check(&runs, |_| panic!("no more runs"), pause, || true, || 0);
    }

    #[test]
    fn qrd_hwcodec_check_a_result_elsewhere_is_asked_for_only_on_request() {
        let runs = Mutex::new(CheckRuns::new());
        let mut n = 0;
        let mut ask = || {
            check(
                &runs,
                |_| {
                    n += 1;
                    Elsewhere
                },
                |_| panic!("no run of its own accord"),
                || true,
                || 0,
            );
            runs.lock().unwrap().ended = None;
            n
        };
        assert_eq!([ask(), ask(), ask(), ask(), ask()], [1, 2, 3, 4, 4]);
    }

    /// The full result is there before the smaller run would start.
    #[test]
    fn qrd_hwcodec_check_a_late_result_is_kept() {
        use std::cell::{Cell, RefCell};
        for end in [Failed, TimedOut, NotSent].iter().copied() {
            let runs = Mutex::new(CheckRuns::new());
            let (results, ran) = (Cell::new(0), RefCell::new(vec![]));
            check(
                &runs,
                |s| {
                    ran.borrow_mut().push(s);
                    end
                },
                |_| results.set(1),
                || true,
                || results.get(),
            );
            assert_eq!(*ran.borrow(), [Full], "{:?}", end);
            assert_eq!(runs.lock().unwrap().history, [(Full, Delivered)]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn qrd_hwcodec_check_waits_for_a_result_that_was_sent() {
        for &(sh, limit) in &[("exit 0", 9), ("exit 139", 9), ("exec sleep 60", 1)] {
            let mut child = std::process::Command::new("sh")
                .args(["-c", sh])
                .spawn()
                .unwrap();
            // The receiving thread is later than the end of the process.
            let asked = std::cell::Cell::new(0);
            let end = watch(&mut child, Full, Duration::from_secs(limit), || {
                asked.set(asked.get() + 1);
                asked.get() > 4
            });
            assert_eq!(end, Delivered, "{}", sh);
        }
    }

    #[test]
    fn qrd_hwcodec_check_arguments() {
        for (s, arg) in [
            (Full, None),
            (RamEncoders, Some("ram-encoders")),
            (Decoders, Some("decoders")),
            (RamDecoders, Some("ram-decoders")),
        ] {
            assert_eq!(s.arg(), arg);
            assert_eq!(CheckScope::from_arg(arg), s);
        }
        assert_eq!(CheckScope::from_arg(Some("later")), Full);
    }

    #[cfg(unix)]
    #[test]
    fn qrd_hwcodec_check_says_how_the_process_ended() {
        let watch = |sh: &str, delivered: bool| {
            let mut child = std::process::Command::new("sh")
                .args(["-c", sh])
                .spawn()
                .unwrap();
            let end = watch(&mut child, Full, Duration::from_secs(3), || delivered);
            assert!(child.try_wait().unwrap().is_some(), "{}: still there", sh);
            end
        };
        assert_eq!(watch("exit 0", true), Delivered);
        assert_eq!(watch("exit 0", false), Elsewhere);
        assert_eq!(watch("exit 75", false), NotSent);
        assert_eq!(watch("exit 139", false), Failed);
        assert_eq!(watch("kill -9 $$", false), Failed);
        assert_eq!(watch("exec sleep 60", false), TimedOut);
        // It handed its result over and then crashed or hung on the way out.
        assert_eq!(watch("exit 139", true), Delivered);
        assert_eq!(watch("exec sleep 60", true), Delivered);
    }
}
