//! Whether and why the system ended a stream.
//!
//! ScreenCaptureKit reports the end in two ways: a last sample with the status "stopped", and an
//! error to the delegate. Only the error is sure to come and says why, so both feed one flag.
//!
//! The code for "Stop sharing" may come without anybody having chosen it, so `judge_user_stop`
//! decides. That is started straight from the error, which may come long after the sample, when the
//! one who reads the flag has already started anew.

use screencapturekit::error::{SCError, SCStreamErrorCode};
use std::sync::{
    atomic::{AtomicBool, AtomicU8, Ordering},
    Arc, OnceLock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// "Stop sharing" in the menu bar of the Mac.
    User,
    /// The system says so, and it is being found out whether that is true: a few seconds at most.
    Undecided,
    /// Recording the screen is not (or no longer) allowed.
    NoPermission,
    /// Anything else: the display went away, the capture service of the system restarted.
    System,
}

/// The system ended a capture because of the permission, and none has started since.
static DENIED: AtomicBool = AtomicBool::new(false);

pub(super) fn allowed() {
    DENIED.store(false, Ordering::SeqCst);
}

/// Surer than the system's own answer beforehand, which may be out of date in this process. (Why a
/// capture does not even start is not known: the library passes on the text of that error only.)
pub fn denied() -> bool {
    DENIED.load(Ordering::SeqCst)
}

static JUDGE: OnceLock<fn() -> bool> = OnceLock::new();

/// `f` runs whenever the system says that somebody stopped one of our streams, on a thread of its
/// own. True if it was a person; otherwise it counts as a fault of the system.
pub fn judge_user_stop(f: fn() -> bool) {
    let _ = JUDGE.set(f);
}

const USER: u8 = 1;
const NO_PERMISSION: u8 = 2;
const SYSTEM: u8 = 3;
/// We stopped it ourselves. What the system says afterwards does not matter.
const OURS: u8 = 4;
const UNDECIDED: u8 = 5;

#[derive(Default)]
pub(super) struct StopFlag(AtomicU8);

impl StopFlag {
    /// The stopped sample: no reason with it, so it does not replace one.
    pub fn sample(&self) {
        let _ = self
            .0
            .compare_exchange(0, SYSTEM, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// We are about to stop the stream. If the system has ended it already, the reason may still
    /// be on its way and counts.
    pub fn ours(&self) {
        let _ = self
            .0
            .compare_exchange(0, OURS, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The error of the delegate. Does not hold up the thread of the system.
    pub fn error(self: &Arc<Self>, e: &SCError) {
        if !self.note(e) {
            return;
        }
        let this = self.clone();
        let judge = std::thread::Builder::new()
            .name("sck-stop".into())
            .spawn(move || this.decide(JUDGE.get().map_or(true, |f| f())));
        if let Err(e) = judge {
            hbb_common::log::error!("sck: cannot find out who stopped the stream: {e}");
            self.decide(false);
        }
    }

    /// Whether it has to be found out if somebody chose "Stop sharing".
    fn note(&self, e: &SCError) -> bool {
        let n = match e.stream_error_code() {
            Some(SCStreamErrorCode::UserStopped) => UNDECIDED,
            Some(SCStreamErrorCode::UserDeclined) => NO_PERMISSION,
            _ => SYSTEM,
        };
        if n == NO_PERMISSION {
            DENIED.store(true, Ordering::SeqCst);
        }
        let old = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                (!matches!(old, OURS | UNDECIDED | USER)).then_some(n)
            });
        if n == UNDECIDED && old.is_err() {
            hbb_common::log::info!("sck: \"stopped by the user\" for a stream that we ended or that is known to have ended: ignored");
        }
        n == UNDECIDED && old.is_ok()
    }

    fn decide(&self, by_hand: bool) {
        let n = if by_hand { USER } else { SYSTEM };
        let _ = self
            .0
            .compare_exchange(UNDECIDED, n, Ordering::SeqCst, Ordering::SeqCst);
    }

    pub fn get(&self) -> Option<StopReason> {
        match self.0.load(Ordering::SeqCst) {
            0 | OURS => None,
            USER => Some(StopReason::User),
            UNDECIDED => Some(StopReason::Undecided),
            NO_PERMISSION => Some(StopReason::NoPermission),
            _ => Some(StopReason::System),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DENIED` is one for the whole process, and both tests change it.
    fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ONE.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn qrd_the_error_names_the_reason_whichever_comes_first() {
        let _one = one_at_a_time();
        let user = SCError::from_stream_error_code(SCStreamErrorCode::UserStopped);
        let f = StopFlag::default();
        assert_eq!(f.get(), None);
        f.sample();
        assert_eq!(f.get(), Some(StopReason::System));
        assert!(f.note(&user));
        assert_eq!(f.get(), Some(StopReason::Undecided));
        f.sample();
        f.decide(true);
        assert_eq!(f.get(), Some(StopReason::User));
        f.sample();
        assert_eq!(f.get(), Some(StopReason::User));

        let f = StopFlag::default();
        assert!(!f.note(&SCError::from_stream_error_code(SCStreamErrorCode::UserDeclined)));
        assert_eq!(f.get(), Some(StopReason::NoPermission));
        let f = StopFlag::default();
        assert!(!f.note(&SCError::StreamError("connection interrupted".to_owned())));
        assert_eq!(f.get(), Some(StopReason::System));

        // A refusal is remembered until a capture starts.
        let f = StopFlag::default();
        allowed();
        f.note(&SCError::StreamError("busy".to_owned()));
        assert!(!denied());
        assert!(!f.note(&SCError::from_stream_error_code(SCStreamErrorCode::UserDeclined)));
        assert!(denied());
        allowed();
        assert!(!denied());
    }

    #[test]
    fn qrd_only_the_code_for_a_stop_by_hand_is_judged() {
        let _one = one_at_a_time();
        let code = SCError::from_stream_error_code;
        let user = code(SCStreamErrorCode::UserStopped);
        // Told once, with or without the sample before it.
        for sample in [false, true] {
            let f = StopFlag::default();
            if sample {
                f.sample();
            }
            assert!(f.note(&user));
            assert!(!f.note(&user));
        }
        // The reader took the sample for a fault, let the stream go and started another one.
        let f = StopFlag::default();
        f.sample();
        f.ours();
        assert_eq!(f.get(), Some(StopReason::System));
        assert!(f.note(&user));

        // We changed or ended the capture ourselves, whatever comes then.
        let f = StopFlag::default();
        f.ours();
        f.sample();
        assert!(!f.note(&user));
        assert_eq!(f.get(), None);

        // The permission, a display that went away, any other fault.
        for e in [
            code(SCStreamErrorCode::UserDeclined),
            code(SCStreamErrorCode::NoCaptureSource),
            code(SCStreamErrorCode::SystemStoppedStream),
            SCError::StreamError("connection interrupted".to_owned()),
        ] {
            let f = StopFlag::default();
            f.sample();
            assert!(!f.note(&e), "{e}");
            assert_ne!(f.get(), Some(StopReason::User), "{e}");
        }
        // It was no person.
        let f = StopFlag::default();
        assert!(f.note(&user));
        f.decide(false);
        assert_eq!(f.get(), Some(StopReason::System));
        allowed();
    }
}
