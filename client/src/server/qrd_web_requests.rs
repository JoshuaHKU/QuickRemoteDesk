//! What a browser asks for on the session with the screen (doc 71 §3.2, §6.5): not too often, and without
//! filling the log. A session that may only watch can ask as well, and gets a refusal each time.
//!
//! 浏览器在画面会话上的请求（文档 71 §3.2、§6.5）：不能太频繁，也不能写满日志。只能看的会话同样可以请求，每次
//! 都得到拒绝。

use hbb_common::tokio::time::Instant;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

/// Between two requests. What comes sooner gets no answer.
pub(super) const ASK_AGAIN: Duration = Duration::from_millis(500);
/// Between two lines in the log.
const LOG_AGAIN: Duration = Duration::from_secs(60);

/// The requests of one kind in one session.
#[derive(Default)]
pub(super) struct Requests {
    asked: Option<Instant>,
    said: Said,
}

impl Requests {
    /// `None`: too soon after the one before; do nothing at all. Comes before any other check.
    ///
    /// 离上一次太近则返回 `None`，什么都不做。必须在其他检查之前调用。
    pub fn take(&mut self, now: Instant) -> Option<Said> {
        if self
            .asked
            .map_or(false, |t| now.duration_since(t) < ASK_AGAIN)
        {
            return None;
        }
        self.asked = Some(now);
        Some(self.said.clone())
    }
}

/// Writes one line a minute, with the number of those that were left out.
///
/// 每分钟最多写一行，并注明省略了多少条。
#[derive(Clone, Default)]
pub(super) struct Said(Arc<Mutex<(Option<Instant>, u32)>>);

impl Said {
    pub fn log(&self, write: impl FnOnce(&str)) {
        if let Some(more) = self.count(Instant::now()) {
            write(&more);
        }
    }

    fn count(&self, now: Instant) -> Option<String> {
        let mut said = self.0.lock().unwrap();
        let (last, left_out) = &mut *said;
        if last.map_or(false, |t| now.duration_since(t) < LOG_AGAIN) {
            *left_out += 1;
            return None;
        }
        *last = Some(now);
        Some(match std::mem::take(left_out) {
            0 => String::new(),
            n => format!(" ({n} more requests since the last line)"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_web_requests_two_a_second_and_a_line_a_minute() {
        let (mut r, start) = (Requests::default(), Instant::now());
        let (mut taken, mut lines) = (0, vec![]);
        // Every 10 ms for two minutes.
        for i in 0..12_000u32 {
            let now = start + Duration::from_millis(10) * i;
            if let Some(said) = r.take(now) {
                taken += 1;
                lines.extend(said.count(now));
            }
        }
        assert_eq!(taken, 240);
        assert_eq!(lines, ["", " (119 more requests since the last line)"]);
    }
}
