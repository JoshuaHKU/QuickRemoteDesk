//! When what a file takes of the network goes down and up again, so that the picture does not suffer
//! (doc 71 §6.9, doc 74 A4). One rule for both: `qrd_yield` for the files this computer sends, and the
//! browser page for its own (`web/crates/qrd-web-core/src/pace.rs` includes this file). What tells of
//! trouble, and how much a step is, is theirs.
//!
//! Only `std`, no clock: times are milliseconds and come from the caller.
//!
//! 文件占用的带宽何时收、何时放，好让画面不受影响（文档 71 §6.9、文档 74 的 A4）。两处共用这一条规则：
//! 本机发出的文件用 `qrd_yield`，浏览器网页自己的用 `pace.rs`（它直接包含本文件）。凭什么判断拥塞、每步
//! 收放多少，由各自决定。
//!
//! 只用 `std`，不读时钟：时间都是毫秒，由调用者给。

/// Without trouble, before there may be more.
pub const CALM: u64 = 2000;
/// Between two steps, down or up.
pub const STEP: u64 = 1000;

#[derive(Debug, Default)]
pub struct Valve {
    cut: Option<u64>,
    /// Since when all is well; or, once it opens, set so that the next step is due after [`STEP`].
    calm: u64,
}

impl Valve {
    pub fn new(now: u64) -> Self {
        Self {
            cut: None,
            calm: now,
        }
    }

    /// There is trouble. Whether to take less now: at once, and then every [`STEP`] at most.
    pub fn trouble(&mut self, now: u64) -> bool {
        self.calm = now;
        let due = self.cut.map_or(true, |t| now >= t + STEP);
        if due {
            self.cut = Some(now);
        }
        due
    }

    /// Whether there may be a step more now: after [`CALM`], and then every [`STEP`].
    pub fn calm(&mut self, now: u64) -> bool {
        let due = now >= self.calm + CALM;
        if due {
            self.calm = now + STEP - CALM;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_valve_steps() {
        let mut v = Valve::new(10_000);
        let more: Vec<u64> = (10_000..14_100)
            .step_by(100)
            .filter(|t| v.calm(*t))
            .collect();
        assert_eq!(more, [12_000, 13_000, 14_000]);
        // At once, then once a second as long as it lasts.
        let less: Vec<u64> = (14_100..16_200)
            .step_by(100)
            .filter(|t| v.trouble(*t))
            .collect();
        assert_eq!(less, [14_100, 15_100, 16_100]);
        assert!(!v.calm(18_000));
        assert!(v.calm(18_100));
        assert!(!v.calm(18_200));
    }
}
