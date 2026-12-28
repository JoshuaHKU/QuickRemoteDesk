//! How much of a file may be on its way at once, so that the picture and the input do not wait for it
//! (doc 71 §6.9). The delay of the session with the screen decides: what it was while no file moved is
//! the measure, and what it is above that is taken for the file's doing. When to take less and more is
//! the rule that the client's own files follow as well, [`Valve`].
//!
//! 文件传送让出带宽：以没有传文件时画面会话的延迟为基准，高出的部分算在文件头上，据此收放在途的数据量。
//! 何时收、何时放，与客户端自己传文件共用一条规则（[`Valve`]）。

use crate::valve::Valve;
use std::collections::VecDeque;

const KB: u64 = 1024;
const LEAST: u64 = 64 * KB;
const MOST: u64 = 1024 * KB;
const START: u64 = 256 * KB;
const STEP: u64 = 64 * KB;
/// This much above the usual delay is too much.
const LATE: u64 = 80;
/// The usual delay is the least one of this time.
const LOOK_BACK: u64 = 60_000;
/// How often the delay is measured while files move, and what the page's timer adds.
pub(crate) const PING_MOVING: u64 = 1000;
const SLACK: u64 = 300;

/// See the top of this file. Lives as long as the session with the screen; times are milliseconds.
#[derive(Debug)]
pub struct Pace {
    window: u64,
    moving: bool,
    /// Delays while no file moved, with their times.
    quiet: VecDeque<(u64, u64)>,
    usual: Option<u64>,
    heard: u64,
    valve: Valve,
}

impl Default for Pace {
    fn default() -> Self {
        Self::new()
    }
}

impl Pace {
    pub fn new() -> Self {
        Self {
            window: START,
            moving: false,
            quiet: VecDeque::new(),
            usual: None,
            heard: 0,
            valve: Valve::default(),
        }
    }

    pub fn window(&self) -> u64 {
        self.window
    }

    /// Files begin to move, or have stopped.
    pub fn set_moving(&mut self, now: u64, on: bool) {
        if on == self.moving {
            return;
        }
        self.moving = on;
        self.window = START;
        (self.heard, self.valve) = (now, Valve::new(now));
        if on {
            self.forget(now);
            self.usual = self.quiet.iter().map(|q| q.1).min();
        }
    }

    fn forget(&mut self, now: u64) {
        while self.quiet.front().is_some_and(|q| q.0 + LOOK_BACK < now) {
            self.quiet.pop_front();
        }
    }

    /// A delay was measured.
    pub fn on_rtt(&mut self, now: u64, ms: u64) {
        self.heard = now;
        if !self.moving {
            self.quiet.push_back((now, ms));
            return self.forget(now);
        }
        // Nothing to compare with: the first one while they move has to do.
        let usual = *self.usual.get_or_insert(ms);
        self.usual = Some(usual.min(ms));
        if ms > usual + LATE {
            self.less(now);
        }
    }

    /// Every 250 ms or so. `hidden`: nobody watches the picture, so nothing has to make way.
    pub fn on_tick(&mut self, now: u64, hidden: bool) {
        if !self.moving {
            return;
        }
        // No answer is a delay as well.
        let due = PING_MOVING + self.usual.unwrap_or(0) + LATE + SLACK;
        if hidden {
            self.heard = now;
        } else if now.saturating_sub(self.heard) > due {
            self.less(now);
        }
        if self.valve.calm(now) {
            self.window = (self.window + STEP).min(MOST);
        }
    }

    fn less(&mut self, now: u64) {
        if self.valve.trouble(now) {
            self.window = (self.window / 2).max(LEAST);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moving() -> Pace {
        let mut p = Pace::new();
        for (t, ms) in [(0, 5), (70_000, 40), (73_000, 30), (76_000, 90)] {
            p.on_rtt(t, ms);
        }
        p.set_moving(80_000, true);
        p
    }

    #[test]
    fn more_while_calm() {
        let mut p = moving();
        assert_eq!(
            (p.usual, p.window()),
            (Some(30), START),
            "of the last minute only"
        );
        let mut at = vec![];
        for t in (80_000..96_000).step_by(250) {
            if (t - 80_000) % 1000 == 0 {
                p.on_rtt(t, 110); // just not too much
            }
            let was = p.window();
            p.on_tick(t, false);
            if p.window() > was {
                at.push((t - 80_000, p.window() - was));
            }
        }
        assert_eq!(at[..3], [(2000, STEP), (3000, STEP), (4000, STEP)]);
        assert_eq!(p.window(), MOST);
    }

    #[test]
    fn less_when_late() {
        let mut p = moving();
        p.on_rtt(80_100, 111);
        assert_eq!(p.window(), 128 * KB);
        p.on_rtt(80_900, 500);
        assert_eq!(p.window(), 128 * KB, "once a second");
        p.on_rtt(81_100, 500);
        p.on_rtt(82_100, 500);
        assert_eq!(p.window(), LEAST, "and no further");
        // Calm again: two seconds, then step by step.
        p.on_rtt(83_000, 30);
        p.on_tick(84_000, false);
        assert_eq!(p.window(), LEAST);
        p.on_rtt(84_050, 30);
        p.on_tick(84_100, false);
        assert_eq!(p.window(), LEAST + STEP);
        // No answer at all.
        p.on_tick(85_600, false);
        assert_eq!(p.window(), LEAST);
    }

    #[test]
    fn hidden_and_afterwards() {
        let mut p = moving();
        for t in (80_000..100_000).step_by(1000) {
            p.on_tick(t, true);
        }
        assert_eq!(p.window(), MOST);
        // What was measured while files moved is not the usual delay.
        p.on_rtt(100_000, 400);
        p.set_moving(100_100, false);
        assert_eq!(p.window(), START);
        p.on_rtt(101_000, 35);
        p.set_moving(102_000, true);
        assert_eq!(p.usual, Some(30));
        // Never measured before.
        let mut p = Pace::new();
        p.set_moving(1, true);
        p.on_rtt(500, 200);
        p.on_rtt(1500, 290);
        assert_eq!((p.usual, p.window()), (Some(200), 128 * KB));
    }
}
