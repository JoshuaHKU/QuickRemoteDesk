//! After a restart or shutdown was accepted: what may be said about the device (doc 72 §7.7).
//! Pure, with the time passed in.
//!
//! A query that failed says nothing about the device, and neither does one in which this
//! computer itself has gone missing: then the server was just restarted, or the network here is
//! gone. So neither counts, and no step is ever taken from them. After the server was away it
//! takes a while until every device has registered again, and only then "offline" counts.
//!
//! 重启或关机被受理之后，能对那台设备下什么结论（文档 72 §7.7）。纯逻辑，时间由调用者传入。
//!
//! 查询失败不能说明设备的状态；本机自己也显示离线时同样不能：那是服务器刚重启，或本机网络断了。这两种都不
//! 计数，绝不据此前进一步。服务器中断之后，各设备要过一会儿才会重新登记，在那之后“离线”才算数。

use std::time::Duration;

/// Between two looks.
pub const EVERY: Duration = Duration::from_secs(5);
/// Looks in a row that say the same before it counts.
const IN_A_ROW: u32 = 3;
/// A quick restart may not be seen as offline at all: ask the device this long after it accepted.
const ASK_AFTER: Duration = Duration::from_secs(60);
/// Between two questions to a device that is online.
const ASK_AGAIN: Duration = Duration::from_secs(30);
/// After the server was away it knows a device again only when that one registers, which may take
/// this long; the longest wait between two tries is 30 s.
///
/// 服务器中断之后，要等设备重新登记才知道它在线，最久可能要这么长时间（两次尝试最多间隔 30 秒）。
const REGISTERED_AGAIN: Duration = Duration::from_secs(40);
pub const GIVE_UP: Duration = Duration::from_secs(600);

/// One look at the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Failed,
    Seen { this_computer: bool, device: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Running,
    Offline,
    /// Restarted: another boot.
    Back,
    /// Online again, but one of the two boots is not known.
    ///
    /// 又在线了，但有一次开机的编号不知道，不能确认是否重启过。
    BackUnsure,
    /// It can only have been switched off, as far as can be seen. Watched on: when it is seen
    /// online after all, this is taken back.
    ///
    /// 就看到的情况而言只能是已关机。仍继续观察：之后又看到它在线，就收回这个结论。
    Off,
    GaveUp,
}

impl Stage {
    pub fn is_end(self) -> bool {
        !matches!(self, Self::Running | Self::Offline | Self::Off)
    }
}

#[derive(Clone, Debug)]
pub struct Watch {
    restart: bool,
    /// The boot before, empty: not known.
    boot: String,
    pub stage: Stage,
    /// The last look said nothing.
    pub blind: bool,
    /// The server has known this computer as online.
    here: bool,
    /// "Offline" says nothing before this: the server may just have come back. None: the device
    /// was seen online since.
    ///
    /// 在此之前的“离线”不说明问题：服务器可能刚恢复。None 表示此后已看到设备在线。
    settled: Option<Duration>,
    looked: bool,
    /// It was held for switched off.
    was_off: bool,
    /// Switched off for so long that nobody looks any more.
    over: bool,
    off: u32,
    on: u32,
    asked: Option<Duration>,
    end: Duration,
}

impl Watch {
    pub fn new(restart: bool, boot: &str) -> Self {
        Self {
            restart,
            boot: boot.to_owned(),
            stage: Stage::Running,
            blind: false,
            here: false,
            settled: None,
            looked: false,
            was_off: false,
            over: false,
            off: 0,
            on: 0,
            asked: None,
            end: GIVE_UP,
        }
    }

    /// `at`: since it was accepted. True: ask the device for its boot now, and tell `answer`.
    ///
    /// `at` 是受理后经过的时间。返回真表示现在要向设备询问开机编号，结果交给 `answer`。
    pub fn look(&mut self, look: Look, at: Duration) -> bool {
        if self.stage.is_end() {
            return false;
        }
        let device = match look {
            Look::Seen {
                this_computer,
                device,
            } if this_computer || device || !self.here => {
                if !self.looked || (this_computer && !self.here) {
                    self.settled = Some(at + REGISTERED_AGAIN);
                    self.off = 0;
                }
                self.looked = true;
                self.here |= this_computer;
                self.blind = false;
                if device {
                    self.settled = None;
                }
                Some(device)
            }
            _ => {
                self.blind = true;
                self.off = 0;
                self.settled = Some(at + REGISTERED_AGAIN);
                None
            }
        };
        match device {
            Some(true) => (self.on, self.off) = (self.on + 1, 0),
            Some(false) if self.settled.map_or(true, |t| at >= t) => {
                (self.on, self.off) = (0, self.off + 1)
            }
            Some(false) => self.on = 0,
            None => {}
        }
        if self.stage == Stage::Off && device == Some(true) {
            self.stage = Stage::Running;
            self.was_off = true;
        }
        if self.off >= IN_A_ROW && self.stage == Stage::Running {
            self.stage = if self.restart {
                Stage::Offline
            } else {
                self.end = at + GIVE_UP;
                Stage::Off
            };
        }
        if at >= self.end {
            if self.stage == Stage::Off {
                self.over = true;
            } else {
                self.stage = Stage::GaveUp;
            }
            return false;
        }
        let ask = (self.restart || self.was_off)
            && device == Some(true)
            && self
                .asked
                .map_or(true, |t| at.saturating_sub(t) >= ASK_AGAIN)
            && match self.stage {
                Stage::Offline => self.on >= IN_A_ROW,
                _ if self.was_off => self.on >= IN_A_ROW,
                _ => at >= ASK_AFTER,
            };
        if ask {
            self.asked = Some(at);
        }
        ask
    }

    /// Nothing will change any more, not even at the wish of the user.
    pub fn is_over(&self) -> bool {
        self.over || matches!(self.stage, Stage::Back | Stage::BackUnsure)
    }

    /// The device's boot, empty: it does not know. A device that could not be reached is none.
    ///
    /// 设备报告的开机编号，空表示它不知道。没有连上设备时不要调用。
    pub fn answer(&mut self, boot: &str) {
        if self.stage.is_end() {
            return;
        }
        if self.boot.is_empty() || boot.is_empty() {
            // Seen to be away and back is as much as can be said; without that, nothing.
            // 只有看到它离开又回来才能这样说，否则什么也不能说。
            if self.stage == Stage::Offline || self.was_off {
                self.stage = Stage::BackUnsure;
            }
        } else if boot != self.boot {
            self.stage = Stage::Back;
        } else if self.stage == Stage::Offline {
            // The same boot: it was only the network. It may still go down.
            // 还是同一次开机：刚才只是断网，它可能仍会重启。
            self.stage = Stage::Running;
            self.off = 0;
        } else {
            self.was_off = false;
        }
    }

    /// "Check again" after it gave up.
    pub fn go_on(&mut self, at: Duration) {
        if self.stage == Stage::GaveUp {
            self.stage = Stage::Running;
            (self.on, self.off, self.asked) = (0, 0, None);
            self.end = at + GIVE_UP;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: Look = Look::Seen {
        this_computer: true,
        device: true,
    };
    const OFF: Look = Look::Seen {
        this_computer: true,
        device: false,
    };
    /// The server answers and knows neither.
    const NOBODY: Look = Look::Seen {
        this_computer: false,
        device: false,
    };

    /// The looks five seconds apart; whether the last one asks for the boot.
    fn go(w: &mut Watch, at: &mut u64, looks: &[Look]) -> bool {
        let mut ask = false;
        for l in looks {
            *at += 5;
            ask = w.look(*l, Duration::from_secs(*at));
        }
        ask
    }

    #[test]
    fn qrd_power_watch_a_restart() {
        let (mut w, mut at) = (Watch::new(true, "a"), 0);
        assert!(!go(&mut w, &mut at, &[ON, ON, OFF, OFF]));
        assert_eq!(w.stage, Stage::Running);
        // It flickers: counted from the start.
        go(&mut w, &mut at, &[ON, OFF, OFF]);
        assert_eq!(w.stage, Stage::Running);
        go(&mut w, &mut at, &[OFF]);
        assert_eq!(w.stage, Stage::Offline);
        assert!(!go(&mut w, &mut at, &[ON, ON, OFF, ON, ON]));
        assert!(go(&mut w, &mut at, &[ON]));
        w.answer("b");
        assert_eq!(w.stage, Stage::Back);
        assert!(!go(&mut w, &mut at, &[OFF, OFF, OFF]));
        assert_eq!(w.stage, Stage::Back);
    }

    #[test]
    fn qrd_power_watch_a_restart_too_quick_to_be_seen() {
        let (mut w, mut at) = (Watch::new(true, "a"), 0);
        assert!(!go(&mut w, &mut at, &[ON; 11]));
        assert!(go(&mut w, &mut at, &[ON]));
        // Not yet: the same boot. Asked again after half a minute only.
        w.answer("a");
        assert_eq!(w.stage, Stage::Running);
        assert!(!go(&mut w, &mut at, &[ON; 5]));
        assert!(go(&mut w, &mut at, &[ON]));
        w.answer("b");
        assert_eq!(w.stage, Stage::Back);
    }

    #[test]
    fn qrd_power_watch_only_the_network_of_the_device() {
        let (mut w, mut at) = (Watch::new(true, "a"), 0);
        go(&mut w, &mut at, &[ON, OFF, OFF, OFF]);
        assert!(go(&mut w, &mut at, &[ON; 3]));
        w.answer("a");
        assert_eq!(w.stage, Stage::Running);
        go(&mut w, &mut at, &[OFF; 3]);
        assert_eq!(w.stage, Stage::Offline);
    }

    /// §7.12: no cable here, or the server is restarted: never "offline" or "shut down".
    #[test]
    fn qrd_power_watch_says_nothing_when_it_cannot_see() {
        for restart in [true, false] {
            let (mut w, mut at) = (Watch::new(restart, "a"), 0);
            go(&mut w, &mut at, &[ON]);
            go(&mut w, &mut at, &[Look::Failed; 20]);
            assert_eq!((w.stage, w.blind), (Stage::Running, true));
            go(&mut w, &mut at, &[NOBODY; 20]);
            assert_eq!((w.stage, w.blind), (Stage::Running, true));
            // The server is back: the device may take longer to register than this computer.
            go(&mut w, &mut at, &[OFF; 8]);
            assert_eq!((w.stage, w.blind), (Stage::Running, false));
            go(&mut w, &mut at, &[OFF; 2]);
            assert_ne!(w.stage, Stage::Running);
            // Seen online in between: from then on it counts at once.
            let (mut w, mut at) = (Watch::new(restart, "a"), 0);
            go(
                &mut w,
                &mut at,
                &[ON, Look::Failed, NOBODY, OFF, ON, OFF, OFF],
            );
            assert_eq!(w.stage, Stage::Running);
            go(&mut w, &mut at, &[OFF]);
            assert_ne!(w.stage, Stage::Running);
        }
        // Cut off from the first moment on: nothing to go by either.
        let (mut w, mut at) = (Watch::new(false, "a"), 0);
        go(&mut w, &mut at, &[Look::Failed; 10]);
        assert_eq!(w.stage, Stage::Running);
        // This computer is not one the server knows as online: only the device counts, but the
        // server may have been restarted just before the first look.
        let (mut w, mut at) = (Watch::new(false, "a"), 0);
        go(&mut w, &mut at, &[NOBODY; 8]);
        assert_eq!(w.stage, Stage::Running);
        go(&mut w, &mut at, &[NOBODY; 3]);
        assert_eq!(w.stage, Stage::Off);
        // It was: this computer registers, and the device a while later.
        let (mut w, mut at) = (Watch::new(false, "a"), 0);
        go(&mut w, &mut at, &[NOBODY; 8]);
        go(&mut w, &mut at, &[OFF; 8]);
        assert_eq!(w.stage, Stage::Running);
    }

    /// "It has probably shut down" is taken back as soon as the device is seen online.
    #[test]
    fn qrd_power_watch_not_off_after_all() {
        for (boot, stage) in [
            ("a", Stage::Running),
            ("b", Stage::Back),
            ("", Stage::BackUnsure),
        ] {
            let (mut w, mut at) = (Watch::new(false, "a"), 0);
            go(&mut w, &mut at, &[ON, OFF, OFF, OFF]);
            assert_eq!(w.stage, Stage::Off);
            assert!(!go(&mut w, &mut at, &[ON]));
            assert_eq!(w.stage, Stage::Running);
            assert!(go(&mut w, &mut at, &[ON, ON]));
            w.answer(boot);
            assert_eq!(w.stage, stage);
        }
        // Off for good: not looked at for ever.
        let (mut w, mut at) = (Watch::new(false, "a"), 0);
        go(&mut w, &mut at, &[ON, OFF, OFF, OFF]);
        go(&mut w, &mut at, &[OFF; 119]);
        assert!(!w.is_over());
        go(&mut w, &mut at, &[OFF]);
        assert!(w.is_over() && w.stage == Stage::Off);
    }

    #[test]
    fn qrd_power_watch_a_shutdown_and_the_end() {
        let (mut w, mut at) = (Watch::new(false, "a"), 0);
        assert!(!go(&mut w, &mut at, &[ON; 119]));
        assert_eq!(w.stage, Stage::Running);
        go(&mut w, &mut at, &[ON]);
        assert_eq!(w.stage, Stage::GaveUp);
        w.go_on(Duration::from_secs(at));
        go(&mut w, &mut at, &[OFF; 3]);
        assert_eq!(w.stage, Stage::Off);
        // The time is up also when nothing can be seen.
        let (mut w, mut at) = (Watch::new(true, "a"), 0);
        go(&mut w, &mut at, &[Look::Failed; 120]);
        assert_eq!(w.stage, Stage::GaveUp);
    }

    #[test]
    fn qrd_power_watch_without_a_boot_id() {
        for (before, after) in [("", "b"), ("a", ""), ("", "")] {
            let (mut w, mut at) = (Watch::new(true, before), 0);
            go(&mut w, &mut at, &[ON; 12]);
            w.answer(after);
            assert_eq!(w.stage, Stage::Running);
            go(&mut w, &mut at, &[OFF; 3]);
            go(&mut w, &mut at, &[ON; 3]);
            w.answer(after);
            assert_eq!(w.stage, Stage::BackUnsure);
        }
    }
}
