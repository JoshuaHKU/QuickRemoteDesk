//! When a program of the user tries to reach `--server` again, what it writes to its log about that, and
//! what the main window says (doc 89a A6).
//!
//! On Windows the service serves the session of the screen. After Remote Desktop has disconnected, this one
//! is no longer it: `--server` runs in another session and refuses the main window and the tray here.
//! Both used to try every second and to write an error every time, for hours.
//!
//! 用户的程序何时再去连接 `--server`、写什么日志、主窗口显示什么（文档 89a A6）。
//!
//! Windows 上，后台服务的是本机屏幕所在的会话。远程桌面断开后就不再是本会话：`--server` 在另一个会话里运行，会拒绝这里
//! 的主窗口和托盘。以前两者每秒重试一次，每次写一行错误，可以持续几个小时。

use hbb_common::log;
use std::{
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Also the interval at which the callers look.
const EVERY: Duration = Duration::from_secs(1);
/// So many refusals in a row before it is tried less often, and so many more before `SELDOM`.
const OFTEN: u32 = 10;
const LESS: Duration = Duration::from_secs(2);
const SELDOM: Duration = Duration::from_secs(5);
/// While this session is disconnected, in case that was judged wrongly. Below the minute after which
/// `--server` takes a refusal for a new affair (`RefusalLog` in `ipc/auth.rs`).
///
/// 本会话已断开时仍隔这么久试一次，以防判断有误。要短于 `--server` 把拒绝当作“新的一次”的一分钟
/// （`ipc/auth.rs` 的 `RefusalLog`）。
const AWAY: Duration = Duration::from_secs(45);
/// What lasts no longer than this has no line of its own, only the one when it is over.
const BRIEF: Duration = Duration::from_secs(3);

/// How one attempt ended.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Seen {
    /// Connected, and closed by the other side without any answer.
    Refused,
    /// Nobody there, or gone after it had answered.
    NoServer,
    /// It answers.
    Talked,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Why {
    Ok,
    /// Nobody is there: it is starting, or being replaced.
    Starting,
    /// For a reason that is not known: this program may be of another version.
    Refused,
    /// It certainly serves another login session.
    OtherSession,
    /// This session is disconnected.
    Away,
}

pub struct Wait {
    why: Why,
    /// Since when, and what the log says.
    changed: Instant,
    said: Why,
    /// The last answer, and the attempts that were refused after it.
    since: Instant,
    refused: u32,
    talked: bool,
    /// Refused in a row, for the interval.
    streak: u32,
    next: Instant,
    active: bool,
    /// It was in another session when that was last known, and has not answered since.
    elsewhere: bool,
    /// The connection there is: whether it has answered, and whether the server is in another session.
    link: Option<(bool, Option<bool>)>,
}

impl Wait {
    pub fn new(now: Instant) -> Self {
        Self {
            why: Why::Starting,
            changed: now,
            said: Why::Ok,
            since: now,
            refused: 0,
            talked: false,
            streak: 0,
            next: now,
            active: true,
            elsewhere: false,
            link: None,
        }
    }

    pub fn why(&self) -> Why {
        self.why
    }

    fn set(&mut self, now: Instant, why: Why) {
        if self.why != why {
            self.why = why;
            self.changed = now;
        }
    }

    /// Whether to connect now. Asked every second. `session_active`: this login session is in use, or that
    /// is not known.
    fn may_try(&mut self, now: Instant, session_active: bool) -> bool {
        if session_active != self.active {
            self.active = session_active;
            self.streak = 0;
            self.next = if session_active { now } else { now + AWAY };
        }
        if !session_active {
            self.set(now, Why::Away);
        }
        now >= self.next
    }

    /// `other_session`: whether the server runs in another login session; None: not known.
    fn connected(&mut self, other_session: Option<bool>) {
        self.link = Some((false, other_session));
    }

    /// A message came. Whether it is the first of this connection.
    fn answered(&mut self, now: Instant) -> bool {
        match &mut self.link {
            Some((talked @ false, _)) => *talked = true,
            _ => return false,
        }
        self.seen(now, Seen::Talked, None);
        true
    }

    /// The attempt is over: the connection is closed, or there was none.
    fn closed(&mut self, now: Instant) {
        match self.link.take() {
            Some((false, other_session)) => self.seen(now, Seen::Refused, other_session),
            _ => self.seen(now, Seen::NoServer, None),
        }
    }

    /// One turn of a caller's loop, once a second: the connection, if it is time for one and there is a
    /// server. `connect` is not started before its time. The caller reads from the connection, hands every
    /// result to `received`, and drops it after an error.
    ///
    /// 调用者循环的一次，每秒一次：该连接并且后台在时，返回连接。没到时间不会开始 `connect`。调用者从连接读取，把每个结果
    /// 交给 `received`，出错后丢弃连接。
    pub async fn connect<C, E>(
        &mut self,
        now: impl Fn() -> Instant,
        session_active: bool,
        connect: impl Future<Output = Result<C, E>>,
        other_session: impl FnOnce(&C) -> Option<bool>,
    ) -> Option<C> {
        if !self.may_try(now(), session_active) {
            return None;
        }
        match connect.await {
            Ok(c) => {
                self.connected(other_session(&c));
                Some(c)
            }
            Err(_) => {
                self.closed(now());
                None
            }
        }
    }

    /// What came from the connection. Whether `why` is to be told now: it is the first answer.
    pub fn received<T, E>(&mut self, now: Instant, res: &Result<Option<T>, E>) -> bool {
        match res {
            Ok(Some(_)) => self.answered(now),
            Ok(None) => false,
            Err(_) => {
                self.closed(now);
                false
            }
        }
    }

    /// Writes the line that is due, if any.
    pub fn log(&mut self) {
        if let Some(line) = self.line(Instant::now()) {
            match self.why {
                Why::Ok => log::info!("{line}"),
                _ => log::warn!("{line}"),
            }
        }
    }

    fn seen(&mut self, now: Instant, what: Seen, other_session: Option<bool>) {
        // The number of its session cannot always be read. Once it was another one, it stays that until the
        // server answers or is certainly in this one: the window and the log must not go back and forth.
        // 会话号不是每次都能取到。取到过一次“在别的会话”，就保持到后台应答或明确在本会话为止：文案和日志不能来回跳。
        self.elsewhere = match (what, other_session) {
            (Seen::Talked, _) => false,
            (_, known) => known.unwrap_or(self.elsewhere),
        };
        let why = match (what, self.elsewhere) {
            (Seen::Talked, _) => Why::Ok,
            _ if !self.active => Why::Away,
            (Seen::NoServer, _) => Why::Starting,
            (Seen::Refused, true) => Why::OtherSession,
            (Seen::Refused, false) => Why::Refused,
        };
        if self.why == Why::Ok && why != Why::Ok {
            self.since = now;
            self.refused = 0;
        }
        self.streak = match what {
            Seen::Refused => self.streak.saturating_add(1),
            _ => 0,
        };
        self.refused += (what == Seen::Refused) as u32;
        self.set(now, why);
        self.next = now
            + match self.streak {
                _ if !self.active => AWAY,
                n if n <= OFTEN => EVERY,
                n if n <= 2 * OFTEN => LESS,
                _ => SELDOM,
            };
    }

    /// Once for every change that lasts, and once when it is over.
    fn line(&mut self, now: Instant) -> Option<String> {
        if self.why == Why::Ok {
            // The first answer is no news, unless it took long.
            let first = !std::mem::replace(&mut self.talked, true);
            let quiet = self.said == Why::Ok && (first || self.since == self.changed);
            self.said = Why::Ok;
            let lasted = self.changed.saturating_duration_since(self.since).as_secs();
            // Said once.
            self.since = self.changed;
            if quiet {
                return None;
            }
            return Some(format!(
                "The background program answers again after {lasted} s; it refused {} times",
                self.refused
            ));
        }
        if self.why == self.said || now.saturating_duration_since(self.changed) < BRIEF {
            return None;
        }
        self.said = self.why;
        let what = match self.why {
            Why::Refused => "it refuses this program",
            Why::OtherSession => "it serves another login session of this computer",
            Why::Away => "this login session is disconnected; trying rarely",
            Why::Starting | Why::Ok => "it does not run",
        };
        Some(format!("No connection to the background program: {what}"))
    }
}

/// Whether the server is in another session than this program: only if both are known.
pub fn is_other_session(server: Option<u32>, own: Option<u32>) -> Option<bool> {
    Some(server? != own?)
}

/// Whether this login session is in use. True if that cannot be found out, and off Windows.
pub fn session_active() -> bool {
    #[cfg(windows)]
    return crate::platform::windows::qrd_session_active().unwrap_or(true);
    #[cfg(not(windows))]
    true
}

/// `Why` of the connection that fetches the state for the windows of this process.
static NOW: Mutex<Why> = Mutex::new(Why::Starting);

pub fn publish(why: Why) {
    *NOW.lock().unwrap() = why;
}

/// `--server` would refuse a question now: one that is asked over and over is not worth a connection.
pub fn refused() -> bool {
    NOW.lock().unwrap().refuses()
}

/// `status` for the main window, with the reason if it is one to tell the user.
pub fn with_why(status: impl serde::Serialize) -> String {
    let why = *NOW.lock().unwrap();
    why.add_to(serde_json::to_value(status).unwrap_or_default())
        .to_string()
}

impl Why {
    fn refuses(self) -> bool {
        matches!(self, Why::Refused | Why::OtherSession | Why::Away)
    }

    fn add_to(self, mut status: serde_json::Value) -> serde_json::Value {
        if self == Why::OtherSession {
            status["why"] = "other_session".into();
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::futures::executor::block_on;

    const S: Duration = Duration::from_secs(1);

    /// Plays `secs` seconds with the steps of the callers' loops. `at` tells for each second whether the session is in use,
    /// and how an attempt would end. The seconds of the attempts, and the lines.
    fn play(
        wait: &mut Wait,
        start: Instant,
        secs: std::ops::Range<u32>,
        at: impl Fn(u32) -> (bool, Seen, Option<bool>),
    ) -> (Vec<u32>, Vec<String>) {
        let (mut tries, mut lines) = (vec![], vec![]);
        let mut connected = wait.why() == Why::Ok;
        for s in secs {
            let now = start + S * s;
            let (active, end, other) = at(s);
            if connected {
                // It is read from until it breaks; a second later it is tried again.
                let res = if end == Seen::Talked {
                    Ok(Some(()))
                } else {
                    Err(())
                };
                assert!(!wait.received(now, &res));
                connected = res.is_ok();
            } else {
                let there = async {
                    tries.push(s);
                    if end == Seen::NoServer {
                        Err(())
                    } else {
                        Ok(other)
                    }
                };
                if block_on(wait.connect(|| now, active, there, |other| *other)).is_some() {
                    connected = end == Seen::Talked;
                    let res = if connected { Ok(Some(())) } else { Err(()) };
                    assert!(!wait.received::<(), ()>(now, &Ok(None)));
                    assert_eq!(wait.received(now, &res), connected);
                }
            }
            lines.extend(wait.line(now));
        }
        (tries, lines)
    }

    const OK: (bool, Seen, Option<bool>) = (true, Seen::Talked, None);

    #[test]
    fn qrd_wait_refused_it_tries_less_often() {
        let start = Instant::now();
        let mut wait = Wait::new(start);
        let (tries, lines) = play(&mut wait, start, 0..60, |_| (true, Seen::Refused, None));
        let gaps: Vec<_> = tries.windows(2).map(|t| t[1] - t[0]).collect();
        assert_eq!(gaps[..10], [1; 10]);
        assert_eq!(gaps[10..20], [2; 10]);
        assert!(gaps[20..].iter().all(|g| *g == 5), "{gaps:?}");
        assert_eq!(wait.why(), Why::Refused);
        assert_eq!(lines.len(), 1, "{lines:?}");
        // From the beginning after an answer.
        let (tries, lines) = play(&mut wait, start, 60..80, |s| match s {
            70.. => (true, Seen::Refused, None),
            _ => OK,
        });
        assert!(
            tries.ends_with(&[71, 72, 73, 74, 75, 76, 77, 78, 79]),
            "{tries:?}"
        );
        assert!(
            lines[0].contains("answers again") && lines.len() == 2,
            "{lines:?}"
        );
    }

    #[test]
    fn qrd_wait_for_a_server_that_starts_is_not_drawn_out() {
        let start = Instant::now();
        let mut wait = Wait::new(start);
        let (tries, lines) = play(&mut wait, start, 0..600, |_| (true, Seen::NoServer, None));
        assert_eq!((tries.len(), lines.len()), (600, 1));
        assert_eq!(wait.why(), Why::Starting);
        // Nor for one that is replaced after it has refused for long.
        let mut wait = Wait::new(start);
        play(&mut wait, start, 0..60, |_| (true, Seen::Refused, None));
        let (tries, _) = play(&mut wait, start, 60..80, |_| (true, Seen::NoServer, None));
        assert!(tries.len() >= 15, "{tries:?}");
        assert_eq!(wait.why(), Why::Starting);
        // A short break has one line, the usual start none.
        let mut wait = Wait::new(start);
        let brief = |s| match s {
            1 | 50 | 51 => (true, Seen::NoServer, None),
            _ => OK,
        };
        let (_, lines) = play(&mut wait, start, 0..100, brief);
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn qrd_wait_only_a_session_known_to_be_another_is_told() {
        let now = Instant::now();
        for (server, own, why) in [
            (Some(2), Some(1), Why::OtherSession),
            (Some(1), Some(1), Why::Refused),
            (None, Some(1), Why::Refused),
            (Some(2), None, Why::Refused),
        ] {
            let mut wait = Wait::new(now);
            assert!(wait.may_try(now, true));
            wait.connected(is_other_session(server, own));
            wait.closed(now);
            assert_eq!(wait.why(), why, "{server:?} {own:?}");
        }
    }

    /// Its session cannot be read every time: one line, one text.
    #[test]
    fn qrd_wait_another_session_stays_while_it_is_not_known() {
        let start = Instant::now();
        let mut wait = Wait::new(start);
        let refused = |other| (true, Seen::Refused, other);
        let (_, lines) = play(&mut wait, start, 0..100, |s| {
            refused((s / 10 % 2 == 0).then_some(true))
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(wait.why(), Why::OtherSession);
        // Also after it was gone for a while.
        play(&mut wait, start, 100..120, |s| match s {
            0..=110 => (true, Seen::NoServer, None),
            _ => refused(None),
        });
        assert_eq!(wait.why(), Why::OtherSession);
        // Certainly this session, or an answer.
        for end in [refused(Some(false)), OK] {
            let mut wait = Wait::new(start);
            play(&mut wait, start, 0..5, |_| refused(Some(true)));
            assert_eq!(wait.why(), Why::OtherSession);
            play(&mut wait, start, 5..10, |s| {
                if s < 8 {
                    end
                } else {
                    refused(None)
                }
            });
            assert_eq!(wait.why(), Why::Refused, "{end:?}");
        }
    }

    /// Doc 89a T10, what happened on a computer: Remote Desktop disconnects, almost three hours later the
    /// session is in use again.
    #[test]
    fn qrd_wait_three_hours_away_cost_little() {
        const BACK: u32 = 3 * 3600;
        let start = Instant::now();
        let mut wait = Wait::new(start);
        let (tries, lines) = play(&mut wait, start, 0..BACK + 60, |s| match s {
            0..=9 => OK,
            // The server goes a moment before the session is seen to be disconnected.
            10 => (true, Seen::NoServer, None),
            // The service takes a second to come back.
            _ if s < BACK => (false, Seen::Refused, Some(true)),
            _ if s < BACK + 2 => (true, Seen::Refused, Some(true)),
            _ => OK,
        });
        assert!(tries.len() <= 260, "{}", tries.len());
        assert!(lines.len() <= 4, "{lines:?}");
        assert!(
            lines.last().unwrap().contains("answers again after 107"),
            "{lines:?}"
        );
        let last = &tries[tries.len() - 3..];
        assert_eq!(last, [BACK, BACK + 1, BACK + 2]);
        // Still tried now and then, in case the session is in use after all.
        assert!(tries[1..tries.len() - 3]
            .windows(2)
            .all(|t| t[1] - t[0] == 45));
        assert_eq!(wait.why(), Why::Ok);
    }

    #[test]
    fn qrd_wait_the_window_hears_of_another_session_only() {
        let status = serde_json::json!({ "status_num": -1 });
        for (why, asks, told) in [
            (Why::Starting, true, false),
            (Why::Refused, false, false),
            (Why::Away, false, false),
            (Why::OtherSession, false, true),
            (Why::Ok, true, false),
        ] {
            assert_eq!(why.refuses(), !asks, "{why:?}");
            let status = why.add_to(status.clone());
            assert_eq!(status["status_num"], -1);
            assert_eq!(status.get("why").is_some(), told, "{why:?}");
        }
    }
}
