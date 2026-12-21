//! One session's approval and what may be done under it (doc 38 B.5). No clock and no
//! session of its own, so that every way through it can be tested.
//!
//! 一个会话的批准状态，以及在它之下能做什么。时钟和会话状态都由调用方传入，每条路径都
//! 能单独测试。

use super::Fail;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

/// The question to the user goes away unanswered after this long.
pub const ASK_FOR: Duration = Duration::from_secs(180);
/// An approval outlives a lost connection by this long.
pub const RECONNECT_FOR: Duration = Duration::from_secs(60);
/// The user's own mouse and keyboard come first for this long.
pub const YIELD_FOR: Duration = Duration::from_secs(2);
/// More input than this is refused as `rate_limited`.
const INPUT_PER_SECOND: usize = 20;

/// Where an approval stands. It ends through `Change::End`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum State {
    Asking {
        since: Instant,
    },
    Active,
    Reconnecting {
        since: Instant,
    },
    /// The host shows its login screen: the user's turn.
    Login {
        since: Instant,
    },
}

/// The session as it is now.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    /// Connected and logged in to the host.
    pub live: bool,
    pub round: u32,
    /// Fingerprint of the host's key, empty if it has none.
    pub device: String,
    pub login_screen: bool,
}

/// The approval of one AI client for one session.
#[derive(Debug)]
pub struct Grant {
    /// The IPC connection of the AI client.
    pub client: u64,
    pub state: State,
    device: String,
    round: u32,
    pub actions: u32,
    user_at: Option<Instant>,
    inputs: VecDeque<Instant>,
}

/// What `observe` did; the caller acts on it.
#[derive(Debug, PartialEq)]
pub enum Change {
    None,
    /// The state is another one, and the approval goes on.
    State,
    /// Connected anew (`state` says as what): the host has to be told again, and pictures of
    /// the old connection are void.
    Resumed,
    End(&'static str),
}

impl Grant {
    pub fn ask(client: u64, now: Instant) -> Self {
        Self {
            client,
            state: State::Asking { since: now },
            device: String::new(),
            round: 0,
            actions: 0,
            user_at: None,
            inputs: VecDeque::new(),
        }
    }

    /// The user said yes. False when there was nothing to say yes to.
    ///
    /// 用户点了同意。只有正在询问、并且会话在线时才算数；同时记下设备指纹和连接次数，
    /// 以后重连要与它们比对。
    pub fn allow(&mut self, seen: &Seen, now: Instant) -> bool {
        if !matches!(self.state, State::Asking { .. }) || !seen.live {
            return false;
        }
        self.device = seen.device.clone();
        self.round = seen.round;
        self.state = Self::live_state(seen, now);
        true
    }

    fn live_state(seen: &Seen, now: Instant) -> State {
        if seen.login_screen {
            State::Login { since: now }
        } else {
            State::Active
        }
    }

    pub fn approved(&self) -> bool {
        !matches!(self.state, State::Asking { .. })
    }

    /// Compares the session with what was approved; the caller acts on the change.
    ///
    /// An approval ends when the question is not answered in `ASK_FOR`, when the connection stays
    /// away for `RECONNECT_FOR`, or when the host that comes back has another key or none.
    ///
    /// 把会话现状与批准时比对。以下情况批准作废：询问超时没有回答；断线太久没有恢复；
    /// 恢复后对方的设备指纹不同，或者没有指纹可比。
    pub fn observe(&mut self, seen: &Seen, now: Instant) -> Change {
        if let State::Asking { since } = self.state {
            if now - since >= ASK_FOR {
                return Change::End("expired");
            }
            if !seen.live {
                return Change::End("session_gone");
            }
            return Change::None;
        }
        if !seen.live {
            if let State::Reconnecting { since } = self.state {
                if now - since >= RECONNECT_FOR {
                    return Change::End("reconnect_timeout");
                }
                return Change::None;
            }
            self.state = State::Reconnecting { since: now };
            return Change::State;
        }
        // Also when the connection was away for less time than between two looks.
        if seen.round != self.round || matches!(self.state, State::Reconnecting { .. }) {
            if self.device.is_empty() || seen.device != self.device {
                return Change::End("other_device");
            }
            self.round = seen.round;
            self.state = Self::live_state(seen, now);
            return Change::Resumed;
        }
        let at_login = matches!(self.state, State::Login { .. });
        if at_login != seen.login_screen {
            self.state = Self::live_state(seen, now);
            return Change::State;
        }
        Change::None
    }

    pub fn user_input(&mut self, now: Instant) {
        self.user_at = Some(now);
    }

    pub fn user_active(&self, now: Instant) -> bool {
        self.user_at.is_some_and(|t| now - t < YIELD_FOR)
    }

    /// Whether `client` may look at the session now.
    ///
    /// 只有拿到批准的那个客户端能看；被控端停在登录界面、断线重连期间都不行。
    pub fn may_see(&self, client: u64) -> Result<(), Fail> {
        if client != self.client {
            return Err(Fail::new(
                "session_busy",
                "Another AI client operates this session.",
            ));
        }
        match self.state {
            State::Asking { .. } => Err(not_approved()),
            State::Active => Ok(()),
            State::Reconnecting { .. } => Err(Fail::new(
                "reconnecting",
                "The connection was lost and QRDesk is connecting again. Wait a few seconds and try again; take a new screenshot then.",
            )),
            State::Login { .. } => Err(Fail::new(
                "login_screen",
                "The remote computer shows its login screen, which you may not see or operate. Ask the user to log in, then try again.",
            )),
        }
    }

    /// Whether an input may go out now; counts it if so.
    ///
    /// 在 `may_see` 之外再加两条：用户刚动过键鼠时让用户先用；每秒的操作数有上限。
    pub fn may_act(&mut self, client: u64, now: Instant) -> Result<(), Fail> {
        self.may_see(client)?;
        if self.user_active(now) {
            return Err(Fail::new(
                "user_active",
                "The user is using the remote computer's mouse or keyboard. Wait a few seconds, then take a new screenshot.",
            ));
        }
        while self
            .inputs
            .front()
            .is_some_and(|t| now - *t >= Duration::from_secs(1))
        {
            self.inputs.pop_front();
        }
        if self.inputs.len() >= INPUT_PER_SECOND {
            return Err(Fail::new(
                "rate_limited",
                "Too many actions in one second. Wait a second and try again.",
            ));
        }
        self.inputs.push_back(now);
        self.actions += 1;
        Ok(())
    }
}

pub fn not_approved() -> Fail {
    Fail::new(
        "not_approved",
        "The user has not approved this session. Call attach_session first.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: u64 = 1;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn seen(live: bool, round: u32) -> Seen {
        Seen {
            live,
            round,
            device: "key".to_owned(),
            login_screen: false,
        }
    }

    fn active(t: Instant) -> Grant {
        let mut g = Grant::ask(C, t);
        assert!(g.allow(&seen(true, 1), t));
        assert_eq!(g.state, State::Active);
        g
    }

    fn code(r: Result<(), Fail>) -> &'static str {
        r.map_or_else(|f| f.code, |_| "")
    }

    #[test]
    fn qrd_mcp_grant_asking() {
        let t = Instant::now();
        let mut g = Grant::ask(C, t);
        assert_eq!(code(g.may_see(C)), "not_approved");
        assert_eq!(code(g.may_act(C, t)), "not_approved");
        assert_eq!(g.observe(&seen(true, 1), t + s(179)), Change::None);
        assert_eq!(
            g.observe(&seen(true, 1), t + s(180)),
            Change::End("expired")
        );
        // The connection went while the question was open: nothing is approved.
        let mut g = Grant::ask(C, t);
        assert!(!g.allow(&seen(false, 1), t));
        assert_eq!(g.observe(&seen(false, 1), t), Change::End("session_gone"));
        // A second yes changes nothing.
        let mut g = active(t);
        assert!(!g.allow(&seen(true, 1), t));
    }

    #[test]
    fn qrd_mcp_grant_reconnect() {
        let t = Instant::now();
        let mut g = active(t);
        assert_eq!(g.observe(&seen(false, 2), t), Change::State);
        assert_eq!(code(g.may_see(C)), "reconnecting");
        assert_eq!(g.observe(&seen(false, 2), t + s(59)), Change::None);
        assert_eq!(g.observe(&seen(true, 3), t + s(59)), Change::Resumed);
        assert_eq!(code(g.may_see(C)), "");
        // Every loss has a minute of its own.
        assert_eq!(g.observe(&seen(false, 4), t + s(70)), Change::State);
        assert_eq!(
            g.observe(&seen(false, 4), t + s(130)),
            Change::End("reconnect_timeout")
        );
        // So short that it was not seen: the new round tells.
        let mut g = active(t);
        assert_eq!(g.observe(&seen(true, 2), t), Change::Resumed);
        assert_eq!(g.observe(&seen(true, 2), t), Change::None);
    }

    #[test]
    fn qrd_mcp_grant_is_for_one_device() {
        let t = Instant::now();
        let mut g = active(t);
        let mut other = seen(true, 2);
        other.device = "other".to_owned();
        assert_eq!(g.observe(&other, t), Change::End("other_device"));
        // Without a key nobody can tell whether it is the same one.
        let mut g = Grant::ask(C, t);
        let mut plain = seen(true, 1);
        plain.device.clear();
        assert!(g.allow(&plain, t));
        plain.round = 2;
        assert_eq!(g.observe(&plain, t), Change::End("other_device"));
    }

    #[test]
    fn qrd_mcp_grant_login_screen() {
        let t = Instant::now();
        let mut login = seen(true, 1);
        login.login_screen = true;
        let mut g = Grant::ask(C, t);
        assert!(g.allow(&login, t));
        assert_eq!(code(g.may_see(C)), "login_screen");
        assert_eq!(code(g.may_act(C, t)), "login_screen");
        // Logging in changes the session on the host: connected again, without the login screen.
        assert_eq!(g.observe(&seen(false, 1), t), Change::State);
        assert_eq!(g.observe(&seen(true, 2), t), Change::Resumed);
        assert_eq!(g.state, State::Active);
        // Windows: the same connection goes on.
        login.round = 2;
        assert_eq!(g.observe(&login, t), Change::State);
        assert_eq!(code(g.may_see(C)), "login_screen");
        assert_eq!(g.observe(&seen(true, 2), t), Change::State);
        assert_eq!(code(g.may_see(C)), "");
    }

    #[test]
    fn qrd_mcp_grant_limits() {
        let t = Instant::now();
        let mut g = active(t);
        assert_eq!(code(g.may_see(2)), "session_busy");
        for _ in 0..INPUT_PER_SECOND {
            assert_eq!(code(g.may_act(C, t)), "");
        }
        assert_eq!(code(g.may_act(C, t)), "rate_limited");
        assert_eq!(code(g.may_act(C, t + s(1))), "");
        assert_eq!(g.actions as usize, INPUT_PER_SECOND + 1);
        g.user_input(t + s(2));
        assert_eq!(code(g.may_act(C, t + s(3))), "user_active");
        assert_eq!(code(g.may_see(C)), "");
        assert_eq!(code(g.may_act(C, t + s(4))), "");
    }
}
