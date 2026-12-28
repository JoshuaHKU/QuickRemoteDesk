//! What a port forward or RDP session is doing.
//!
//! Such a session has no connection of its own: it listens on local ports, and
//! every program that connects there gets its own connection to the device. So
//! `ConnectionRoundState` cannot say whether it is over; this counts instead.
//!
//! 端口转发 / RDP 会话自己没有连接：它监听本地端口，每个连进来的程序各建一条到对方的连接。
//! 因此 `ConnectionRoundState` 说不出它是否已结束，由这里计数判断。
//!
//! The ports share one more thing: whose turn it is to log in, see [`Logins`].
//!
//! 各端口还共用一样东西：轮到谁登录，见 [`Logins`]。

use hbb_common::tokio::sync::watch;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

/// What [`TunnelState::name`] and [`TunnelState::again`] go by.
#[derive(Default)]
struct Counts {
    /// Connections being made, a password prompt included.
    attempts: usize,
    /// Connections that carry data.
    live: usize,
    /// The last attempt came to nothing.
    failed: bool,
    /// At least one connection carried data and ended.
    served: bool,
    /// Local ports no longer listened on, though the user did not remove them.
    lost: BTreeSet<i32>,
}

/// One per connection round, so that leftovers of an old round count nowhere.
///
/// 每轮连接一份，旧一轮的残余不会算到新一轮里。
#[derive(Clone, Default)]
pub struct TunnelState(Arc<Mutex<Counts>>, Logins);

/// What connecting again has to do.
#[derive(Debug, PartialEq)]
pub enum Again {
    /// The ports are listened on: the next local connection tries again.
    Nothing,
    /// Start the RDP program again on the same local port.
    NewRdp,
    /// Listen again.
    Restart,
}

impl TunnelState {
    /// A local program connected. Failed unless `Attempt::live` is called.
    pub fn attempt(&self) -> Attempt {
        self.0.lock().unwrap().attempts += 1;
        Attempt(Some(self.clone()))
    }

    pub fn logins(&self) -> &Logins {
        &self.1
    }

    /// The port cannot be listened on any more, though the user wants it: connecting again has to
    /// open it anew.
    pub fn listener_lost(&self, port: i32) {
        self.0.lock().unwrap().lost.insert(port);
    }

    /// The user removed this port, or adds it again: what became of it before is over.
    pub fn forget_port(&self, port: i32) {
        self.0.lock().unwrap().lost.remove(&port);
    }

    /// For the window, in the words of `ConnectionRoundState::qrd_name`. A
    /// tunnel that waits for a local program is "connected". An RDP session
    /// whose window was closed is over; a tunnel nobody uses is not.
    ///
    /// 给窗口看的状态，用词同 `ConnectionRoundState::qrd_name`。等待本地程序连入的转发算
    /// “已连接”；远程桌面窗口关掉的 RDP 算已结束，暂时没人用的转发不算。
    pub fn name(&self, rdp: bool) -> &'static str {
        let c = self.0.lock().unwrap();
        if c.attempts > 0 {
            "connecting"
        } else if c.live == 0 && (c.failed || !c.lost.is_empty() || (rdp && c.served)) {
            "disconnected"
        } else {
            "connected"
        }
    }

    /// Never cuts a connection that carries data or is being made.
    pub fn again(&self, rdp: bool) -> Again {
        let c = self.0.lock().unwrap();
        if c.attempts > 0 {
            Again::Nothing
        } else if !c.lost.is_empty() {
            if c.live == 0 {
                Again::Restart
            } else {
                Again::Nothing
            }
        } else if rdp {
            Again::NewRdp
        } else {
            Again::Nothing
        }
    }
}

/// A connection being made. Counts as failed when dropped without [`Attempt::live`] or
/// [`Attempt::cancel`], so that no way out of the login can forget to say so.
///
/// 正在建立的连接。没有调用 [`Attempt::live`] 或 [`Attempt::cancel`] 就释放时算失败，登录过程从哪里
/// 退出都不会漏记。
pub struct Attempt(Option<TunnelState>);

impl Attempt {
    /// The user closed the session or removed this port: not a failure.
    ///
    /// 用户关闭了会话或删除了这个端口，不算失败。
    pub fn cancel(mut self) {
        if let Some(state) = self.0.take() {
            state.0.lock().unwrap().attempts -= 1;
        }
    }

    /// The device let it in; the tunnel carries data from now on.
    pub fn live(mut self) -> Live {
        let state = self.0.take().unwrap_or_default();
        {
            let mut c = state.0.lock().unwrap();
            c.attempts = c.attempts.saturating_sub(1);
            c.live += 1;
            c.failed = false;
        }
        Live(state)
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            let mut c = state.0.lock().unwrap();
            c.attempts -= 1;
            c.failed = true;
        }
    }
}

/// A connection that carries data, as long as this is held.
pub struct Live(TunnelState);

impl Live {
    /// The device stopped answering: with no other connection left, the session is over.
    pub fn lost(self) {
        self.0 .0.lock().unwrap().failed = true;
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let mut c = self.0 .0.lock().unwrap();
        c.live -= 1;
        c.served = true;
    }
}

/// What became of the last password tried.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Verdict {
    /// One port has sent it and waits for the answer.
    Trying,
    Good,
    /// The device said so. No other failure counts as this: the others may still use it.
    ///
    /// 对方明确说密码错。别的失败都不算，其余端口仍可使用这个密码。
    Wrong,
    /// The device takes no more passwords for now.
    Later,
    /// No answer about the password (or nothing was tried yet).
    #[default]
    Open,
}

/// Several ports may wait for the password at once, but it is typed once, and the device counts
/// every wrong one and locks after a few. So one port tries it; the others wait and use it only
/// after the device accepted it. A saved password goes the same way.
///
/// 几个端口可能同时在等密码，而用户只输一次；对方会累计输错的次数，几次之后锁定。所以由一个端口先试，
/// 其余的等着，对方接受之后才用同一个密码登录。保存的密码也一样。
#[derive(Clone)]
pub struct Logins(Arc<(Mutex<u64>, watch::Sender<(u64, Verdict)>)>);

impl Default for Logins {
    fn default() -> Self {
        Self(Arc::new((
            Mutex::new(0),
            watch::channel((0, Verdict::Open)).0,
        )))
    }
}

/// What a port has to do with a password.
pub enum Claim {
    /// Send it. With a [`Turn`], tell the others how it went.
    Send(Option<Turn>),
    /// Another port is trying it.
    Wait,
    /// The device refused it, or the user has typed another one since.
    Drop,
    /// The device does not want to hear any now.
    Later,
}

impl Logins {
    /// A number for a login just typed, the same for every port that gets it.
    pub fn next_id(&self) -> u64 {
        let mut last = self.0 .0.lock().unwrap();
        *last += 1;
        *last
    }

    /// For the ports that wait: changes whenever a verdict does.
    pub fn watch(&self) -> watch::Receiver<(u64, Verdict)> {
        self.0 .1.subscribe()
    }

    #[cfg(test)]
    pub fn verdict(&self) -> Verdict {
        self.0 .1.borrow().1
    }

    /// Asks what to do with the password typed as number `id`. At most one port gets a [`Turn`] for
    /// it, decided and noted in one step. A number older than the last one tried is dropped: the
    /// user has typed another password since.
    ///
    /// 询问编号为 `id` 的输入密码该怎么用。最多一个端口拿到 [`Turn`]，判断和登记在同一步完成。编号比最近
    /// 试过的旧就丢弃：用户已另外输入了密码。
    pub fn claim(&self, id: u64) -> Claim {
        let mut claim = Claim::Drop;
        self.0 .1.send_if_modified(|now| {
            if id < now.0 {
                return false;
            }
            claim = match now.1 {
                Verdict::Trying if id == now.0 => Claim::Wait,
                Verdict::Good if id == now.0 => Claim::Send(None),
                Verdict::Wrong if id == now.0 => Claim::Drop,
                Verdict::Later if id == now.0 => Claim::Later,
                _ => {
                    *now = (id, Verdict::Trying);
                    Claim::Send(Some(Turn(self.clone(), id)))
                }
            };
            matches!(claim, Claim::Send(Some(_)))
        });
        claim
    }

    /// For the password that is used without asking: a saved one, or the last one typed.
    /// `waited`: this connection was waiting for the verdict. `given`: there is a new one.
    ///
    /// 不询问就使用的密码：保存的，或最近一次输入的。`waited`：这条连接一直在等结果；`given`：
    /// 用户另给了新的密码。
    pub fn claim_saved(&self, waited: bool, given: bool) -> Claim {
        let mut claim = Claim::Drop;
        self.0 .1.send_if_modified(|now| {
            claim = match now.1 {
                Verdict::Trying => Claim::Wait,
                Verdict::Good => Claim::Send(None),
                Verdict::Wrong if !given => Claim::Drop,
                Verdict::Later if waited => Claim::Later,
                _ => {
                    now.1 = Verdict::Trying;
                    Claim::Send(Some(Turn(self.clone(), now.0)))
                }
            };
            matches!(claim, Claim::Send(Some(_)))
        });
        claim
    }

    /// Only for the login being tried now: a late answer about an older one changes nothing.
    ///
    /// 只对当前正在试的那次登录有效；旧登录迟到的结果不改变任何东西。
    fn settle(&self, id: u64, verdict: Verdict) {
        self.0 .1.send_if_modified(|now| {
            let mine = *now == (id, Verdict::Trying);
            if mine {
                now.1 = verdict;
            }
            mine
        });
    }
}

/// Held by the port that tries a login. Dropped without an answer, it leaves the turn to another.
///
/// 由正在尝试登录的端口持有；没有结果就释放时，让给别的端口。
pub struct Turn(Logins, u64);

impl Turn {
    /// What the device said. The other ports go by it at once.
    pub fn settle(self, verdict: Verdict) {
        self.0.settle(self.1, verdict);
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.settle(self.1, Verdict::Open);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_tunnel_waiting_is_not_over() {
        let s = TunnelState::default();
        assert_eq!((s.name(false), s.name(true)), ("connected", "connected"));
        assert_eq!(s.again(false), Again::Nothing);
    }

    #[test]
    fn qrd_tunnel_failed_attempt_is_over_until_one_works() {
        let s = TunnelState::default();
        let a = s.attempt();
        assert_eq!(s.name(false), "connecting");
        assert_eq!(s.again(true), Again::Nothing);
        drop(a);
        assert_eq!(s.name(false), "disconnected");
        // It still listens, so nothing has to be torn down.
        assert_eq!(s.again(false), Again::Nothing);
        assert_eq!(s.again(true), Again::NewRdp);
        let live = s.attempt().live();
        assert_eq!(s.name(false), "connected");
        drop(live);
        assert_eq!(s.name(false), "connected");
    }

    #[test]
    fn qrd_tunnel_cancelled_attempt_is_no_failure() {
        let s = TunnelState::default();
        s.attempt().cancel();
        assert_eq!(s.name(false), "connected");
        assert_eq!(s.again(false), Again::Nothing);
    }

    #[test]
    fn qrd_tunnel_closed_rdp_window_is_over() {
        let s = TunnelState::default();
        drop(s.attempt().live());
        assert_eq!(s.name(true), "disconnected");
        assert_eq!(s.again(true), Again::NewRdp);
    }

    #[test]
    fn qrd_tunnel_lost_port_restarts_but_cuts_nothing() {
        let s = TunnelState::default();
        let live = s.attempt().live();
        s.listener_lost(1);
        s.listener_lost(2);
        assert_eq!(s.name(false), "connected");
        assert_eq!(s.again(false), Again::Nothing);
        drop(live);
        s.forget_port(1);
        assert_eq!(s.name(false), "disconnected");
        assert_eq!(s.again(false), Again::Restart);
        assert_eq!(s.again(true), Again::Restart);
        // The user removed the last one that had failed.
        s.forget_port(2);
        assert_eq!(s.name(false), "connected");
        assert_eq!(s.again(false), Again::Nothing);
    }

    #[test]
    fn qrd_tunnel_lost_connection_is_over() {
        let s = TunnelState::default();
        let (a, b) = (s.attempt().live(), s.attempt().live());
        a.lost();
        // Another one still works.
        assert_eq!(s.name(false), "connected");
        b.lost();
        assert_eq!(s.name(false), "disconnected");
        drop(s.attempt().live());
        assert_eq!(s.name(false), "connected");
    }

    fn turn(c: Claim) -> Turn {
        match c {
            Claim::Send(Some(t)) => t,
            _ => panic!("not this port's turn"),
        }
    }

    #[test]
    fn qrd_login_is_tried_by_one_port() {
        let l = Logins::default();
        assert_eq!(l.verdict(), Verdict::Open);
        let id = l.next_id();
        let t = turn(l.claim(id));
        assert_eq!(l.verdict(), Verdict::Trying);
        assert!(matches!(l.claim(id), Claim::Wait));
        t.settle(Verdict::Wrong);
        assert!(matches!(l.claim(id), Claim::Drop));
        // Typed again: a new turn, and what the old one is about does not matter any more.
        let id2 = l.next_id();
        let t = turn(l.claim(id2));
        assert!(matches!(l.claim(id), Claim::Drop));
        t.settle(Verdict::Good);
        assert!(matches!(l.claim(id2), Claim::Send(None)));
        assert!(matches!(l.claim(id2), Claim::Send(None)));
    }

    #[test]
    fn qrd_login_turn_passes_on() {
        let l = Logins::default();
        let id = l.next_id();
        drop(turn(l.claim(id)));
        assert_eq!(l.verdict(), Verdict::Open);
        let late = turn(l.claim(id));
        // A newer login while this one is open: the old answer changes nothing.
        let newer = turn(l.claim(l.next_id()));
        late.settle(Verdict::Wrong);
        assert_eq!(l.verdict(), Verdict::Trying);
        newer.settle(Verdict::Good);
        assert_eq!(l.verdict(), Verdict::Good);
    }

    #[test]
    fn qrd_saved_password_is_tried_by_one_port() {
        let l = Logins::default();
        let t = turn(l.claim_saved(false, false));
        assert!(matches!(l.claim_saved(false, false), Claim::Wait));
        t.settle(Verdict::Wrong);
        assert!(matches!(l.claim_saved(true, false), Claim::Drop));
        // Given with "Connect" since then.
        drop(turn(l.claim_saved(false, true)));
        // No answer: the next one tries.
        let t = turn(l.claim_saved(true, false));
        // One typed meanwhile does not wait for it.
        let id = l.next_id();
        let typed = turn(l.claim(id));
        t.settle(Verdict::Good);
        assert!(matches!(l.claim(id), Claim::Wait));
        typed.settle(Verdict::Later);
        assert!(matches!(l.claim(id), Claim::Later));
        assert!(matches!(l.claim_saved(true, false), Claim::Later));
        // A connection made afterwards asks the device again.
        turn(l.claim_saved(false, false)).settle(Verdict::Good);
        assert!(matches!(l.claim_saved(false, false), Claim::Send(None)));
    }

    #[test]
    fn qrd_login_waiting_port_is_woken() {
        let l = Logins::default();
        let id = l.next_id();
        let t = turn(l.claim(id));
        let mut w = l.watch();
        w.borrow_and_update();
        assert!(!w.has_changed().unwrap());
        t.settle(Verdict::Good);
        assert!(w.has_changed().unwrap());
    }
}
