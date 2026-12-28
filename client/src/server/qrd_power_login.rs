//! Restart and shutdown without a session, the host's side of the connection (doc 72 §7.4).
//!
//! Such a request comes as a login, but never becomes one: the connection stays unauthorized for
//! as long as it lives, so pictures, input and files are out of reach, and no recent session, no
//! hand-over ticket and no prompt come of it. A password counts for nothing here. Every request
//! is judged anew from its own signature and the settings of this moment.
//!
//! 免会话重启、关机：被控端连接一侧（文档 72 §7.4）。
//!
//! 请求以登录的形式到来，但绝不会变成登录：连接自始至终不授权，拿不到画面、键鼠和文件，也不产生最近会话、
//! 交接票据和接受提示。密码在这里不起任何作用。每个请求都按它自己的签名和当时的设置重新判断。

use super::*;
use crate::qrd_power::{self as power, error, facts::Facts, gate, jobs};
use hbb_common::{
    message_proto::{
        option_message::BoolOption, qrd_power::Action, qrd_power_result::Status, QrdPower,
        QrdPowerResult,
    },
    tokio::sync::watch,
};

/// Warnings of refusals per device in ten minutes; more are only logged.
const MAX_ALARMS: usize = 5;
/// Counting down when somebody is logged in at the computer, and when nobody is.
const WAIT_SOMEBODY: u32 = power::MAX_COUNTDOWN;
const WAIT_NOBODY: u32 = 10;
/// From the end of the countdown until the last word on it: the service may take `SERVICE_WAIT` to
/// check the login data for FileVault, and a little to be reached.
///
/// 倒计时结束后最多多久才有最终结果：服务核对 FileVault 登录信息最长 `SERVICE_WAIT`，再加上连接的时间。
const LAST_WORD: Duration = Duration::from_secs(40);
/// Shorter in tests, which really wait.
const SECOND: Duration = Duration::from_millis(if cfg!(test) { 20 } else { 1000 });

fn valid_for() -> Duration {
    #[cfg(test)]
    return tests::VALID_FOR.with(|v| v.get());
    #[cfg(not(test))]
    power::VALID_FOR
}

/// The state of such a connection; one that has it is good for nothing else.
///
/// 这种连接的状态；有了它，连接就不能再作别的用途。
pub(super) struct Power {
    requests: u32,
    /// The countdown to report on: its request id and state.
    watched: Option<(Vec<u8>, watch::Receiver<jobs::State>)>,
}

/// The record that a connection was opened, which is only written once it is clear that it is not
/// one of these.
///
/// “连接已建立”的访问记录：确定不是电源连接之后才写。
#[derive(Default)]
pub(super) enum Audit {
    #[default]
    Written,
    Waiting(Value),
    Never,
}

/// A connection that has not said by then what it wants is recorded.
const AUDIT_AFTER: Duration = Duration::from_secs(5);

/// What the loop of the connection waits for. Never comes for one that has nothing to report.
pub(super) async fn event(power: &mut Option<Power>) -> jobs::State {
    let Some((_, rx)) = power.as_mut().and_then(|p| p.watched.as_mut()) else {
        return std::future::pending().await;
    };
    match rx.changed().await {
        Ok(()) => rx.borrow_and_update().clone(),
        Err(_) => std::future::pending().await,
    }
}

/// Whether this message is for `qrd_power_message`: every one on such a connection, and the
/// login that starts it.
pub(super) fn takes(power: &Option<Power>, msg: &Message) -> bool {
    power.is_some()
        || matches!(&msg.union, Some(message::Union::LoginRequest(lr))
            if matches!(lr.union, Some(login_request::Union::QrdPower(_))))
}

fn yes_no(v: Option<bool>) -> hbb_common::protobuf::EnumOrUnknown<BoolOption> {
    match v {
        Some(true) => BoolOption::Yes,
        Some(false) => BoolOption::No,
        None => BoolOption::NotSet,
    }
    .into()
}

impl Connection {
    /// `false` ends the connection.
    pub(super) async fn qrd_power_message(&mut self, msg: Message) -> bool {
        match msg.union {
            Some(message::Union::LoginRequest(mut lr)) => match lr.union.take() {
                Some(login_request::Union::QrdPower(mut p)) => {
                    let go_on = self.qrd_power_login(&lr, &mut p).await;
                    power::wipe(&mut p);
                    go_on
                }
                _ => {
                    log::warn!("#{} a login after a power request", self.inner.id());
                    self.qrd_power_goodbye().await
                }
            },
            Some(message::Union::TestDelay(t)) => {
                if !t.from_client {
                    self.last_test_delay = None;
                }
                true
            }
            _ => {
                let kind = Self::message_family(&msg);
                if self.qrd_early_messages.insert(kind) {
                    log::warn!("#{} {kind} on a power connection; ignored", self.inner.id());
                }
                true
            }
        }
    }

    /// Writes the record now, if it is still to be written.
    pub(super) fn qrd_audit_opened(&mut self) {
        if let Audit::Waiting(v) = &mut self.qrd_audit {
            let v = v.take();
            self.qrd_audit = Audit::Written;
            self.post_conn_audit(v);
        }
    }

    /// Once a second.
    pub(super) fn qrd_audit_tick(&mut self) {
        if self.qrd_opened.elapsed() >= AUDIT_AFTER {
            self.qrd_audit_opened();
        }
    }

    pub(super) fn qrd_audit_closed(&mut self) {
        self.qrd_audit_opened();
        if !matches!(self.qrd_audit, Audit::Never) {
            self.post_conn_audit(json!({
                "action": "close",
            }));
        }
    }

    async fn qrd_power_goodbye(&mut self) -> bool {
        self.send_login_error("Connection not allowed").await;
        sleep(1.).await;
        false
    }

    async fn qrd_power_login(&mut self, lr: &LoginRequest, p: &mut QrdPower) -> bool {
        if self.qrd_power.is_none() && !self.lr.my_id.is_empty() {
            log::warn!("#{} a power request after a login", self.inner.id());
            return self.qrd_power_goodbye().await;
        }
        let state = self.qrd_power.get_or_insert_with(|| Power {
            requests: 0,
            watched: None,
        });
        state.requests += 1;
        let requests = state.requests;
        if requests > power::MAX_REQUESTS {
            log::warn!("#{} too many power requests", self.inner.id());
            return self.qrd_power_goodbye().await;
        }
        // For the lists and the records, and nothing that could be a proof.
        // 供名单核对和记录使用，不含任何可当作凭证的内容。
        self.lr = LoginRequest {
            my_id: lr.my_id.clone(),
            my_name: lr.my_name.clone(),
            version: lr.version.clone(),
            ..Default::default()
        };
        if !self.check_id_whitelist().await || !self.check_qrd_blacklist_id().await {
            return false;
        }

        let requester = self.qrd_requester.clone();
        self.qrd_check_same_account(lr);
        let text = power::request_text(&lr.my_id, &Config::get_id(), &self.hash.challenge, p);
        let action = p.action.enum_value_or_default();
        let asker = gate::Asker {
            same_account: self.same_account,
            signed: requester
                .as_ref()
                .is_some_and(|(from, pk)| *from == lr.my_id && power::text_ok(pk, &p.sig, text)),
            // Taking back one's own order does no harm at any time.
            // 取消自己发出的请求，任何时候都没有害处。
            in_time: action == Action::Cancel || self.qrd_opened.elapsed() < valid_for(),
            encryption: self.stream.enc_version(),
            other_way_in: self.qrd_web.is_some()
                || self.qrd_lan_bind.is_some()
                || self.qrd_broker_resume,
        };
        if let Err(why) = gate::asker(&asker) {
            log::warn!("#{} power request refused: {asker:?}", self.inner.id());
            self.qrd_audit_opened();
            self.qrd_power_refuse(p, why, None).await;
            sleep(1.).await;
            return false;
        }

        // A device of the account that asks is no visitor who was turned away, which is how a
        // connection without a login looks in the records. What it does is recorded by the alarm.
        // 本账号的设备来询问，不是被拒绝的来访者，而记录里没有登录的连接就是那样显示的。它做了什么由告警
        // 记录。
        // Once it is recorded its end is too.
        // 如果已经写了开始，结束也要写。
        if matches!(self.qrd_audit, Audit::Waiting(_)) {
            self.qrd_audit = Audit::Never;
        }
        match action {
            Action::Cancel => self.qrd_power_cancel(p).await,
            action => {
                let mut settings = settings_now();
                settings.two_factor |= self.require_2fa.is_some();
                if let Err(why) = gate::settings(&settings) {
                    self.qrd_power_refuse(p, why, None).await;
                } else if action == Action::Query {
                    let facts = power::facts::gather(true).await;
                    log::info!("#{} power: asked by {}", self.inner.id(), self.lr.my_id);
                    self.qrd_power_answer(p, Status::Info, "", 0, Some(&facts))
                        .await;
                } else {
                    self.qrd_power_order(p, action == Action::Restart).await;
                }
            }
        }
        true
    }

    async fn qrd_power_order(&mut self, p: &mut QrdPower, restart: bool) {
        let facts = power::facts::gather(false).await;
        let known = Known::now(p.force);
        let now = computer_now(&facts);
        let action = p.action.enum_value_or_default();
        if let Err(why) = gate::now(&now, action, p.force, &p.expect_boot_id) {
            return self.qrd_power_refuse(p, why, Some(&facts)).await;
        }
        // A shutdown needs no password, and only a Mac can use one.
        // 关机用不到密码，而且只有 Mac 能用。
        if p.request_id.len() != 16
            || (p.auth_restart.is_some() && !(restart && cfg!(any(target_os = "macos", test))))
        {
            return self.qrd_power_refuse(p, error::UNSUPPORTED, None).await;
        }
        let order = jobs::Order {
            request_id: p.request_id.to_vec(),
            restart,
            from: self.lr.my_id.clone(),
            name: self.lr.my_name.clone(),
            ip: self.ip.clone(),
        };
        let wait = if facts.logged_in == Some(false) {
            WAIT_NOBODY
        } else {
            WAIT_SOMEBODY
        };
        match jobs::JOBS.begin(order.clone(), SECOND * wait) {
            Err(why) => self.qrd_power_refuse(p, why, None).await,
            Ok(jobs::Begin::Known(rx)) => {
                log::info!("#{} power: this request came before", self.inner.id());
                let state = rx.borrow().clone();
                let over = matches!(state, jobs::State::Cancelled(_));
                self.qrd_power_report(&p.request_id, state).await;
                if !over {
                    self.qrd_power_watch(&p.request_id, rx);
                }
            }
            Ok(jobs::Begin::Leaving) => {
                log::warn!("#{} power: this process exits", self.inner.id());
                self.qrd_power_answer(p, Status::Cancelled, "", 0, None)
                    .await;
            }
            // Sharing was stopped, or this process is being replaced, before there was a countdown to
            // cancel. Asked only now, when an end that comes later finds one.
            // 停止共享或本进程即将被替换时，还没有倒计时可取消。必须在开始之后才查：再晚的结束就能找到它了。
            Ok(jobs::Begin::New(_)) if qrd_ended_with_all(self.inner.id()).is_some() => {
                log::warn!("#{} power: all sessions were ended", self.inner.id());
                jobs::JOBS.cancel(&p.request_id, None);
                self.qrd_power_answer(p, Status::Cancelled, "", 0, None)
                    .await;
            }
            Ok(jobs::Begin::New(rx)) => {
                let creds = p.auth_restart.as_mut().map(|a| {
                    (
                        ipc::Secret(std::mem::take(&mut a.username)),
                        ipc::Secret(std::mem::take(&mut a.password)),
                    )
                });
                log::warn!(
                    "#{} {} in {wait} s, asked for by {} ({}) from {}, signed at {}{}",
                    self.inner.id(),
                    if restart { "restart" } else { "shutdown" },
                    order.from,
                    Self::qrd_for_log(&order.name),
                    order.ip,
                    p.time,
                    if p.force { ", although in use" } else { "" }
                );
                qrd_power_alarm(self.inner.id(), &order, action_of(&order), "accepted", "");
                self.qrd_power_watch(&p.request_id, rx.clone());
                self.qrd_power_answer(p, Status::Accepted, "", wait, None)
                    .await;
                tokio::spawn(count_down(self.inner.id(), order, known, rx, creds));
            }
        }
    }

    /// The answer is final, but for the refusals of somebody else's. Asked twice it is the same.
    async fn qrd_power_cancel(&mut self, p: &QrdPower) {
        // The order was carried out, and this is the next boot, which knows nothing of it.
        // 请求已经执行，现在是下一次开机，不知道有过那个请求。
        if !p.expect_boot_id.is_empty() && p.expect_boot_id != power::boot_id_here() {
            return self
                .qrd_power_answer(p, Status::Refused, error::STALE_BOOT, 0, None)
                .await;
        }
        // The 16 bytes also keep what is remembered small.
        if p.request_id.len() != 16 {
            return self.qrd_power_refuse(p, error::UNSUPPORTED, None).await;
        }
        let (status, why) = match jobs::JOBS.cancel(&p.request_id, Some(&self.lr.my_id)) {
            jobs::Stopped::Yes => (Status::Cancelled, ""),
            jobs::Stopped::Failed(why) => (Status::Failed, why),
            jobs::Stopped::TooLate => (Status::Refused, error::TOO_LATE),
            jobs::Stopped::No => (Status::Refused, error::IN_PROGRESS),
        };
        log::info!("#{} power: cancel: {status:?} {why}", self.inner.id());
        // Answered here and not by the watch as well. If it is too late there may still be a
        // failure to tell, on this connection too.
        // 这里已经答复，观察不再重复。如果来不及取消，之后仍可能要告知执行失败，新连接上也一样。
        let watched = (status == Status::Refused)
            .then(|| jobs::JOBS.follow(&p.request_id, &self.lr.my_id))
            .flatten();
        if let Some(state) = self.qrd_power.as_mut() {
            state.watched = watched.map(|rx| (p.request_id.to_vec(), rx));
        }
        self.qrd_power_answer(p, status, why, 0, None).await;
    }

    fn qrd_power_watch(&mut self, request_id: &[u8], rx: watch::Receiver<jobs::State>) {
        if let Some(state) = self.qrd_power.as_mut() {
            state.watched = Some((request_id.to_vec(), rx));
        }
    }

    /// From `event`: how the countdown went on.
    pub(super) async fn qrd_power_event(&mut self, state: jobs::State) {
        let id = self.qrd_power.as_ref().and_then(|p| p.watched.as_ref());
        if let Some(id) = id.map(|w| w.0.clone()) {
            let over = matches!(state, jobs::State::Cancelled(_));
            self.qrd_power_report(&id, state).await;
            // Only now, as an exit waits for this, see `Jobs::untold`. What was sent is on its way: a
            // session broker reads it before it sees that this process is gone.
            // 发出之后才放手，因为进程退出前在等它，见 `Jobs::untold`。已发出的不会丢：会话代理会先读完，再看到本进程
            // 已退出。
            if let Some(p) = self.qrd_power.as_mut().filter(|_| over) {
                p.watched = None;
            }
        }
    }

    /// Sharing was stopped, or this process is being replaced, which ends this connection: first what
    /// that made of the countdown, or the controller would only know that the connection broke.
    ///
    /// 停止共享或本进程被替换会结束本连接：先告知倒计时的结果，否则控制端只知道连接断了。
    pub(super) async fn qrd_power_last_word(&mut self) {
        let watched = self.qrd_power.as_mut().and_then(|p| p.watched.as_mut());
        let state = watched
            .filter(|(_, rx)| rx.has_changed().unwrap_or(false))
            .map(|(_, rx)| rx.borrow_and_update().clone());
        if let Some(state) = state {
            self.qrd_power_event(state).await;
        }
    }

    async fn qrd_power_report(&mut self, request_id: &[u8], state: jobs::State) {
        let p = QrdPower {
            request_id: request_id.to_vec().into(),
            ..Default::default()
        };
        let (status, error, secs) = match state {
            jobs::State::Counting { until } => {
                let left = until.saturating_duration_since(std::time::Instant::now());
                let secs = left.as_millis() / SECOND.as_millis();
                (Status::Accepted, "", secs as u32)
            }
            jobs::State::Handed(_) => (Status::Accepted, "", 0),
            jobs::State::Cancelled(_) => (Status::Cancelled, "", 0),
            jobs::State::Failed(why) => (Status::Failed, why, 0),
        };
        self.qrd_power_answer(&p, status, error, secs, None).await;
    }

    async fn qrd_power_refuse(&mut self, p: &QrdPower, why: &'static str, facts: Option<&Facts>) {
        log::warn!("#{} power: {} refused", self.inner.id(), why);
        if p.action.enum_value() != Ok(Action::Query) {
            let order = jobs::Order {
                request_id: Vec::new(),
                restart: p.action.enum_value() == Ok(Action::Restart),
                from: self.lr.my_id.clone(),
                name: self.lr.my_name.clone(),
                ip: self.ip.clone(),
            };
            // By the address when it is not known which device it is.
            // 还不能确认是哪台设备时按来源地址计数。
            let key = if why == error::NOT_SAME_ACCOUNT {
                &order.ip
            } else {
                &order.from
            };
            if ALARMS.lock().unwrap().allow(key) {
                let action = match p.action.enum_value() {
                    Ok(Action::Cancel) => "cancel",
                    _ => action_of(&order),
                };
                qrd_power_alarm(self.inner.id(), &order, action, "refused", why);
            }
        }
        self.qrd_power_answer(p, Status::Refused, why, 0, facts)
            .await;
    }

    /// Every answer is signed, over this connection's challenge.
    ///
    /// 每个应答都签名，签名包含本连接的挑战。
    async fn qrd_power_answer(
        &mut self,
        p: &QrdPower,
        status: Status,
        error: &str,
        countdown_secs: u32,
        facts: Option<&Facts>,
    ) {
        let mut r = QrdPowerResult {
            request_id: p.request_id.clone(),
            status: status.into(),
            error: error.to_owned(),
            countdown_secs,
            ..Default::default()
        };
        if let Some(f) = facts {
            r.sessions = qrd_open_sessions() as _;
            r.disk_encrypted = yes_no(f.disk_encrypted);
            r.can_wake = yes_no(f.can_wake);
            r.local_idle_secs = f.idle_secs.map_or(power::IDLE_UNKNOWN, |s| {
                s.min(power::IDLE_UNKNOWN as u64 - 1) as u32
            });
            r.logged_in = yes_no(f.logged_in);
            r.safe_restart = f.safe_restart;
        }
        if status == Status::Info {
            r.boot_id = power::boot_id_here();
            r.uptime_secs = power::facts::uptime();
        }
        let text = power::result_text(&Config::get_id(), &self.hash.challenge, &r);
        r.sig = text
            .and_then(|t| power::sign_text(&Config::get_key_pair().0, &t))
            .unwrap_or_default()
            .into();
        let mut misc = Misc::new();
        misc.set_qrd_power_result(r);
        let mut msg = Message::new();
        msg.set_misc(misc);
        self.send(msg).await;
    }

    /// Once a second: whether this connection has been there too long. It outlives `VALID_FOR` by
    /// the longest countdown and what comes after it, so that the end of that is still told.
    ///
    /// 每秒一次：连接是否存在过久。比 `VALID_FOR` 多留一次最长倒计时及其后的执行时间，好让对方得知结果。
    pub(super) fn qrd_power_too_old(&self) -> bool {
        self.qrd_power.is_some()
            && self.qrd_opened.elapsed() > power::VALID_FOR + SECOND * WAIT_SOMEBODY + LAST_WORD
    }
}

/// Read anew each time.
fn settings_now() -> gate::Settings {
    #[cfg_attr(not(test), allow(unused_mut))]
    let mut settings = gate::Settings {
        supported: power::switch::supported(),
        switch: power::switch::is_on(),
        two_factor: crate::auth_2fa::get_2fa(None).is_some(),
        click_only: password::approve_mode() == ApproveMode::Click,
    };
    #[cfg(test)]
    tests::SETTINGS.with(|f| f.get()(&mut settings));
    settings
}

fn computer_now(facts: &Facts) -> gate::Now {
    gate::Now {
        sessions: qrd_open_sessions(),
        new_sessions: 0,
        logged_in: facts.logged_in,
        idle_secs: facts.idle_secs,
        updating: crate::qrd_update::is_installing(),
        boot_id: power::boot_id_here(),
    }
}

/// The sessions there were when the order was accepted, which is what `force` is about.
struct Known {
    force: bool,
    sessions: Vec<(i32, SessionKey)>,
}

impl Known {
    fn now(force: bool) -> Self {
        let conns = AUTHED_CONNS.lock().unwrap();
        let of = |c: &AuthedConn| (c.conn_id, c.session_key.clone());
        Self {
            force,
            sessions: conns.iter().map(of).collect(),
        }
    }

    /// How many came since. One whose connection broke and that came back is not new.
    ///
    /// 此后新来的有多少。断线后又连回来的同一个会话不算新的。
    fn new_sessions(&self) -> usize {
        let is_known = |c: &AuthedConn| {
            self.sessions
                .iter()
                .any(|(id, key)| *id == c.conn_id || (key.session_id != 0 && *key == c.session_key))
        };
        let conns = AUTHED_CONNS.lock().unwrap();
        conns.iter().filter(|c| !is_known(c)).count()
    }
}

/// The same questions again when the countdown is over: somebody may have come, or turned this
/// off. A session that came since is not covered by `force`.
///
/// Input is no mistake as a rule: without `force` the order was only accepted if there had been
/// none for `IN_USE_SECS`, the connection that asked is no session, and neither it nor the notice
/// makes any. So somebody is there and has seen the notice. On Linux the idle time also starts
/// anew when another program stops keeping the computer awake, the power supply is plugged in or
/// out, the lid is opened or the computer wakes up; then this now and then refuses for nothing.
/// Either way the controller can ask again with `force`.
///
/// 倒计时结束后再问一遍同样的问题：可能有人来了，或关掉了功能。此后新来的会话不在 `force` 的范围内。
///
/// 查到输入一般不会是误判：没有 `force` 时，受理的前提是 `IN_USE_SECS` 内没有输入；发起请求的连接不算会话，它和
/// 倒计时提示都不会产生输入。所以是有人在，而且看到了提示。但在 Linux 上，别的程序解除“禁止空闲”、插拔电源、
/// 开盖或唤醒也会让空闲计时重新开始，偶尔会因此误拒一次。两种情况下控制端都可以用 `force` 再次发起。
async fn still_allowed(restart: bool, known: Known) -> Result<(), &'static str> {
    gate::settings(&settings_now())?;
    let facts = power::facts::gather(false).await;
    let mut now = computer_now(&facts);
    now.new_sessions = known.new_sessions();
    let action = if restart {
        Action::Restart
    } else {
        Action::Shutdown
    };
    gate::now(&now, action, known.force, &now.boot_id)
}

/// Shows the countdown, waits, and has it carried out. Apart from any connection.
async fn count_down(
    conn: i32,
    order: jobs::Order,
    known: Known,
    rx: watch::Receiver<jobs::State>,
    creds: Option<power::exec::Credentials>,
) {
    let until = match &*rx.borrow() {
        jobs::State::Counting { until } => {
            until.saturating_duration_since(std::time::Instant::now())
        }
        _ => Duration::ZERO,
    };
    let shown = Shown(tokio::spawn(show(
        order.request_id.clone(),
        ipc::QrdPowerNotice {
            restart: order.restart,
            name: order.name.clone(),
            id: order.from.clone(),
            until_ms: hbb_common::get_time() + until.as_millis() as i64,
        },
    )));
    let check = still_allowed(order.restart, known);
    let end = jobs::count_down(&jobs::JOBS, &order, rx, creds, check).await;
    drop(shown);
    let (event, detail) = match &end {
        jobs::End::Handed => ("carried_out", String::new()),
        jobs::End::Cancelled(by) => ("cancelled", by.text().to_owned()),
        jobs::End::Failed(e) => ("failed", e.clone()),
    };
    log::warn!("power: {event} {detail}");
    if end != jobs::End::Handed {
        qrd_power_alarm(conn, &order, action_of(&order), event, &detail);
    }
}

struct Shown(tokio::task::JoinHandle<()>);

impl Drop for Shown {
    /// Ends the channel to the connection manager, which takes the notice away.
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The notice in the connection window, until it is aborted. Without a connection manager (the
/// login window) nobody sees it, and the countdown goes on all the same.
///
/// 连接窗口里的提示，直到被中止。没有连接管理进程时（登录界面）没有人看得到，倒计时照常进行。
async fn show(request_id: Vec<u8>, notice: ipc::QrdPowerNotice) {
    #[cfg(test)]
    {
        let _ = (request_id, notice);
    }
    #[cfg(not(test))]
    {
        let (tx_to_cm, rx_to_cm) = mpsc::unbounded_channel();
        let (tx_from_cm, mut rx_from_cm) = mpsc::unbounded_channel();
        let (_tx_desktop, rx_desktop) = mpsc::channel(1);
        let (tx_ready, _rx_ready) = mpsc::channel(1);
        tx_to_cm.send(ipc::Data::QrdPowerNotice(Some(notice))).ok();
        let mut connected = false;
        let bridge = start_ipc(
            0,
            rx_to_cm,
            tx_from_cm,
            rx_desktop,
            tx_ready,
            &mut connected,
        );
        let clicks = async {
            while let Some(data) = rx_from_cm.recv().await {
                if matches!(data, ipc::Data::QrdPowerStop) {
                    jobs::JOBS.cancel(&request_id, None);
                }
            }
        };
        let (r, _) = tokio::join!(bridge, clicks);
        if let Err(e) = r {
            log::warn!("power: the countdown is not shown any more: {e}");
        }
    }
}

/// Keeps a device from filling the server's list with refusals.
#[derive(Default)]
struct Alarms(HashMap<String, Vec<std::time::Instant>>);

impl Alarms {
    fn allow(&mut self, from: &str) -> bool {
        const WITHIN: Duration = Duration::from_secs(600);
        self.0.retain(|_, v| {
            v.retain(|t| t.elapsed() < WITHIN);
            !v.is_empty()
        });
        let v = self.0.entry(from.to_owned()).or_default();
        let ok = v.len() < MAX_ALARMS;
        if ok {
            v.push(std::time::Instant::now());
        }
        ok
    }
}

lazy_static::lazy_static! {
    static ref ALARMS: Mutex<Alarms> = Default::default();
}

fn action_of(order: &jobs::Order) -> &'static str {
    if order.restart {
        "restart"
    } else {
        "shutdown"
    }
}

/// Doc 72 §7.9: who, what, how it went, and from where. `verified` is false when id and name are
/// only what the other side calls itself: anybody can take those of another device.
///
/// 谁、做什么、结果、来源。`verified` 为 false 时，编号和名字只是对方自报的，任何人都可以冒用。
fn qrd_power_alarm(conn: i32, order: &jobs::Order, action: &str, event: &str, detail: &str) {
    let info = json!({
        "event": event,
        "action": action,
        "verified": detail != error::NOT_SAME_ACCOUNT,
        "id": order.from,
        "name": order.name,
        "ip": order.ip,
        "error": detail,
    });
    #[cfg(test)]
    {
        let _ = conn;
        tests::ALARMED.lock().unwrap().push(info);
    }
    #[cfg(not(test))]
    Connection::post_alarm_raw(conn, QRD_ALARM_POWER, info);
}

#[cfg(test)]
#[path = "qrd_power_login_tests.rs"]
pub mod tests;
