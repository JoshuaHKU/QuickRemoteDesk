//! The server notices when it is stuck itself (doc 72 §3).
//!
//! Every ten seconds the database is asked for a row, and once a minute a row is written. When
//! either fails three times in a row, `/api/health` says 503, so that clients with a backup
//! server go there, and the admins are told; two successes in a row end it. Nothing restarts
//! because of the database: a restart mends neither a full disk nor a locked file.
//!
//! A runtime that no longer runs anything is another matter: nothing in it can say so. A plain
//! thread watches a counter the runtime should move, and ends the process when it has stood
//! still for a minute; systemd starts it again. The signalling loop has `test_hbbs` for that.
//!
//! 服务端发现自己卡住（设计 72 §3）。
//!
//! 每 10 秒从数据库读一行，每分钟写一行。任一项连续三次失败，`/api/health` 就回 503，让配了备用服务器
//! 的客户端切过去，并通知管理员；连续两次成功即恢复。不会因为数据库而重启：磁盘满或文件被锁，重启也
//! 没用。
//!
//! 整个运行时都不动了则不同：它自己说不出来。所以用一个普通线程看运行时应当推动的计数器，一分钟没动就
//! 结束进程，由 systemd 拉起。信令循环卡住由 `test_hbbs` 负责。

use crate::database::Database;
use crate::qrd::{self, QrdState};
use hbb_common::{
    log,
    tokio::{self, task::JoinHandle, time::timeout},
    ResultType,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    ops::DerefMut,
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const TIMES: Times = Times {
    every: Duration::from_secs(10),
    limit: Duration::from_secs(8),
    write_every: Duration::from_secs(60),
    grace: Duration::from_secs(60),
    shut: Duration::from_secs(180),
};
const FAILS: u32 = 3;
const SUCCESSES: u32 = 2;
/// Who handled the alarms of a trouble that is over, as the console shows it.
const HANDLED_BY: &str = "self-check";
/// The admins are notified of the same trouble at most this often. It is recorded every time;
/// one that comes back sooner than this after its end is the same trouble again.
const TELL_EVERY: Duration = Duration::from_secs(3600);
/// Alarm 2029: over the line this long, and told at most this often.
const HIGH_FOR: Duration = Duration::from_secs(300);
const HIGH_EVERY: Duration = Duration::from_secs(6 * 3600);
/// How often the admins' notification settings are read again.
const ADMINS_EVERY: Duration = Duration::from_secs(300);
/// Alarms kept for writing down later.
const LATER: usize = 32;

/// The runtime counter must move within this many looks, a second apart.
const HANG_LOOKS: u32 = 60;
/// Exit code of a process whose runtime stood still.
const HANG_EXIT: i32 = 70;

/// When `test_hbbs` last got its answer (Unix time); 0: not yet.
static SIGNAL_AT: AtomicI64 = AtomicI64::new(0);
/// Whether `test_hbbs` runs (not with `TEST_HBBS=no`).
static SIGNAL_CHECKED: AtomicBool = AtomicBool::new(false);
/// Moved by the runtime, watched by `watch`.
static TICKS: AtomicU64 = AtomicU64::new(0);

/// Since when the main UDP port could not be opened.
static SIGNAL_SHUT: Mutex<Option<Instant>> = Mutex::new(None);

/// Says whether the main UDP port is still to be opened.
pub(crate) fn set_signal_shut(shut: bool) {
    let mut since = lock(&SIGNAL_SHUT);
    *since = shut.then(|| since.unwrap_or_else(Instant::now));
}

/// How long nothing has been able to come in over UDP because the port is not open.
fn signal_shut_for() -> Option<Duration> {
    lock(&SIGNAL_SHUT).map(|t| t.elapsed())
}

/// Whether the main UDP port is not open.
pub(crate) fn signal_shut() -> bool {
    lock(&SIGNAL_SHUT).is_some()
}

/// `test_hbbs` started.
pub(crate) fn signal_checked() {
    SIGNAL_CHECKED.store(true, Ordering::Relaxed);
}

/// `test_hbbs` got an answer from the signalling loop.
pub(crate) fn signal_answered() {
    SIGNAL_AT.store(qrd::now_secs(), Ordering::Relaxed);
}

/// Successes and failures of one probe in a row, and what follows from them.
#[derive(Default)]
struct Item {
    fails: u32,
    oks: u32,
    bad: bool,
    error: String,
    ok_at: Option<i64>,
}

impl Item {
    /// Takes one result. `judge`: whether it may be found stuck yet.
    fn take(&mut self, r: Result<(), String>, judge: bool, now: i64) {
        match r {
            Ok(()) => {
                self.fails = 0;
                self.oks = self.oks.saturating_add(1);
                self.ok_at = Some(now);
                if self.oks >= SUCCESSES {
                    self.bad = false;
                }
            }
            Err(e) => {
                self.oks = 0;
                self.fails = self.fails.saturating_add(1);
                self.error = e;
                if judge && self.fails >= FAILS {
                    self.bad = true;
                }
            }
        }
    }
}

/// A probe that is never started again while the last one still runs.
#[derive(Default)]
struct Probe(Option<JoinHandle<ResultType<()>>>);

impl Probe {
    async fn run<F>(&mut self, limit: Duration, start: impl FnOnce() -> F) -> Result<(), String>
    where
        F: std::future::Future<Output = ResultType<()>> + Send + 'static,
    {
        let h = self.0.get_or_insert_with(|| tokio::spawn(start()));
        match timeout(limit, h).await {
            Ok(r) => {
                self.0 = None;
                r.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
            }
            Err(_) => Err(format!("no answer within {limit:?}")),
        }
    }
}

/// What the self-check found. One per server; the answers are read from memory.
#[derive(Default)]
pub(crate) struct SelfCheck {
    /// Apart from the items: this is what every health request reads.
    stuck: AtomicBool,
    read: Mutex<Item>,
    write: Mutex<Item>,
    /// Where the admins who take alarms want them. Holds secrets: never logged.
    /// 接收告警的管理员的通知渠道。含密钥，绝不写日志。
    channels: Mutex<Vec<Value>>,
    /// Alarms that could not be written down yet.
    later: Mutex<Vec<(i64, Value)>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

async fn probe_read(db: Database) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query("select version from schema_version limit 1")
            .fetch_optional(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
}

/// Finds a full disk and a database that is read-only or locked.
async fn probe_write(db: Database, now: i64) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_selfcheck(id, at) values(1, ?)
             on conflict(id) do update set at = excluded.at",
        )
        .bind(now)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// What is in trouble when the main UDP port is not open, as the alarm and the console's words
/// for the self-check have it.
const PORT: &str = "signal";

fn is_port(info: &Value) -> bool {
    info["what"][0] == PORT
}

/// How many times in a row this trouble came back, itself included (`Told`).
fn times(info: &Value) -> u64 {
    info["times"].as_u64().unwrap_or(1)
}

/// Marks the alarms of a single trouble as handled, and with `since` also those of the
/// repeated trouble that began then: a newer one with a higher count takes their place. The
/// last alarm of another repeated trouble is left for an admin. The port and the database are
/// two troubles, `port` says which: the end of one settles nothing of the other.
///
/// 把单次卡住的告警记为已处理；给了 `since` 时，同一轮反复卡住的旧告警也一并了结，由次数更新的那条
/// 代替。其他几轮反复卡住留下的那一条不动，等管理员处理。端口和数据库是两回事，由 `port` 区分，一个恢复
/// 不会了结另一个的告警。
async fn settle(db: &Database, port: bool, since: Option<i64>) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        sqlx::query(
            "update audit_alarm set handled_at = current_timestamp, handled_by = ?
             where typ = ? and device_id = '' and handled_at is null
               and case when json_valid(info) then
                     coalesce(json_extract(info, '$.what[0]') = ?, 0) = ?
                     and (coalesce(json_extract(info, '$.times'), 1) < 2
                          or coalesce(json_extract(info, '$.since') = ?, 0))
                   else 1 end",
        )
        .bind(HANDLED_BY)
        .bind(qrd::ALARM_SELF_STUCK)
        .bind(PORT)
        .bind(port)
        .bind(since)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// Records that the server works again, as handled. After a single trouble its alarms are
/// handled with it: there is nothing left for an admin to do. One that keeps coming back
/// stays open. False if that could not be written; the whole can then be done again.
///
/// 记录“已恢复”，它本身直接记为已处理。只卡住过一次时，之前的“卡住”告警也一并了结，管理员不用再处理；
/// 反复卡住的则留着不了结。写不进去时返回 false，之后可以整个重做。
async fn record_recovered(db: &Database, info: &Value) -> bool {
    let nonce = format!("server:recovered:{}", crate::account::generate_token());
    let (once, port) = (times(info) < 2, is_port(info));
    let info = info.to_string();
    let write = || async {
        if once {
            settle(db, port, None).await?;
        }
        db.with_conn(|mut c| async move {
            sqlx::query(
                "insert into audit_alarm(device_id, conn_id, typ, info, nonce, handled_at, handled_by)
                 values('', NULL, ?, ?, ?, current_timestamp, ?)",
            )
            .bind(qrd::ALARM_SELF_STUCK)
            .bind(&info)
            .bind(&nonce)
            .bind(HANDLED_BY)
            .execute(c.deref_mut())
            .await?;
            Ok(())
        })
        .await
    };
    let r: ResultType<()> = write().await;
    if let Err(e) = &r {
        log::error!("self-check: recording the recovery failed: {e}");
    }
    r.is_ok()
}

/// Records that the server is stuck. When it keeps happening, one alarm stays open and says
/// how many times; those before it are settled.
///
/// 记录“卡住”。反复发生时只留一条未处理，写明第几次，之前的都了结。
async fn record_stuck(state: &QrdState, info: &Value) -> bool {
    if times(info) > 1 {
        if let Err(e) = settle(&state.db, is_port(info), info["since"].as_i64()).await {
            log::error!("self-check: settling the earlier alarms failed: {e}");
            return false;
        }
    }
    qrd::insert_server_alarm(state, qrd::ALARM_SELF_STUCK, info).await
}

impl SelfCheck {
    /// For `/api/health`: neither asks the database nor waits.
    pub(crate) fn healthy(&self) -> bool {
        !self.stuck.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_stuck(&self, stuck: bool) {
        self.stuck.store(stuck, Ordering::Relaxed);
    }

    /// The lines of the console's health page, reasons included: name, well, detail.
    pub(crate) fn checks(&self) -> Vec<(&'static str, bool, String)> {
        let now = qrd::now_secs();
        let (r, r_text) = lock(&self.read).check(now);
        let (w, w_text) = lock(&self.write).check(now);
        let (s, s_text) = signal_check(
            signal_shut(),
            SIGNAL_CHECKED.load(Ordering::Relaxed),
            SIGNAL_AT.load(Ordering::Relaxed),
            now,
        );
        vec![
            ("self_db_read", r, r_text),
            ("self_db_write", w, w_text),
            ("self_signal", s, s_text),
        ]
    }

    /// Reads which admins take alarms, and where. What was known stays when that fails.
    ///
    /// 读取哪些管理员接收告警、发到哪里；读不到时保留原来的。
    pub(crate) async fn refresh_channels(&self, db: &Database) {
        match qrd::admin_alarm_channels(db).await {
            Ok(all) => *lock(&self.channels) = all,
            Err(e) => log::warn!("self-check: notification settings not read: {e}"),
        }
    }

    /// Records an alarm, or keeps it until that works. `text`: sent to the admins first,
    /// without touching the database.
    ///
    /// 写下一条告警，写不进去就先留着。有 `text` 时先发给管理员（不碰数据库）。
    async fn tell(&self, state: &QrdState, typ: i64, info: Value, text: Option<String>) {
        if let Some(text) = text {
            let extra = json!({"typ": typ, "info": info});
            for ch in lock(&self.channels).iter().cloned() {
                let (text, extra) = (text.clone(), extra.clone());
                tokio::spawn(
                    async move { qrd::send_channel(&ch, "on_alarm", &text, &extra).await },
                );
            }
        }
        self.keep(typ, info);
        if self.healthy() {
            self.record(state).await;
        }
    }

    fn keep(&self, typ: i64, info: Value) {
        let mut l = lock(&self.later);
        if l.len() < LATER {
            l.push((typ, info));
        }
    }

    /// Writes down what was kept, in order: each may settle what is before it.
    async fn record(&self, state: &QrdState) {
        let mut rows = std::mem::take(&mut *lock(&self.later));
        while let Some((typ, info)) = rows.first() {
            let done = if *typ != qrd::ALARM_SELF_STUCK {
                qrd::insert_server_alarm(state, *typ, info).await
            } else if info["event"] == "recovered" {
                record_recovered(&state.db, info).await
            } else {
                record_stuck(state, info).await
            };
            if !done {
                break;
            }
            rows.remove(0);
        }
        let mut l = lock(&self.later);
        rows.append(&mut l);
        *l = rows;
    }
}

impl Item {
    /// For the console's health page: whether it is well, and since when or why not.
    fn check(&self, now: i64) -> (bool, String) {
        match self.ok_at {
            _ if self.fails > 0 => (false, self.error.clone()),
            Some(at) => (!self.bad, format!("{} s", (now - at).max(0))),
            None => (true, "not checked yet".to_owned()),
        }
    }
}

/// The signalling loop for the console: whether its port is open, whether it is checked at all, and how long ago it
/// answered.
fn signal_check(shut: bool, checked: bool, at: i64, now: i64) -> (bool, String) {
    match (checked, at) {
        _ if shut => (false, "the main UDP port is not open".to_owned()),
        (false, _) => (true, "off (TEST_HBBS=no)".to_owned()),
        (true, 0) => (false, "no answer yet".to_owned()),
        (true, at) => {
            let age = (now - at).max(0);
            (age <= 12, format!("{age} s"))
        }
    }
}

/// What to record of the trouble, and whether to notify the admins of it as well.
///
/// 要记录什么，以及要不要同时通知管理员。限流只管通知：每次卡住和恢复都有记录。
#[derive(Default)]
struct Told {
    /// When the admins were last notified, and whether they have not heard of its end.
    last: Option<Instant>,
    open: bool,
    stuck: bool,
    ended: Option<Instant>,
    /// How many times it was stuck with less than `TELL_EVERY` between, and since when (Unix
    /// time).
    times: u32,
    since: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Say {
    stuck: bool,
    notify: bool,
    times: u32,
}

impl Told {
    /// `at`: the same moment as `now`, as Unix time.
    fn next(&mut self, stuck: bool, now: Instant, at: i64) -> Option<Say> {
        let long_since =
            |t: Option<Instant>| t.map_or(true, |t| now.duration_since(t) >= TELL_EVERY);
        let begins = stuck && !self.stuck;
        let ends = !stuck && self.stuck;
        self.stuck = stuck;
        if begins {
            if long_since(self.ended) {
                (self.times, self.since) = (0, at);
            }
            self.times = self.times.saturating_add(1);
        }
        let notify = if stuck {
            long_since(self.last)
        } else {
            ends && self.open
        };
        if notify {
            self.open = stuck;
        }
        if stuck && notify {
            self.last = Some(now);
        }
        if ends {
            self.ended = Some(now);
        }
        (begins || ends || notify).then_some(Say {
            stuck,
            notify,
            times: self.times,
        })
    }
}

/// The times of the check: `TIMES`, shorter in tests.
#[derive(Clone, Copy)]
struct Times {
    every: Duration,
    /// How long one probe may take.
    limit: Duration,
    /// The write probe runs this often while it succeeds, every round while it does not.
    write_every: Duration,
    /// No verdict this soon after the start.
    grace: Duration,
    /// The admins hear of the main UDP port when it has not been open for this long.
    shut: Duration,
}

/// What the admins are sent of a trouble, and what is recorded.
fn words(say: Say, what: &[&str], at: i64, since: i64) -> (Value, String) {
    let n = say.times;
    let port = what == [PORT];
    let mut info = json!({"at": at, "times": n, "since": since});
    info["event"] = json!(if say.stuck { "stuck" } else { "recovered" });
    if say.stuck || port {
        info["what"] = json!(what);
    }
    let again = if n > 1 {
        format!("（反复发生，第 {n} 次）")
    } else {
        String::new()
    };
    let text = match (say.stuck, port) {
        (true, false) => format!(
            "【QRDesk】服务器卡住{again}：数据库连续多次没有应答，新设备登记和登录会失败，\
             已在线的设备仍可连接"
        ),
        (true, true) => format!(
            "【QRDesk】服务器的主 UDP 端口打不开{again}，多半是被别的程序占用：设备不能经 UDP 上线。\
             端口空出来后会自动打开，不用重启"
        ),
        (false, true) if n > 1 => {
            format!("【QRDesk】服务器的主 UDP 端口已打开，但已反复打不开 {n} 次，请查明原因")
        }
        (false, true) => "【QRDesk】服务器的主 UDP 端口已打开".to_owned(),
        (false, false) if n > 1 => {
            format!("【QRDesk】服务器已恢复正常，但已反复卡住 {n} 次，请查明原因")
        }
        (false, false) => "【QRDesk】服务器已恢复正常".to_owned(),
    };
    (info, text)
}

/// `shut`: how long the main UDP port has not been open.
async fn check_loop(state: QrdState, t: Times, shut: impl Fn() -> Option<Duration>) {
    let me = state.selfcheck.clone();
    let start = Instant::now();
    let (mut read, mut write) = (Probe::default(), Probe::default());
    let mut wrote: Option<Instant> = None;
    let mut told = Told::default();
    let mut told_port = Told::default();
    let mut high: HashMap<&'static str, Instant> = HashMap::new();
    let mut channels_at: Option<Instant> = None;
    let mut every = tokio::time::interval(t.every);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let judge = start.elapsed() >= t.grace;
        let now = qrd::now_secs();
        let failing = {
            let w = lock(&me.write);
            w.fails > 0 || w.bad
        };
        let write_due = failing || wrote.map_or(true, |w| w.elapsed() >= t.write_every);
        let (r, w) = tokio::join!(read.run(t.limit, || probe_read(state.db.clone())), async {
            if !write_due {
                return None;
            }
            Some(
                write
                    .run(t.limit, || probe_write(state.db.clone(), now))
                    .await,
            )
        });
        for (name, r) in [("read", Some(&r)), ("write", w.as_ref())] {
            if let Some(Err(e)) = r {
                log::warn!("self-check: database {name} failed: {e}");
            }
        }
        lock(&me.read).take(r, judge, now);
        if let Some(w) = w {
            wrote = Some(Instant::now());
            lock(&me.write).take(w, judge, now);
        }
        let what: Vec<&str> = [("db_read", &me.read), ("db_write", &me.write)]
            .into_iter()
            .filter(|(_, i)| lock(i).bad)
            .map(|(k, _)| k)
            .collect();
        let stuck = !what.is_empty();
        if me.stuck.swap(stuck, Ordering::Relaxed) != stuck {
            if stuck {
                log::error!("self-check: this server is stuck ({})", what.join(", "));
            } else {
                log::warn!("self-check: this server works again");
            }
        }
        if let Some(say) = told.next(stuck, Instant::now(), now) {
            let (info, text) = words(say, &what, now, told.since);
            me.tell(
                &state,
                qrd::ALARM_SELF_STUCK,
                info,
                say.notify.then_some(text),
            )
            .await;
        }
        // Apart from `stuck`: the database works, so this can be written down at once.
        let port_shut = shut().is_some_and(|d| d >= t.shut);
        if let Some(say) = told_port.next(port_shut, Instant::now(), now) {
            let (info, text) = words(say, &[PORT], now, told_port.since);
            let text = say.notify.then_some(text);
            me.tell(&state, qrd::ALARM_SELF_STUCK, info, text).await;
        }
        if stuck {
            continue;
        }
        me.record(&state).await;
        if channels_at.map_or(true, |a| a.elapsed() >= ADMINS_EVERY) {
            channels_at = Some(Instant::now());
            me.refresh_channels(&state.db).await;
        }
        let over: Vec<&'static str> = crate::load::high_for(HIGH_FOR)
            .into_iter()
            .filter(|k| high.get(k).map_or(true, |t| t.elapsed() >= HIGH_EVERY))
            .collect();
        if !over.is_empty() {
            let mut names = Vec::new();
            for k in &over {
                high.insert(k, Instant::now());
                names.push(if *k == "mem" {
                    "内存"
                } else {
                    "文件句柄"
                });
            }
            let text = format!(
                "【QRDesk】服务器资源占用偏高已超过 5 分钟：{}",
                names.join("、")
            );
            let info = json!({"what": over});
            me.tell(&state, qrd::ALARM_RESOURCE_HIGH, info, Some(text))
                .await;
        }
    }
}

/// Starts the check and the thread that watches the runtime.
pub(crate) fn spawn(state: QrdState) {
    tokio::spawn(check_loop(state, TIMES, signal_shut_for));
    watch(Duration::from_secs(1), HANG_LOOKS);
}

/// Whether the counter has stood still for `limit` looks. Looks are counted, not time: after a
/// virtual machine was paused, the clock has jumped but no look was missed.
///
/// 计数器是否连续 `limit` 次没动。数的是次数而不是时间：虚拟机暂停后时钟会跳，但一次也没少看。
fn stands_still(seen: &mut (u64, u32), ticks: u64, limit: u32) -> bool {
    *seen = if ticks == seen.0 {
        (ticks, seen.1 + 1)
    } else {
        (ticks, 0)
    };
    seen.1 >= limit
}

/// Ends the process when the runtime runs nothing any more. `_exit`, not `abort`: a core dump
/// would hold keys; and no exit handlers, which might wait for the very thing that is stuck.
///
/// 运行时什么都不跑了就结束进程。用 `_exit` 而不是 `abort`：内存转储里会有密钥；也不走退出处理，
/// 它可能正等着卡住的东西。
fn watch(every: Duration, limit: u32) {
    tokio::spawn(async move {
        loop {
            TICKS.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(every / 2).await;
        }
    });
    let r = std::thread::Builder::new()
        .name("runtime-watch".to_owned())
        .spawn(move || {
            let mut seen = (0, 0);
            loop {
                std::thread::sleep(every);
                if stands_still(&mut seen, TICKS.load(Ordering::Relaxed), limit) {
                    die(limit);
                }
            }
        });
    if let Err(e) = r {
        log::error!("self-check: the thread watching the runtime did not start: {e}");
    }
}

fn die(looks: u32) -> ! {
    // Not the log: it may be what everything waits for.
    let _ = std::io::Write::write_all(
        &mut std::io::stderr(),
        format!(
            "self-check: nothing has run for {looks} looks; ending the process \
             (exit code {HANG_EXIT})\n"
        )
        .as_bytes(),
    );
    #[cfg(unix)]
    // SAFETY: `_exit` takes any code, does not return and needs nothing set up.
    unsafe {
        libc::_exit(HANG_EXIT)
    }
    #[cfg(not(unix))]
    std::process::exit(HANG_EXIT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::tests::temp_db;

    #[test]
    fn three_failures_and_two_successes() {
        let mut i = Item::default();
        let fail = || Err("x".to_owned());
        for (r, judge, bad) in [
            // Too early for a verdict.
            (fail(), false, false),
            (fail(), false, false),
            (fail(), false, false),
            (Ok(()), true, false),
            // One slow answer, or two, is nothing.
            (fail(), true, false),
            (fail(), true, false),
            (Ok(()), true, false),
            (fail(), true, false),
            (fail(), true, false),
            (fail(), true, true),
            (Ok(()), true, true),
            (fail(), true, true),
            (Ok(()), true, true),
            (Ok(()), true, false),
        ] {
            i.take(r, judge, 1);
            assert_eq!(i.bad, bad);
        }
    }

    /// The admins hear of it once an hour, and once when it is over. Recorded is every time.
    #[test]
    fn told_once_an_hour_recorded_every_time() {
        let mut t = Told::default();
        let s = Instant::now();
        let say = |stuck, notify, times| {
            Some(Say {
                stuck,
                notify,
                times,
            })
        };
        for (stuck, min, want, since) in [
            (false, 0, None, 0),
            (true, 1, say(true, true, 1), 1),
            (true, 2, None, 1),
            (false, 3, say(false, true, 1), 1),
            (false, 4, None, 1),
            // Again within the hour: no notification of it or of its end.
            (true, 5, say(true, false, 2), 1),
            (true, 6, None, 1),
            (false, 7, say(false, false, 2), 1),
            (true, 61, say(true, true, 3), 1),
            (true, 120, None, 1),
            // Going on, not once more.
            (true, 121, say(true, true, 3), 1),
            (false, 122, say(false, true, 3), 1),
            // Within an hour of the end, however long ago it began.
            (true, 181, say(true, true, 4), 1),
            (false, 182, say(false, true, 4), 1),
            // An hour without: a new one.
            (true, 242, say(true, true, 1), 242),
        ] {
            let at = s + Duration::from_secs(min * 60);
            assert_eq!(t.next(stuck, at, min as i64), want, "{min}");
            assert_eq!(t.since, since, "{min}");
        }
    }

    #[test]
    fn signal_as_shown() {
        let open = |checked, at| signal_check(false, checked, at, 100);
        assert!(open(false, 0).0);
        assert!(!open(true, 0).0);
        assert_eq!(open(true, 97), (true, "3 s".to_owned()));
        assert!(!open(true, 80).0);
        // As `/api/health` has it, also with TEST_HBBS=no.
        assert!(!signal_check(true, false, 0, 100).0 && !signal_check(true, true, 97, 100).0);
    }

    #[test]
    fn standing_still_is_counted_in_looks() {
        let mut s = (0, 0);
        for t in [1, 2, 2, 2, 3] {
            assert!(!stands_still(&mut s, t, 3));
        }
        assert!(!stands_still(&mut s, 3, 3) && !stands_still(&mut s, 3, 3));
        assert!(stands_still(&mut s, 3, 3));
    }

    async fn state(db: Database) -> QrdState {
        let pm = crate::peer::PeerMap::from_db(db.clone());
        QrdState::new(db, pm, None, Default::default()).await
    }

    async fn until(what: &str, cond: impl Fn() -> bool) {
        for _ in 0..1500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("not in time: {what}");
    }

    /// Somebody else holding the write lock.
    async fn hold(dir: &tempfile::TempDir) -> sqlx::SqliteConnection {
        use sqlx::Connection;
        let url = dir.path().join("db_v2.sqlite3");
        let mut c = sqlx::SqliteConnection::connect(url.to_str().unwrap())
            .await
            .unwrap();
        sqlx::query("begin exclusive")
            .execute(&mut c)
            .await
            .unwrap();
        c
    }

    async fn release(mut c: sqlx::SqliteConnection) {
        sqlx::query("rollback").execute(&mut c).await.unwrap();
    }

    /// The database is locked by somebody else: found, and written down once it works again.
    #[hbb_common::tokio::test]
    async fn locked_database_is_found_and_recorded_later() {
        let (dir, db) = temp_db().await;
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        let t = Times {
            every: Duration::from_millis(100),
            limit: Duration::from_millis(300),
            write_every: Duration::from_millis(200),
            grace: Duration::from_millis(300),
            shut: Duration::MAX,
        };
        let task = tokio::spawn(check_loop(st.clone(), t, || None));
        until("a write", || lock(&me.write).ok_at.is_some()).await;
        assert!(me.healthy());
        let other = hold(&dir).await;
        until("stuck", || !me.healthy()).await;
        // Reading still works (WAL): the write probe is what notices.
        assert!(lock(&me.write).bad && !lock(&me.read).bad);
        let checks = me.checks();
        assert!(checks[0].1 && !checks[1].1 && !checks[1].2.is_empty());
        until("the alarm waits", || lock(&me.later).len() == 1).await;
        release(other).await;
        until("works again", || me.healthy()).await;
        // Neither waits for an admin.
        let events = || async {
            sqlx::query_scalar::<_, String>(
                "select json_extract(info, '$.event') from audit_alarm where typ = 2028
                 and handled_at is not null and handled_by = 'self-check' order by rowid",
            )
            .fetch_all(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
        };
        for _ in 0..200 {
            if events().await.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(events().await, ["stuck", "recovered"]);
        task.abort();
    }

    /// The main UDP port stays shut: the admins hear of it, once it has lasted, and of its end.
    /// That settles its own alarm and not the one about the database.
    #[hbb_common::tokio::test]
    async fn a_port_that_stays_shut_is_told() {
        let (_dir, db) = temp_db().await;
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        me.keep(
            qrd::ALARM_SELF_STUCK,
            json!({"event": "stuck", "what": ["db_read"]}),
        );
        me.record(&st).await;
        let t = Times {
            every: Duration::from_millis(50),
            limit: Duration::from_secs(20),
            write_every: Duration::from_secs(60),
            grace: Duration::from_secs(60),
            shut: Duration::from_secs(180),
        };
        let shut = std::sync::Arc::new(AtomicU64::new(179));
        let rows = || async {
            sqlx::query_as::<_, (String, bool)>(
                "select json_extract(info, '$.event') || coalesce(json_extract(info, '$.what[0]'), ''),
                 handled_at is null from audit_alarm order by id",
            )
            .fetch_all(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
        };
        let ticks = shut.clone();
        let task = tokio::spawn(check_loop(st.clone(), t, move || {
            match ticks.load(Ordering::Relaxed) {
                0 => None,
                s => Some(Duration::from_secs(s)),
            }
        }));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let row = |e: &str, open| (e.to_owned(), open);
        assert_eq!(rows().await, [row("stuckdb_read", true)]);
        let until_rows = |n: usize| async move {
            for _ in 0..1500 {
                if rows().await.len() >= n {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("no {n} alarms in time");
        };
        shut.store(180, Ordering::Relaxed);
        until_rows(2).await;
        assert!(me.healthy());
        assert_eq!(rows().await[1], row("stucksignal", true));
        shut.store(0, Ordering::Relaxed);
        until_rows(3).await;
        let want = [
            row("stuckdb_read", true),
            row("stucksignal", false),
            row("recoveredsignal", false),
        ];
        assert_eq!(rows().await, want);
        task.abort();
    }

    /// Only its own alarms are settled, and none by a failure that goes on.
    #[hbb_common::tokio::test]
    async fn recovery_settles_the_alarms_before_it() {
        let (_dir, db) = temp_db().await;
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        let open = || async {
            sqlx::query_scalar::<_, i64>(
                "select typ from audit_alarm where handled_at is null order by id",
            )
            .fetch_all(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap()
        };
        let sql = |s: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(s)
                    .execute(db.conn().await.unwrap().deref_mut())
                    .await
                    .unwrap();
            }
        };
        me.keep(qrd::ALARM_SELF_STUCK, json!({"event": "stuck"}));
        me.keep(qrd::ALARM_RESOURCE_HIGH, json!({"what": ["mem"]}));
        me.keep(qrd::ALARM_SELF_STUCK, json!({"event": "stuck"}));
        me.record(&st).await;
        assert_eq!(open().await, [2028, 2029, 2028]);
        // Not written: all of it is kept, in order.
        sql("alter table audit_alarm rename to away").await;
        me.keep(qrd::ALARM_SELF_STUCK, json!({"event": "stuck"}));
        me.keep(qrd::ALARM_SELF_STUCK, json!({"event": "recovered"}));
        me.record(&st).await;
        let kept: Vec<_> = lock(&me.later)
            .iter()
            .map(|(_, i)| i["event"].clone())
            .collect();
        assert_eq!(kept, ["stuck", "recovered"]);
        sql("alter table away rename to audit_alarm").await;
        me.record(&st).await;
        assert!(lock(&me.later).is_empty());
        assert_eq!(open().await, [2029]);
        // The next trouble is open again.
        me.keep(qrd::ALARM_SELF_STUCK, json!({"event": "stuck"}));
        me.record(&st).await;
        assert_eq!(open().await, [2029, 2028]);
    }

    /// Stuck several times within an hour, by the loop itself: each time is recorded, and one
    /// alarm stays open and says how many. The next single trouble does not settle that one.
    #[hbb_common::tokio::test]
    async fn stuck_again_and_again_stays_open() {
        let (dir, db) = temp_db().await;
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        let t = Times {
            every: Duration::from_millis(50),
            limit: Duration::from_millis(100),
            write_every: Duration::from_millis(100),
            grace: Duration::ZERO,
            shut: Duration::MAX,
        };
        let rows = |sql: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query_as::<_, (String, i64)>(sql)
                    .fetch_all(db.conn().await.unwrap().deref_mut())
                    .await
                    .unwrap()
            }
        };
        let all = "select json_extract(info, '$.event'), json_extract(info, '$.times')
                   from audit_alarm where typ = 2028 order by id";
        let open = "select json_extract(info, '$.event'), json_extract(info, '$.times')
                    from audit_alarm where typ = 2028 and handled_at is null order by id";
        let task = tokio::spawn(check_loop(st.clone(), t, || None));
        until("a write", || lock(&me.write).ok_at.is_some()).await;
        for n in 1..=4i64 {
            let other = hold(&dir).await;
            until("stuck", || !me.healthy()).await;
            release(other).await;
            until("works again", || me.healthy()).await;
            for _ in 0..200 {
                if rows(all).await.len() as i64 == 2 * n {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let got = rows(all).await;
            assert_eq!(got.len() as i64, 2 * n, "{got:?}");
            assert_eq!(
                got[got.len() - 2..],
                [("stuck".to_owned(), n), ("recovered".to_owned(), n)]
            );
            let want = if n == 1 {
                vec![]
            } else {
                vec![("stuck".to_owned(), n)]
            };
            assert_eq!(rows(open).await, want);
        }
        task.abort();
        // Later: a single trouble, then another repeated one.
        for (event, times) in [("stuck", 1), ("recovered", 1), ("stuck", 1), ("stuck", 2)] {
            let info = json!({"event": event, "times": times, "since": 7});
            me.keep(qrd::ALARM_SELF_STUCK, info);
        }
        me.record(&st).await;
        assert_eq!(
            rows(open).await,
            [("stuck".to_owned(), 4), ("stuck".to_owned(), 2)]
        );
    }

    /// A long transaction and a backup are no reason. The times are a 25th of the real ones: a
    /// lock of 800 ms stands for 20 s.
    #[hbb_common::tokio::test]
    async fn a_short_lock_and_a_backup_are_no_fault() {
        let (dir, db) = temp_db().await;
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        let t = Times {
            every: Duration::from_millis(400),
            limit: Duration::from_millis(320),
            write_every: Duration::from_millis(400),
            grace: Duration::ZERO,
            shut: Duration::MAX,
        };
        let task = tokio::spawn(check_loop(st.clone(), t, || None));
        until("a write", || lock(&me.write).ok_at.is_some()).await;
        for i in 0..3 {
            let other = hold(&dir).await;
            tokio::time::sleep(Duration::from_millis(800)).await;
            release(other).await;
            let copy = dir.path().join(format!("copy{i}"));
            sqlx::query("vacuum into ?")
                .bind(copy.to_str().unwrap())
                .execute(db.conn().await.unwrap().deref_mut())
                .await
                .unwrap();
            until("a write", || lock(&me.write).fails == 0).await;
            assert!(me.healthy());
        }
        task.abort();
        assert!(lock(&me.later).is_empty());
    }

    /// A probe that hangs is not started again beside itself.
    #[hbb_common::tokio::test]
    async fn probes_do_not_pile_up() {
        let n = std::sync::Arc::new(AtomicU64::new(0));
        let mut p = Probe::default();
        for _ in 0..3 {
            let n = n.clone();
            let r = p
                .run(Duration::from_millis(20), move || async move {
                    n.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                    Ok(())
                })
                .await;
            assert!(r.is_err());
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    /// An alarm goes out while the database answers nobody, and only where `netguard` lets it.
    #[hbb_common::tokio::test]
    async fn alarm_goes_out_without_the_database() {
        use hbb_common::tokio::{io::AsyncReadExt, net::TcpListener};
        let _env = crate::admin_tests::ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("NOTIFY_ALLOW_HOSTS");
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook = format!("http://127.0.0.1:{}/hook", l.local_addr().unwrap().port());
        let (dir, db) = temp_db().await;
        // An admin; an admin who wants no alarms; somebody who is no admin.
        for (name, admin, on) in [("a", true, true), ("b", true, false), ("c", false, true)] {
            let guid = db.insert_user(name, "h", admin).await.unwrap();
            let v = json!({"on_alarm": on, "channels": [{"kind": "bark", "url": hook}]});
            sqlx::query("update user set notify = ? where guid = ?")
                .bind(v.to_string())
                .bind(&guid)
                .execute(db.conn().await.unwrap().deref_mut())
                .await
                .unwrap();
        }
        let st = state(db.clone()).await;
        let me = st.selfcheck.clone();
        me.refresh_channels(&db).await;
        assert_eq!(lock(&me.channels).len(), 1);
        let _other = hold(&dir).await;
        me.set_stuck(true);
        // Every pooled connection is taken as well.
        let mut taken = Vec::new();
        while let Ok(Ok(c)) = timeout(Duration::from_millis(200), db.conn()).await {
            taken.push(c);
        }
        let tell = || {
            timeout(
                Duration::from_secs(1),
                me.tell(
                    &st,
                    qrd::ALARM_SELF_STUCK,
                    json!({}),
                    Some("stuck".to_owned()),
                ),
            )
        };
        // A private address is refused as for any other notification.
        tell().await.unwrap();
        let none = timeout(Duration::from_millis(500), l.accept()).await;
        assert!(none.is_err());
        std::env::set_var("NOTIFY_ALLOW_HOSTS", "127.0.0.1");
        tell().await.unwrap();
        let got = timeout(Duration::from_secs(5), l.accept()).await;
        std::env::remove_var("NOTIFY_ALLOW_HOSTS");
        let (mut c, _) = got.expect("the notification").unwrap();
        let mut b = [0; 4096];
        let n = c.read(&mut b).await.unwrap();
        assert!(b[..n].starts_with(b"POST /hook "));
        assert_eq!(lock(&me.later).len(), 2);
        // The settings cannot be read now; the known ones stay.
        me.refresh_channels(&db).await;
        assert_eq!(lock(&me.channels).len(), 1);
    }

    /// The child of the tests below: a runtime whose threads are all blocked.
    #[test]
    fn hang_child() {
        let Ok(every) = std::env::var("QRD_TEST_HANG_MS") else {
            return;
        };
        let every = Duration::from_millis(every.parse().unwrap());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            watch(every, HANG_LOOKS);
            // Longer than the limit, but running: nothing happens.
            tokio::time::sleep(every * HANG_LOOKS * 3 / 2).await;
            println!("blocking");
            for _ in 0..8 {
                tokio::spawn(async { std::thread::sleep(Duration::from_secs(600)) });
            }
            std::thread::sleep(Duration::from_secs(600));
        });
    }

    fn hang(every_ms: u64) -> Duration {
        let t = Instant::now();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "selfcheck::tests::hang_child", "--nocapture"])
            .env("QRD_TEST_HANG_MS", every_ms.to_string())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(HANG_EXIT), "{text}");
        assert!(text.contains("blocking") && text.contains("nothing has run"));
        t.elapsed()
    }

    #[test]
    fn blocked_runtime_ends_the_process() {
        assert!(hang(20) >= Duration::from_millis(20) * HANG_LOOKS * 5 / 2);
    }

    /// With the real times: 90 seconds running, then a minute blocked.
    #[test]
    #[ignore]
    fn blocked_runtime_ends_the_process_after_a_minute() {
        let blocked = hang(1000).as_secs_f64() - 90.0;
        assert!((59.0..71.0).contains(&blocked), "{blocked}");
    }
}
