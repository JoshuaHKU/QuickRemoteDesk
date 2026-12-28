//! Which connections are really there now, and ending one of them (doc 70 §8).
//!
//! The access records alone cannot tell: a device that crashed never reports the end. But a
//! device lists the numbers of its connections in every heartbeat, every 3 seconds while it has
//! any. So a record is taken for running, over or unknown by the device's own last word:
//! records come from the database, heartbeats stay in memory.
//!
//! Numbers begin again when a device restarts. A record therefore speaks for its number only
//! while it is the latest one with it, and that is checked again whenever a command goes out, so
//! that an order to end one connection does not reach the next one that got its number.
//!
//! A narrow gap is left. The server only knows what has been recorded. If a device restarts and
//! gives the number away again, and the record of that new connection is still on its way when
//! the answer to a heartbeat is made, or the restart comes between that answer and the device
//! acting on it, the new connection is ended instead. It takes a restart, the same number and a
//! second or so; whoever it hits can connect again. Closing it takes a name for connections that
//! does not repeat, in the device's protocol.
//!
//! 此刻真正存在的连接，以及断开其中一条（文档 70 §8）。
//! 只看访问记录不够：设备崩溃时不会上报结束。但设备每次心跳都带上自己的连接编号，有连接时每 3 秒
//! 一次。所以一条记录是进行中、已结束还是未知，以设备最近一次说的为准。记录在数据库里，心跳只在
//! 内存里。
//! 设备重启后编号会重复，所以一条记录只有仍是该编号的最新一条时才算数，每次发出命令前都要再核对，
//! 以免断开某条连接的命令落到后来用了同一编号的连接上。
//!
//! 仍有一个极窄的窗口。服务器只知道已经记录下来的事：设备重启后把同一编号给了新连接，而生成心跳应答
//! 时新连接的记录还在路上，或者重启恰好发生在应答之后、设备执行之前，断开的就会是新连接。要同时碰上
//! 重启、编号相同和一两秒的时机；被误断的人可以重新连上。要彻底消除，设备协议里得有不重复的连接标识。

use crate::database::Database;
use crate::qrd::{self, ConnRow};
use hbb_common::log;
use serde_json::Value;
use sqlx::Row;
use std::{
    collections::{HashMap, HashSet},
    ops::DerefMut,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Numbers remembered per device.
const CONNS_MAX: usize = 256;
/// A device whose lists cannot be read in full is mentioned in the log this often.
const WARN_EVERY: Duration = Duration::from_secs(3600);
/// Records looked at per device: those of the numbers signed in last. What its heartbeat lists
/// comes on top.
pub(crate) const PER_DEVICE: usize = 200;
/// Records looked at in all.
const ALL_MAX: usize = 20_000;
/// Numbers from heartbeats that are looked for by themselves, for one list.
const ASKED_MAX: usize = 5_000;
/// Devices whose heartbeats are remembered. Over it a tenth is dropped, those silent longest: a
/// device that is there says so again within seconds.
///
/// 最多记住这么多台设备的心跳；超过时丢掉最久没有动静的十分之一，还在线的几秒内会再报。
const HEARD_MAX: usize = 20_000;
/// Heartbeats too old to matter are looked for this often.
const SWEEP_EVERY: Duration = Duration::from_secs(600);
/// Connections without a record that one device adds to the count of them: anybody can register a
/// device and list numbers.
///
/// 一台设备最多给“尚未登录或未上报”的数量加这么多：谁都能注册设备、编造编号。
const OTHERS_MAX: usize = 10;
/// The records of all devices are read again after this long.
const LIST_FRESH: Duration = Duration::from_millis(1500);
/// While somebody reads them again, others get what was read before, if it is no older.
const LIST_OLD: Duration = Duration::from_secs(10);
/// A heartbeat this old no longer says that a connection is there: two lost ones and some room.
const FRESH: Duration = Duration::from_secs(10);
/// The record of a sign-in and a heartbeat are two requests and may overtake each other: only a
/// heartbeat this much later proves by its silence that the connection is over.
///
/// 登录记录和心跳是两条请求，次序可能颠倒：晚这么多秒以上的心跳里没有该编号，才算已结束。
const SETTLE_SECS: i64 = 5;
/// What has been unknown for longer is not shown.
const UNKNOWN_MAX_SECS: i64 = 86_400;
/// After a start it takes this long at most until every device that is there has been heard.
const START_GRACE: Duration = Duration::from_secs(60);
/// How long a device is told again and again to end a connection.
const REPEAT: Duration = Duration::from_secs(60);

/// What a device said about its connections in a heartbeat.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Report {
    conns: Vec<i32>,
    /// Nothing was left out, so a number that is missing is a connection that is over.
    complete: bool,
}

impl Report {
    /// `conns` of a heartbeat. Devices leave it out when they have no connection. `None`: not
    /// a list, which says nothing at all.
    ///
    /// 心跳里的 `conns`；没有连接时设备不带这一项。不是数组时返回 `None`，等于什么也没说。
    pub(crate) fn parse(v: &Value) -> Option<Report> {
        if v.is_null() {
            return Some(Report {
                conns: Vec::new(),
                complete: true,
            });
        }
        let list = v.as_array()?;
        let mut conns = Vec::new();
        for x in list.iter().take(CONNS_MAX) {
            if let Some(n) = x.as_i64().and_then(|n| i32::try_from(n).ok()) {
                conns.push(n);
            }
        }
        let complete = conns.len() == list.len();
        Some(Report { conns, complete })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Running,
    /// The device has not said lately, or not clearly.
    Unknown,
    Over,
}

/// The last heartbeat of a device.
struct Heard {
    report: Report,
    at: Instant,
    /// The same moment in the clock the records use.
    secs: i64,
    /// When the log last said that a list was too long or malformed.
    warned: Option<Instant>,
}

/// A connection to be ended: repeated until the device no longer lists it.
///
/// 要断开的连接：反复下发，直到设备不再报告它。
struct Order {
    conn: i32,
    /// The record of its sign-in, and when that was made (0: not known). `None`: it has none, and
    /// the number alone has to do.
    /// 它的登录记录和记录时间（0 表示不知道）。`None`：没有记录，只能凭编号。
    auth: Option<(i64, i64)>,
    until: Instant,
}

/// The heartbeats and the open orders; one per server.
#[derive(Default)]
pub(crate) struct Live {
    started: Started,
    heard: Mutex<HashMap<String, Heard>>,
    /// When heartbeats were last looked through for old ones.
    swept: Mutex<Option<Instant>>,
    orders: Mutex<HashMap<String, Vec<Order>>>,
    all: Mutex<Shared>,
}

struct Started(Mutex<Instant>);

impl Default for Started {
    fn default() -> Self {
        Started(Mutex::new(Instant::now()))
    }
}

/// The records of all devices, shared by all pages. Never locked while they are read.
///
/// 所有设备的记录，各页面共用。读库期间不持锁。
#[derive(Default)]
struct Shared {
    kept: Option<(Instant, Arc<Records>)>,
    /// Somebody is reading them again.
    reading: bool,
    /// Counts [`Live::forget_all`]: what was being read then is not kept.
    forgotten: u64,
}

/// Ends [`Shared::reading`], also when the request that reads is given up.
struct Reading<'a>(&'a Mutex<Shared>);

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        lock(self.0).reading = false;
    }
}

/// The records of all devices or of one, and what was left out.
#[derive(Default)]
pub(crate) struct Records {
    pub rows: Vec<Current>,
    /// Of each device with more than [`PER_DEVICE`]: the newest one that is not in `rows`.
    cut: Vec<Current>,
    /// Numbers from heartbeats that were looked for by themselves: one that is not in `rows` has
    /// no sign-in.
    asked: HashSet<(String, i64)>,
    /// The devices that were looked at.
    devices: HashSet<String>,
    /// More than [`ALL_MAX`], or more than [`ASKED_MAX`].
    full: bool,
}

impl Records {
    /// Device and number of each of `rows`.
    pub(crate) fn numbers(&self) -> HashSet<(String, i64)> {
        let of = |r: &Current| (r.row.device_id.clone(), r.conn());
        self.rows.iter().map(of).collect()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The state of connection `conn`, whose sign-in was recorded at `auth_at`.
fn judge(heard: Option<&Heard>, conn: i64, auth_at: i64) -> State {
    let Some(h) = heard else {
        return State::Unknown;
    };
    if h.report.conns.iter().any(|c| i64::from(*c) == conn) {
        return if h.at.elapsed() < FRESH {
            State::Running
        } else {
            State::Unknown
        };
    }
    // Both times are whole seconds, hence `>` and not `>=`. However old the heartbeat is by
    // now, what it ended stays ended.
    // 两个时间都只精确到秒，所以用 `>`。之后心跳再旧，已结束的仍是已结束。
    if h.report.complete && settled(auth_at, h.secs) {
        return State::Over;
    }
    State::Unknown
}

/// Whether a heartbeat at `at` is late enough to prove by its silence that a connection signed in
/// at `auth_at` is over.
fn settled(auth_at: i64, at: i64) -> bool {
    at - auth_at > SETTLE_SECS
}

impl Live {
    /// A heartbeat of `device`. True when it was worth a line in the log.
    pub(crate) fn note(&self, device: &str, report: &Report) -> bool {
        let mut heard = lock(&self.heard);
        if !heard.contains_key(device) {
            self.make_room(&mut heard);
        }
        let mut warned = heard.get(device).and_then(|h| h.warned);
        let warn = !report.complete && warned.map_or(true, |t| t.elapsed() >= WARN_EVERY);
        if warn {
            warned = Some(Instant::now());
        }
        heard.insert(
            device.to_owned(),
            Heard {
                report: report.clone(),
                at: Instant::now(),
                secs: qrd::now_secs(),
                warned,
            },
        );
        drop(heard);
        if warn {
            log::warn!("qrd: {device} sent a list of connections that is too long or malformed");
        }
        warn
    }

    /// The connections of all devices that may be there: every number in their heartbeats, and the
    /// sign-ins of the last day. At most [`LIST_FRESH`] old. The states are not part of it: they
    /// come from the heartbeats each time.
    ///
    /// 所有设备可能仍在的连接：心跳里的全部编号，加上一天内的登录。最多旧 [`LIST_FRESH`]。状态不在里
    /// 面，每次都按心跳现算。
    pub(crate) async fn all(&self, db: &Database) -> hbb_common::ResultType<Arc<Records>> {
        let (_reading, forgotten) = {
            let mut a = lock(&self.all);
            if let Some((at, r)) = a.kept.as_ref() {
                let age = at.elapsed();
                if age < LIST_FRESH || (a.reading && age < LIST_OLD) {
                    return Ok(r.clone());
                }
            }
            a.reading = true;
            (Reading(&self.all), a.forgotten)
        };
        let mut heard: Vec<(String, Vec<i32>)> = lock(&self.heard)
            .iter()
            .filter(|(_, h)| !h.report.conns.is_empty())
            .filter(|(_, h)| qrd::now_secs() - h.secs <= UNKNOWN_MAX_SECS)
            .map(|(d, h)| (d.clone(), h.report.conns.clone()))
            .collect();
        let mut r = recent(db).await?;
        // Only devices with records can have one for a number.
        heard.retain(|(d, _)| r.devices.contains(d));
        let known = r.numbers();
        let mut asked: Vec<(String, i64)> = heard
            .into_iter()
            .flat_map(|(d, v)| v.into_iter().map(move |n| (d.clone(), i64::from(n))))
            .filter(|n| !known.contains(n))
            .collect();
        r.full |= asked.len() > ASKED_MAX;
        asked.truncate(ASKED_MAX);
        if !asked.is_empty() {
            r.rows.extend(of_numbers(db, &asked).await?);
            r.asked = asked.into_iter().collect();
            r.rows
                .sort_by_key(|c| std::cmp::Reverse((c.auth_at, c.row.id)));
        }
        let r = Arc::new(r);
        self.keep(forgotten, &r);
        Ok(r)
    }

    /// Keeps `r` for the next ones who ask, unless [`Self::forget_all`] came after `forgotten`.
    fn keep(&self, forgotten: u64, r: &Arc<Records>) -> bool {
        let mut a = lock(&self.all);
        let still = a.forgotten == forgotten;
        if still {
            a.kept = Some((Instant::now(), r.clone()));
        }
        still
    }

    /// Before a device is added: drops the heartbeats that no longer matter, and when there are
    /// too many still, those of the devices silent longest.
    ///
    /// 加入新设备之前：清掉不再有用的心跳；仍然太多时，清掉最久没有动静的设备。
    fn make_room(&self, heard: &mut HashMap<String, Heard>) {
        let mut swept = lock(&self.swept);
        let full = heard.len() >= HEARD_MAX;
        if !full && swept.is_some_and(|t| t.elapsed() < SWEEP_EVERY) {
            return;
        }
        *swept = Some(Instant::now());
        let now = qrd::now_secs();
        heard.retain(|_, h| now - h.secs <= UNKNOWN_MAX_SECS);
        if heard.len() >= HEARD_MAX {
            let mut at: Vec<Instant> = heard.values().map(|h| h.at).collect();
            let (_, last, _) = at.select_nth_unstable(HEARD_MAX / 10);
            let last = *last;
            heard.retain(|_, h| h.at > last);
        }
    }

    /// The numbers in the last heartbeat of `device`.
    fn listed(&self, device: &str) -> Vec<i32> {
        lock(&self.heard)
            .get(device)
            .map(|h| h.report.conns.clone())
            .unwrap_or_default()
    }

    /// [`current`] of one device, with every connection that its heartbeat lists.
    ///
    /// 一台设备的 [`current`]，心跳里报告的连接一定包括在内。
    pub(crate) async fn of(&self, db: &Database, device: &str) -> hbb_common::ResultType<Records> {
        current(db, device, &self.listed(device)).await
    }

    /// The next [`Self::all`] reads the records again.
    pub(crate) fn forget_all(&self) {
        let mut a = lock(&self.all);
        a.kept = None;
        a.forgotten += 1;
    }

    /// The numbers in the last heartbeat of `device` that have no sign-in in `r`, which is
    /// [`Self::of`] it. And whether there may be connections that are neither in these nor in
    /// `r`: the heartbeat is not recent, or lists one that `r` was not read for; or there was none
    /// though the device is `online` or the server has just started.
    ///
    /// `device` 最近一次心跳里、在 `r`（对它调用 [`Self::of`] 的结果）中没有登录记录的编号；以及是否还可
    /// 能有两边都没有的连接：心跳不够新，或其中有读取 `r` 时还没有的编号；或者还没有收到过心跳，而设备在线
    /// （`online`）或服务端刚启动。
    pub(crate) fn unrecorded(&self, r: &Records, device: &str, online: bool) -> (Vec<i32>, bool) {
        let heard = lock(&self.heard);
        let Some(h) = heard.get(device) else {
            let just_started = lock(&self.started.0).elapsed() < START_GRACE;
            return (Vec::new(), online || just_started);
        };
        let known = r.numbers();
        let without = h.report.conns.iter().copied();
        let of = |n: &i32| (device.to_owned(), i64::from(*n));
        let (asked, new): (Vec<i32>, Vec<i32>) = without
            .filter(|n| !known.contains(&of(n)))
            .partition(|n| r.asked.contains(&of(n)));
        if h.at.elapsed() < FRESH {
            return (asked, !new.is_empty());
        }
        let old = qrd::now_secs() - h.secs > UNKNOWN_MAX_SECS;
        (Vec::new(), !old && !(asked.is_empty() && new.is_empty()))
    }

    /// Whether a connection that is there may be missing in `r`: there were too many records, or
    /// a device's list cannot be read in full. What is over is not missed.
    ///
    /// `r` 是否可能漏掉了仍存在的连接：记录太多被截掉，或某台设备的列表读不全。已经结束的不算漏掉。
    pub(crate) fn missed(&self, r: &Records) -> bool {
        let known = r.numbers();
        let unread = |(d, h): (&String, &Heard)| {
            !h.report.complete && h.at.elapsed() < FRESH && r.devices.contains(d)
        };
        r.full
            || lock(&self.heard).iter().any(unread)
            || r.cut.iter().any(|c| {
                let device = &c.row.device_id;
                if let Some(h) = lock(&self.heard).get(device) {
                    if h.report.complete {
                        return !h.report.conns.iter().all(|n| {
                            let n = (device.clone(), i64::from(*n));
                            known.contains(&n) || r.asked.contains(&n)
                        });
                    }
                }
                !self.stale(c)
            })
    }

    pub(crate) fn state(&self, r: &Current) -> State {
        let heard = lock(&self.heard);
        judge(heard.get(&r.row.device_id), r.conn(), r.auth_at)
    }

    /// Whether a connection in state `Unknown` has been so for too long to be shown.
    pub(crate) fn stale(&self, r: &Current) -> bool {
        let last = lock(&self.heard)
            .get(&r.row.device_id)
            .map_or(r.auth_at, |h| h.secs.max(r.auth_at));
        qrd::now_secs() - last > UNKNOWN_MAX_SECS
    }

    /// How many connections devices list now that are none of `known` (device, number): not
    /// signed in yet, or not recorded.
    pub(crate) fn others(&self, known: &HashSet<(String, i64)>) -> usize {
        lock(&self.heard)
            .iter()
            .filter(|(_, h)| h.at.elapsed() < FRESH)
            .map(|(d, h)| {
                h.report
                    .conns
                    .iter()
                    .filter(|c| !known.contains(&(d.clone(), i64::from(**c))))
                    .take(OTHERS_MAX)
                    .count()
            })
            .sum()
    }

    /// Has `device` told in each heartbeat to end `conn`, as long as that is `auth_id`'s,
    /// recorded at `auth_at`.
    pub(crate) fn order(&self, device: &str, conn: i32, auth_id: i64, auth_at: i64) {
        self.add_order(device, conn, Some((auth_id, auth_at)));
    }

    /// The same for a connection without a sign-in on record, which the last heartbeat listed.
    /// Only its number says which one is meant, so it goes out only in the answer to a heartbeat
    /// that lists the number, and the first complete one without it ends the order: after a
    /// restart the number is somebody else's. For ending all connections of a device; not for
    /// picking one.
    ///
    /// 同上，用于最近一次心跳里有、但没有登录记录的连接。只有编号能说明是哪一条，所以只在应答报告了该
    /// 编号的心跳时下发；第一次完整而没有它的心跳就使命令作废，因为设备重启后编号会给别的连接。只用于
    /// 断开一台设备的全部连接，不用于挑出其中一条。
    pub(crate) fn order_unrecorded(&self, device: &str, conn: i32) {
        self.add_order(device, conn, None);
    }

    fn add_order(&self, device: &str, conn: i32, auth: Option<(i64, i64)>) {
        let mut m = lock(&self.orders);
        let now = Instant::now();
        m.retain(|_, v| {
            v.retain(|o| o.until > now);
            !v.is_empty()
        });
        let v = m.entry(device.to_owned()).or_default();
        v.retain(|o| o.conn != conn);
        v.push(Order {
            conn,
            auth,
            until: now + REPEAT,
        });
    }

    /// As if the server had been started a while ago.
    #[cfg(test)]
    pub(crate) fn started_long_ago(&self) {
        *lock(&self.started.0) -= START_GRACE;
    }

    #[cfg(test)]
    pub(crate) fn forget_orders(&self) {
        lock(&self.orders).clear();
    }

    /// The connections to end that go into the answer to this heartbeat. `queued` are the
    /// commands taken from the database for it: a bare number is passed on as it is; one with
    /// its record is treated like an order, so it is repeated if the answer gets lost.
    ///
    /// 本次心跳应答要带上的断开命令。`queued` 是为它从数据库取出的：只有编号的原样下发；写明是哪条
    /// 记录的当作待断开处理，应答丢了还会再发。
    pub(crate) async fn to_end(
        &self,
        db: &Database,
        device: &str,
        report: Option<&Report>,
        queued: Vec<Value>,
    ) -> Vec<i32> {
        let mut out: Vec<i32> = Vec::new();
        for q in queued {
            // The device reads the list as 32-bit numbers and drops all of it if one is not.
            // 设备按 32 位整数读这个列表，有一个不是就整个丢掉。
            let num = |v: &Value| v.as_i64().and_then(|n| i32::try_from(n).ok());
            if let Some(n) = num(&q) {
                out.push(n);
            } else if let (Some(n), Some(a)) = (num(&q["conn"]), q["auth_id"].as_i64()) {
                self.order(device, n, a, q["auth_at"].as_i64().unwrap_or(0));
            }
        }
        // Finished: what has run out, and what the device no longer lists -- unless the sign-in is
        // so recent that this heartbeat may have been written before it.
        // 不再下发的：到时限的，和设备不再报告的；登录刚发生的除外，这次心跳可能写在它之前。
        let now = qrd::now_secs();
        let listed = |n: &i32| report.is_some_and(|r| r.conns.contains(n));
        let open: Vec<(i32, i64)> = {
            let mut m = lock(&self.orders);
            let Some(v) = m.get_mut(device) else {
                return out;
            };
            v.retain(|o| {
                let gone = report.is_some_and(|r| r.complete) && !listed(&o.conn);
                // One without a record was in a heartbeat before: this one is not too early.
                // 没有记录的已在之前的心跳里出现过，不存在“来得太早”。
                let gone = gone && o.auth.map_or(true, |a| settled(a.1, now));
                !gone && o.until > Instant::now()
            });
            for o in v.iter().filter(|o| o.auth.is_none() && listed(&o.conn)) {
                if !out.contains(&o.conn) {
                    out.push(o.conn);
                }
            }
            let open = v.iter().filter_map(|o| Some((o.conn, o.auth?.0))).collect();
            if v.is_empty() {
                m.remove(device);
            }
            open
        };
        // Every time: the numbers may have been given to other connections meanwhile.
        // 每次都查：这期间编号可能已给了别的连接。
        let now_theirs = match latest(db, device, open.iter().map(|o| o.0).collect()).await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("qrd: orders to end connections on {device} not sent now: {e}");
                return out;
            }
        };
        for ((conn, auth_id), theirs) in open.into_iter().zip(now_theirs) {
            if theirs == Some(auth_id) {
                if !out.contains(&conn) {
                    out.push(conn);
                }
                continue;
            }
            log::info!(
                "qrd: order to end #{conn} on {device} dropped: another connection has the number"
            );
            if let Some(v) = lock(&self.orders).get_mut(device) {
                v.retain(|o| (o.conn, o.auth.map(|a| a.0)) != (conn, Some(auth_id)));
            }
        }
        out
    }
}

/// The sign-in that a connection number stands for at present.
pub(crate) struct Current {
    pub row: ConnRow,
    pub auth_at: i64,
}

impl Current {
    pub(crate) fn conn(&self) -> i64 {
        self.row.conn_id.unwrap_or(-1)
    }
}

/// The columns [`read`] takes, from `a`.
const COLUMNS: &str = "a.id, a.device_id, a.conn_id, a.session_id, a.action, a.peer_id,
    a.peer_name, a.ip, a.conn_type, a.primary_auth, a.same_account, a.source, a.created_at,
    cast(strftime('%s', a.created_at) as integer) as at_secs";
/// Ranks the records of a number, latest first. By time, then by row: records mirrored from the
/// other server get their row when they arrive, which may be after newer ones.
///
/// 一个编号的各条记录，最新的在前。先按时间、再按行号：从另一台服务器镜像来的记录，行号按到达的先后给，
/// 可能比更新的记录还大。
const NTH: &str = "row_number() over (partition by a.device_id, a.conn_id
                       order by a.created_at desc, a.id desc) as nth";
/// The records that say something about a number.
const SAYS: &str = "a.conn_id is not null and a.action in ('new', 'auth', 'close')";

fn read(r: &sqlx::sqlite::SqliteRow) -> Current {
    Current {
        row: qrd::conn_row(r),
        auth_at: r.try_get("at_secs").unwrap_or(0),
    }
}

/// The sign-ins of the last 30 days of `device` that are the last thing known about their
/// number: neither an end nor a newer connection follows. The newest first, but those of the
/// numbers `listed` before all; [`PER_DEVICE`] more than there are of these.
///
/// 30 天内 `device` 的登录记录，且是该编号的最后一条：其后既没有结束，也没有更新的连接。先取 `listed`
/// 里的编号，其余新的在前，再补 [`PER_DEVICE`] 条。
async fn current(db: &Database, device: &str, listed: &[i32]) -> hbb_common::ResultType<Records> {
    let most = PER_DEVICE + listed.len();
    let first = listed
        .iter()
        .map(i32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "with r as (
            select {COLUMNS}, {NTH} from audit_conn a
            where a.device_id = ? and a.created_at >= datetime('now', '-30 days') and {SAYS})
         select * from r where nth = 1 and action = 'auth'
         order by case when conn_id in ({first}) then 0 else 1 end, created_at desc, id desc limit ?"
    );
    let of = |n: &i32| (device.to_owned(), i64::from(*n));
    let asked = listed.iter().map(of).collect();
    let device = device.to_owned();
    db.with_conn(|mut c| async move {
        // One more, to know that there are more.
        let mut rows: Vec<Current> = sqlx::query(&sql)
            .bind(&device)
            .bind(most as i64 + 1)
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .map(read)
            .collect();
        let cut = rows.split_off(most.min(rows.len()));
        Ok(Records {
            rows,
            cut,
            asked,
            devices: HashSet::from([device]),
            full: false,
        })
    })
    .await
}

/// As [`current`] for all devices, but only sign-ins of the last day. What is older is there only
/// if a heartbeat lists it: without one it has been unknown for too long. The devices are taken
/// from the index one by one and then each one's last day, so the time does not grow with the
/// records of older days.
///
/// 与 [`current`] 相同，但针对所有设备，且只看一天内的登录。更早的只有心跳里有才可能还在；没有心跳的，
/// 未知得太久，不必再列。从索引里逐个取出设备，再各取最近一天，所以耗时不随更早的记录增长。
async fn recent(db: &Database) -> hbb_common::ResultType<Records> {
    let sql = recent_sql();
    db.with_conn(|mut c| async move {
        let devices: Vec<String> = sqlx::query_scalar(DEVICES).fetch_all(c.deref_mut()).await?;
        // One more of each, to know that there are more.
        let rows = sqlx::query(&sql)
            .bind(serde_json::to_string(&devices)?)
            .bind(PER_DEVICE as i64 + 1)
            .bind(ALL_MAX as i64 + 1)
            .fetch_all(c.deref_mut())
            .await?;
        let mut out = Records {
            full: rows.len() > ALL_MAX,
            devices: devices.into_iter().collect(),
            ..Default::default()
        };
        for r in rows.iter().take(ALL_MAX) {
            let pos: i64 = r.try_get("pos")?;
            let to = if pos <= PER_DEVICE as i64 {
                &mut out.rows
            } else {
                &mut out.cut
            };
            to.push(read(r));
        }
        Ok(out)
    })
    .await
}

/// Every device with records, one step in the index for each.
const DEVICES: &str = "with recursive d(id) as (
    select min(device_id) from audit_conn
    union all
    select (select min(device_id) from audit_conn where device_id > d.id)
    from d where d.id is not null)
 select id from d where id is not null";

fn recent_sql() -> String {
    format!(
        "with r as (
            select {COLUMNS}, {NTH}
            from json_each(?) d cross join audit_conn a
            where a.device_id = d.value and a.created_at >= datetime('now', '-{UNKNOWN_MAX_SECS} seconds')
              and {SAYS}),
         p as (
            select *, row_number() over (partition by device_id
                                         order by created_at desc, id desc) as pos
            from r where nth = 1 and action = 'auth')
         select * from p where pos <= ? order by created_at desc, id desc limit ?"
    )
}

/// As [`current`], for these numbers (device, number) only.
async fn of_numbers(
    db: &Database,
    numbers: &[(String, i64)],
) -> hbb_common::ResultType<Vec<Current>> {
    let sql = of_numbers_sql();
    let numbers = serde_json::to_string(numbers)?;
    db.with_conn(|mut c| async move {
        let rows = sqlx::query(&sql)
            .bind(numbers)
            .fetch_all(c.deref_mut())
            .await?;
        Ok(rows.iter().map(read).collect())
    })
    .await
}

fn of_numbers_sql() -> String {
    format!(
        "with p as (
            select json_extract(value, '$[0]') as device, json_extract(value, '$[1]') as conn
            from json_each(?)),
         d as (select distinct device from p),
         r as (
            select {COLUMNS}, {NTH} from d cross join audit_conn a
            where a.device_id = d.device and a.created_at >= datetime('now', '-30 days') and {SAYS}
              and (a.device_id, a.conn_id) in (select device, conn from p))
         select * from r where nth = 1 and action = 'auth'"
    )
}

/// For each of `conns` on `device`, the record it stands for now, if that is a sign-in. Latest as
/// in [`NTH`].
async fn latest(
    db: &Database,
    device: &str,
    conns: Vec<i32>,
) -> hbb_common::ResultType<Vec<Option<i64>>> {
    let device = device.to_owned();
    db.with_conn(|mut c| async move {
        let mut out = Vec::with_capacity(conns.len());
        for conn in conns {
            let r = sqlx::query(
                "select id, action from audit_conn where device_id = ? and conn_id = ?
                 and action in ('new', 'auth', 'close') order by created_at desc, id desc limit 1",
            )
            .bind(&device)
            .bind(conn)
            .fetch_optional(c.deref_mut())
            .await?;
            out.push(
                r.filter(|r| r.try_get::<String, _>(1).is_ok_and(|a| a == "auth"))
                    .and_then(|r| r.try_get(0).ok()),
            );
        }
        Ok(out)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use serde_json::json;

    fn heard(conns: Value, ago: u64, secs: i64) -> Heard {
        Heard {
            report: Report::parse(&conns).unwrap(),
            at: Instant::now() - Duration::from_secs(ago),
            secs,
            warned: None,
        }
    }

    #[test]
    fn the_list_of_a_heartbeat() {
        let p = |v: Value| Report::parse(&v);
        let r = |conns: &[i32], complete| {
            Some(Report {
                conns: conns.to_vec(),
                complete,
            })
        };
        assert_eq!(p(Value::Null), r(&[], true));
        assert_eq!(p(json!([])), r(&[], true));
        assert_eq!(p(json!([7, 9])), r(&[7, 9], true));
        // What cannot be read makes the list incomplete, not shorter.
        assert_eq!(p(json!([7, "8", null, 1.5, 1u64 << 40])), r(&[7], false));
        for bad in [json!("7"), json!(7), json!({"0": 7}), json!(true)] {
            assert_eq!(p(bad), None);
        }
        let long: Vec<i32> = (0..257).collect();
        let got = p(json!(long)).unwrap();
        assert_eq!((got.conns.len(), got.complete), (256, false));
        assert!(p(json!(long[..256])).unwrap().complete);
    }

    #[test]
    fn what_a_heartbeat_says_about_a_record() {
        use State::*;
        let t = 1_000_000;
        for (conns, ago, secs, want) in [
            (json!([5]), 0, t + 60, Running),
            (json!([5]), 9, t + 60, Running),
            (json!([5]), 11, t + 60, Unknown),
            (json!([4, 6]), 0, t + 60, Over),
            // However long ago: over stays over.
            (json!([4]), 3600, t + 60, Over),
            (json!([]), 14, t + 60, Over),
            // Too close to the sign-in, or before it.
            (json!([]), 0, t + 5, Unknown),
            (json!([]), 0, t + 6, Over),
            (json!([]), 0, t - 60, Unknown),
            // An incomplete list ends nothing.
            (json!([4, "x"]), 0, t + 60, Unknown),
            (json!([5, "x"]), 0, t + 60, Running),
        ] {
            let h = heard(conns.clone(), ago, secs);
            assert_eq!(judge(Some(&h), 5, t), want, "{conns} {ago} {}", secs - t);
        }
        assert_eq!(judge(None, 5, t), Unknown);
    }

    #[test]
    fn an_order_runs_out() {
        let l = Live::default();
        l.order("a", 7, 1, 0);
        l.order("a", 7, 2, 0);
        assert_eq!(lock(&l.orders)["a"].len(), 1, "one per number");
        lock(&l.orders).get_mut("a").unwrap()[0].until = Instant::now();
        l.order("b", 7, 3, 0);
        assert!(!lock(&l.orders).contains_key("a"));
    }

    #[test]
    fn a_bad_list_is_mentioned_once_an_hour() {
        let l = Live::default();
        let bad = Report::parse(&json!([1, "x"])).unwrap();
        let good = Report::parse(&json!([1])).unwrap();
        assert!(!l.note("a", &good));
        assert!(l.note("a", &bad));
        assert!(!l.note("a", &bad));
        assert!(!l.note("a", &good));
        assert!(!l.note("a", &bad), "a good one between does not start over");
        assert!(l.note("b", &bad), "each device for itself");
        let ago = Instant::now().checked_sub(WARN_EVERY);
        lock(&l.heard).get_mut("a").unwrap().warned = ago;
        assert!(l.note("a", &bad));
    }

    async fn db() -> (tempfile::TempDir, Database) {
        crate::database::tests::temp_db().await
    }

    /// Records made `secs` ago, in this order.
    async fn records(db: &Database, of: &[(&str, i64, &str, i64)]) -> Vec<i64> {
        let mut c = db.conn().await.unwrap();
        let mut ids = Vec::new();
        for (device, conn, action, secs) in of {
            let r = sqlx::query(
                "insert into audit_conn(device_id, conn_id, action, nonce, created_at)
                 values(?, ?, ?, lower(hex(randomblob(8))), datetime('now', ?))",
            )
            .bind(device)
            .bind(conn)
            .bind(action)
            .bind(format!("-{secs} seconds"))
            .execute(c.deref_mut())
            .await
            .unwrap();
            ids.push(r.last_insert_rowid());
        }
        ids
    }

    /// Records mirrored from the other server late have higher rows than newer ones.
    #[tokio::test]
    async fn a_record_that_arrives_late_is_not_the_latest() {
        let (_d, db) = db().await;
        let id = records(
            &db,
            &[
                ("a", 7, "auth", 60),
                ("a", 8, "auth", 60),
                ("a", 9, "close", 60),
                // Late: from before the device restarted.
                ("a", 7, "auth", 600),
                ("a", 7, "close", 500),
                ("a", 8, "new", 600),
                ("a", 9, "auth", 600),
                // The same second: the row decides.
                ("a", 10, "auth", 30),
                ("a", 10, "close", 30),
            ],
        )
        .await;
        let l = Live::default();
        let all = l.all(&db).await.unwrap();
        let got: Vec<i64> = all.rows.iter().map(|r| r.row.id).collect();
        assert_eq!(got, [id[1], id[0]]);
        assert_eq!(
            latest(&db, "a", vec![7, 8, 9, 10, 11]).await.unwrap(),
            [Some(id[0]), Some(id[1]), None, None, None]
        );
        // So an order reaches the running one, and an order for the old one does not.
        let report = Report::parse(&json!([7, 8])).unwrap();
        l.order("a", 7, id[0], 0);
        l.order("a", 8, id[5], 0);
        assert_eq!(l.to_end(&db, "a", Some(&report), vec![]).await, [7]);
    }

    /// A heartbeat may have been written before a sign-in that is already recorded.
    #[tokio::test]
    async fn an_order_outlives_a_heartbeat_that_was_faster() {
        let (_d, db) = db().await;
        let id = records(&db, &[("a", 7, "auth", 2), ("a", 8, "auth", 60)]).await;
        let l = Live::default();
        let now = qrd::now_secs();
        let queued = |i: usize, conn: i32, secs: i64| json!({"conn": conn, "auth_id": id[i], "auth_at": now - secs});
        let none = Report::parse(&Value::Null).unwrap();
        let q = vec![queued(0, 7, 2), queued(1, 8, 60)];
        assert_eq!(l.to_end(&db, "a", Some(&none), q).await, [7]);
        let there = Report::parse(&json!([7])).unwrap();
        assert_eq!(l.to_end(&db, "a", Some(&there), vec![]).await, [7]);
        lock(&l.orders).get_mut("a").unwrap()[0].auth = Some((id[0], now - 60));
        assert!(l.to_end(&db, "a", Some(&none), vec![]).await.is_empty());
        assert!(l.to_end(&db, "a", Some(&there), vec![]).await.is_empty());
    }

    /// One device with many records does not push the others out, and it is said when something
    /// that is there may be missing.
    #[tokio::test]
    async fn too_many_records_of_one_device() {
        let (_d, db) = db().await;
        let many: Vec<_> = (0..PER_DEVICE as i64 + 5)
            .map(|n| ("a", n, "auth", 1000 - n))
            .collect();
        records(&db, &many).await;
        records(&db, &[("b", 1, "auth", 5000)]).await;
        let l = Live::default();
        let all = l.all(&db).await.unwrap();
        let of = |d: &str| all.rows.iter().filter(|r| r.row.device_id == d).count();
        assert_eq!((of("a"), of("b")), (PER_DEVICE, 1));
        assert_eq!(all.rows[0].conn(), PER_DEVICE as i64 + 4, "the newest");
        assert!(l.missed(&all), "nothing heard");
        for (conns, want) in [
            (json!([100]), false),
            (json!([2, 100]), true),
            (Value::Null, false),
            (json!([100, "x"]), true),
        ] {
            l.note("a", &Report::parse(&conns).unwrap());
            assert_eq!(l.missed(&all), want, "{conns}");
        }
        assert_eq!(l.of(&db, "b").await.unwrap().rows.len(), 1);
        // What the device lists is there, however old; what has no sign-in is not missed.
        l.note("a", &Report::parse(&json!([2, 100, 999])).unwrap());
        l.forget_all();
        let all = l.all(&db).await.unwrap();
        let one = l.of(&db, "a").await.unwrap();
        for r in [&*all, &one] {
            let got: Vec<i64> = r.rows.iter().map(Current::conn).collect();
            assert!(got.contains(&2) && got.contains(&100) && got.contains(&204));
            assert!(!l.missed(r));
        }
        let of = |d: &str| all.rows.iter().filter(|r| r.row.device_id == d).count();
        assert_eq!((of("a"), of("b")), (PER_DEVICE + 1, 1), "2 as well");
        let order: Vec<i64> = all.rows.iter().map(|r| r.auth_at).collect();
        assert!(order.windows(2).all(|w| w[0] >= w[1]), "newest first");
        // One more in a later heartbeat than the records were read for.
        l.note("a", &Report::parse(&json!([1])).unwrap());
        assert!(l.missed(&all));
    }

    #[tokio::test]
    async fn the_records_are_read_once_for_all_pages() {
        let (_d, db) = db().await;
        let l = Live::default();
        let a = l.all(&db).await.unwrap();
        records(&db, &[("a", 7, "auth", 60)]).await;
        assert!(Arc::ptr_eq(&a, &l.all(&db).await.unwrap()));
        l.forget_all();
        assert_eq!(l.all(&db).await.unwrap().rows.len(), 1);
        // By itself, after a while.
        records(&db, &[("a", 8, "auth", 60)]).await;
        let age = |by: Duration| {
            let mut s = lock(&l.all);
            s.kept.as_mut().unwrap().0 = Instant::now().checked_sub(by).unwrap();
        };
        age(LIST_FRESH);
        let two = l.all(&db).await.unwrap();
        assert_eq!(two.rows.len(), 2);
        // While somebody reads: what there is, unless it is old or was thrown away.
        records(&db, &[("a", 9, "auth", 60)]).await;
        age(LIST_FRESH);
        lock(&l.all).reading = true;
        assert!(Arc::ptr_eq(&two, &l.all(&db).await.unwrap()));
        age(LIST_OLD);
        assert_eq!(l.all(&db).await.unwrap().rows.len(), 3);
        assert!(!lock(&l.all).reading);
        // What was read before something was ended is not kept.
        l.forget_all();
        assert!(!l.keep(0, &two));
        assert!(lock(&l.all).kept.is_none());
    }

    /// Heartbeats do not pile up, and a device that made up numbers does not count for many.
    #[test]
    fn heartbeats_are_forgotten() {
        let l = Live::default();
        let r = Report::parse(&json!((0..200).collect::<Vec<i32>>())).unwrap();
        l.note("old", &r);
        l.note("a", &r);
        assert_eq!(l.others(&HashSet::new()), 2 * OTHERS_MAX);
        lock(&l.heard).get_mut("old").unwrap().secs -= UNKNOWN_MAX_SECS + 1;
        l.note("b", &r);
        assert_eq!(lock(&l.heard).len(), 3, "not looked at each time");
        *lock(&l.swept) = Instant::now().checked_sub(SWEEP_EVERY);
        l.note("c", &r);
        assert!(!lock(&l.heard).contains_key("old"));
        let none = Report::default();
        for n in 0..HEARD_MAX {
            l.note(&n.to_string(), &none);
            if n % 1000 == 0 {
                l.note("a", &r);
            }
        }
        let heard = lock(&l.heard);
        assert!(heard.len() <= HEARD_MAX && heard.len() > HEARD_MAX / 2);
        assert!(!heard.contains_key("b"), "silent longest");
        assert!(heard.contains_key("a") && heard.contains_key(&(HEARD_MAX - 1).to_string()));
    }

    /// A connection without a record is ended by its number, only while the device lists it.
    #[tokio::test]
    async fn an_order_without_a_record() {
        let (_d, db) = db().await;
        let l = Live::default();
        let p = |v: Value| Report::parse(&v).unwrap();
        let there = p(json!([7, 8]));
        l.note("a", &there);
        let r = l.of(&db, "a").await.unwrap();
        assert_eq!(l.unrecorded(&r, "a", true), (vec![7, 8], false));
        // One more since the records were read; and a heartbeat that is not recent.
        l.note("a", &p(json!([7, 9])));
        assert_eq!(l.unrecorded(&r, "a", true), (vec![7], true));
        lock(&l.heard).get_mut("a").unwrap().at -= FRESH;
        assert_eq!(l.unrecorded(&r, "a", true), (vec![], true));
        lock(&l.heard).get_mut("a").unwrap().secs -= UNKNOWN_MAX_SECS + 1;
        assert_eq!(l.unrecorded(&r, "a", true), (vec![], false));
        // Never heard: a server that has just started cannot tell; later only a device that is
        // online matters.
        assert_eq!(l.unrecorded(&r, "b", false), (vec![], true));
        l.started_long_ago();
        assert_eq!(l.unrecorded(&r, "b", false), (vec![], false));
        assert_eq!(l.unrecorded(&r, "b", true), (vec![], true));

        l.order_unrecorded("a", 7);
        assert!(l.to_end(&db, "a", None, vec![]).await.is_empty());
        let odd = p(json!([8, "x"]));
        assert!(l.to_end(&db, "a", Some(&odd), vec![]).await.is_empty());
        assert_eq!(l.to_end(&db, "a", Some(&there), vec![]).await, [7]);
        assert_eq!(l.to_end(&db, "a", Some(&there), vec![]).await, [7]);
        assert!(l.to_end(&db, "b", Some(&there), vec![]).await.is_empty());
        // Gone once: the number may be somebody else's from here on.
        let gone = p(json!([8]));
        assert!(l.to_end(&db, "a", Some(&gone), vec![]).await.is_empty());
        assert!(l.to_end(&db, "a", Some(&there), vec![]).await.is_empty());
    }

    /// The list reads little however many records there are, and nothing is lost by that. Prints the
    /// times and how the tables are read: `cargo test --lib a_large_table -- --nocapture`.
    #[tokio::test]
    async fn a_large_table() {
        const DEVICES: i64 = 300;
        const EACH: i64 = 1000;
        let (_d, db) = db().await;
        let mut c = db.conn().await.unwrap();
        // 30 days of every device, evenly: signed in, then the end.
        sqlx::query(
            "with recursive d(d) as (select 0 union all select d + 1 from d where d + 1 < ?1),
                            n(n) as (select 0 union all select n + 1 from n where n + 1 < ?2)
             insert into audit_conn(device_id, conn_id, action, nonce, created_at)
             select 'dev' || d, n / 2, case n % 2 when 0 then 'auth' else 'close' end, 'n' || n,
                    datetime('now', '-29 days', '+' || (n * 2500000 / ?2) || ' seconds')
             from d cross join n",
        )
        .bind(DEVICES)
        .bind(EACH)
        .execute(c.deref_mut())
        .await
        .unwrap();
        drop(c);
        // Two weeks old and still there, and one signed in just now.
        let day = 86_400;
        let id = records(
            &db,
            &[("dev7", 9000, "auth", 14 * day), ("dev8", 9001, "auth", 5)],
        )
        .await;
        let l = Live::default();
        l.note("dev7", &Report::parse(&json!([9000, 9002])).unwrap());
        let t = Instant::now();
        let all = l.all(&db).await.unwrap();
        let took = t.elapsed();
        let t = Instant::now();
        let one = l.of(&db, "dev7").await.unwrap();
        println!(
            "{} records: all devices {took:?}, one {:?}",
            DEVICES * EACH,
            t.elapsed()
        );
        assert_eq!(
            all.rows.iter().map(|r| r.row.id).collect::<Vec<_>>(),
            [id[1], id[0]]
        );
        assert_eq!(one.rows[0].row.id, id[0]);
        assert!(!l.missed(&all) && !l.missed(&one));
        assert!(all.asked.contains(&("dev7".to_owned(), 9002)));

        // Not timed: the records of older days are not read at all.
        let mut c = db.conn().await.unwrap();
        for (sql, bounds) in [
            (super::DEVICES.to_owned(), &["device_id>"][..]),
            (recent_sql(), &["device_id=", "created_at>"]),
            (of_numbers_sql(), &["device_id=", "created_at>"]),
        ] {
            let plan: Vec<String> = sqlx::query(&format!("explain query plan {sql}"))
                .fetch_all(c.deref_mut())
                .await
                .unwrap()
                .iter()
                .map(|r| r.get("detail"))
                .collect();
            println!("{plan:#?}");
            let of_table = |l: &&String| {
                ["audit_conn", "a"].contains(&l.split(' ').nth(1).unwrap_or_default())
            };
            let reads: Vec<_> = plan.iter().filter(of_table).collect();
            assert!(!reads.is_empty(), "{plan:#?}");
            assert!(reads.iter().all(|l| l.starts_with("SEARCH ")), "{plan:#?}");
            for b in bounds {
                assert!(reads.iter().any(|l| l.contains(b)), "{b}: {plan:#?}");
            }
        }
    }
}
