//! Runs in the main window's process (doc 38 B): who may operate which session, and the
//! tools themselves. The `_mcp` IPC only listens while the user has the feature on.
//!
//! 在主窗口的进程里运行：哪个 AI 客户端可以操作哪个会话，以及各个工具本身。`_mcp` 只在
//! 用户打开这个功能时才监听。
//!
//! 两道同意：先由用户放行这个 AI 客户端（主窗口），再逐个会话同意（会话窗口）。断开连接、
//! 用户按停、换了设备等都会收回，收回只走 `Entry::end` 一个出口。

use super::{
    act,
    coords::{Display, Layout},
    frame::{self, Picture},
    link::{Link, Pasted},
    machine::{self, Change, Grant, Seen, State},
    program::{self, Program},
    stdio::message,
    tools::{self, Call, Format, Input},
    Fail, IPC_POSTFIX, OPTION_ENABLE, PROTO,
};
use crate::{
    client::{Data as SessionData, Interface},
    flutter::{self, FlutterSession},
    ipc::{self, Data},
};
use hbb_common::{
    config::LocalConfig,
    log,
    message_proto::Message,
    tokio::{
        self,
        sync::{mpsc, Notify},
        time::{sleep, timeout, timeout_at, Duration, Instant as TokioInstant},
    },
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

/// Below the AI clients' own limits for one call.
const ATTACH_WAIT: Duration = Duration::from_secs(25);
/// After a refusal the same client may not ask again at once.
const ASK_AGAIN: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_millis(200);
/// A session is asked for a whole new picture at most this often.
const REFRESH_EVERY: Duration = Duration::from_secs(5);
/// Enough to look back a few steps; older ones are `stale_frame`.
const SHOTS: usize = 16;
/// Actions shown under "Recent actions".
const LOG_LEN: usize = 20;
const MAX_CLIENTS: usize = 8;
/// Calls of one client at the same time.
const MAX_CALLS: usize = 16;
/// Frame limit of the pipe an AI client talks to.
const MAX_REQUEST: usize = 1024 * 1024;

#[derive(Clone)]
struct Shot {
    layout: Layout,
    display: usize,
    img: (u32, u32),
    /// What `wait_for_screen_change` compares with.
    thumb: Arc<Vec<u8>>,
}

struct Held {
    button: tools::Button,
    at: (i32, i32),
}

/// A window in front reports a question a second after it came (`QrdAgentDelay`).
const UNSEEN_AFTER: Duration = Duration::from_millis(2500);

/// A session window that an AI client has seen or asked for.
struct Entry {
    id: String,
    session: FlutterSession,
    link: Arc<Link>,
    tap: Arc<frame::Tap>,
    grant: Option<Grant>,
    program: Program,
    shots: VecDeque<(String, Shot)>,
    log: VecDeque<(Instant, String)>,
    refreshed: Option<Instant>,
    held: Option<Held>,
    /// Why a client's approval ended, until it asks again.
    ended: HashMap<u64, &'static str>,
    refused: HashMap<u64, Instant>,
    /// What the window was last told.
    told: String,
    /// The session window has had the present question on screen, in front of the user.
    looked: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Approval {
    Unknown,
    Asking(Instant),
    Allowed,
    Refused(Instant),
}

struct Client {
    program: Program,
    approval: Approval,
}

#[derive(Default)]
struct Hub {
    entries: Vec<Entry>,
    clients: HashMap<u64, Client>,
    remembered: HashSet<String>,
    next: u64,
    told: String,
}

lazy_static::lazy_static! {
    static ref HUB: Mutex<Hub> = Default::default();
    /// Something in `HUB` changed.
    static ref CHANGED: Notify = Notify::new();
    static ref SWITCHED: Notify = Notify::new();
}

fn hub() -> MutexGuard<'static, Hub> {
    HUB.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn enabled() -> bool {
    LocalConfig::get_option(OPTION_ENABLE) == "Y"
}

/// The switch was turned, or the main window has started.
pub fn switched() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    // `--no-server`: the main window that replaces another one (Linux).
    if !crate::is_main() && std::env::args().nth(1).as_deref() != Some("--no-server") {
        return;
    }
    // Doc 56 §8: turning the switch off forgets the programs the user chose to remember, so
    // they are asked about again after it is turned back on.
    // 关闭开关时忘掉“记住此程序”，再打开后重新询问。
    if !enabled() {
        hub().remembered.clear();
    }
    STARTED.call_once(|| {
        std::thread::spawn(run);
    });
    SWITCHED.notify_one();
}

#[tokio::main(flavor = "current_thread")]
async fn run() {
    loop {
        if enabled() {
            if let Err(e) = listen().await {
                log::error!("mcp: cannot listen: {e}");
                // The window this one replaces may still be closing.
                timeout(Duration::from_secs(5), SWITCHED.notified())
                    .await
                    .ok();
            }
        } else {
            SWITCHED.notified().await;
        }
    }
}

/// Until the switch is turned off.
async fn listen() -> hbb_common::ResultType<()> {
    let mut incoming = ipc::new_listener(IPC_POSTFIX).await?;
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let mut tick = tokio::time::interval(TICK);
            loop {
                tokio::select! {
                    c = incoming.next() => match c {
                        Some(Ok(c)) => {
                            tokio::task::spawn_local(serve(ipc::Connection::new(c)));
                        }
                        Some(Err(e)) => {
                            log::warn!("mcp: accept: {e}");
                            sleep(TICK).await;
                        }
                        None => break,
                    },
                    _ = tick.tick() => observe(),
                    _ = SWITCHED.notified() => {
                        if !enabled() {
                            break;
                        }
                    }
                }
            }
        })
        .await;
    // Dropping `local` ends the connections.
    stop_all();
    hub().clients.clear();
    tell();
    hub().entries.clear();
    drop(incoming);
    ipc::qrd_remove_listener(IPC_POSTFIX);
    log::info!("mcp: switched off");
    Ok(())
}

/// One AI client. Its peer has to be this program, run by this user in this login session
/// (`ipc::authorize_mcp`); frames are limited before the first one is read.
///
/// 服务一个 AI 客户端。对方必须是同一用户、同一登录会话里的本程序（`ipc::authorize_mcp`）；
/// 读第一帧之前就限制帧长；客户端数量和同时进行的调用数都有上限。
async fn serve(mut conn: ipc::Connection) {
    let pid = match ipc::authorize_mcp(&conn) {
        Ok(pid) => pid,
        Err(replaced) => {
            if replaced {
                // Same program, but another build of it: let the other side explain.
                conn.send(&message(0, &json!({"proto": 0}))).await.ok();
            }
            return;
        }
    };
    conn.qrd_limit_frames(MAX_REQUEST);
    let first = match conn.next_timeout(5000).await {
        Ok(Some(Data::QrdMcp { body, .. })) => serde_json::from_str(&body.0).unwrap_or_default(),
        _ => Value::Null,
    };
    if first["stop_all"] == true {
        stop_all();
        return;
    }
    if first["hello"]["proto"] != PROTO {
        conn.send(&message(0, &json!({"proto": 0}))).await.ok();
        return;
    }
    if hub().clients.len() >= MAX_CLIENTS {
        conn.send(&message(0, &json!({"proto": PROTO, "full": true})))
            .await
            .ok();
        return;
    }
    if conn
        .send(&message(0, &json!({"proto": PROTO})))
        .await
        .is_err()
    {
        return;
    }
    // May run a signature check: not on this thread.
    let program = tokio::task::spawn_blocking(move || program::parent_of(pid))
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let id = {
        let mut h = hub();
        h.next += 1;
        let id = h.next;
        let known = program
            .key
            .as_ref()
            .is_some_and(|k| h.remembered.contains(k));
        log::info!("mcp: client {id}: {program:?}, remembered {known}");
        let approval = if known {
            Approval::Allowed
        } else {
            Approval::Unknown
        };
        h.clients.insert(id, Client { program, approval });
        id
    };
    // Also when this task is dropped.
    let _gone = crate::common::SimpleCallOnReturn {
        b: true,
        f: Box::new(move || client_gone(id)),
    };
    // Dropped with this connection, and what still runs with it.
    let mut calls = tokio::task::JoinSet::<(u64, Value)>::new();
    let mut running: HashMap<u64, tokio::task::AbortHandle> = HashMap::new();
    loop {
        tokio::select! {
            got = conn.next() => match got {
                Ok(Some(Data::QrdMcp { id: req, body })) => {
                    let v: Value = serde_json::from_str(&body.0).unwrap_or_default();
                    if v["cancel"] == true {
                        if let Some(r) = running.remove(&req) {
                            r.abort();
                        }
                        continue;
                    }
                    if running.len() >= MAX_CALLS {
                        let f = Fail::new("rate_limited", "Too many calls at once. Wait for their answers.");
                        if conn.send(&message(req, &answer(Err(f)))).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let call = calls.spawn_local(async move {
                        let call = tools::parse(v["tool"].as_str().unwrap_or_default(), &v["args"]);
                        let r = match call {
                            Some(Ok(call)) => handle(id, call).await,
                            Some(Err(f)) => Err(f),
                            None => Err(Fail::new("bad_argument", "Unknown tool.")),
                        };
                        (req, answer(r))
                    });
                    running.insert(req, call);
                }
                _ => break,
            },
            Some(r) = calls.join_next() => {
                // Otherwise it was cancelled.
                if let Ok((req, v)) = r {
                    running.remove(&req);
                    if conn.send(&message(req, &v)).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

/// The pipe of a client closed: its approvals end with it.
///
/// 客户端的管道一断，它的所有批准随之结束。
fn client_gone(id: u64) {
    log::info!("mcp: client {id} gone");
    let mut h = hub();
    h.clients.remove(&id);
    for e in h.entries.iter_mut() {
        e.ended.remove(&id);
        e.refused.remove(&id);
        if e.grant.as_ref().is_some_and(|g| g.client == id) {
            e.end("client_gone");
        }
    }
    drop(h);
    tell();
}

/// What goes back to the AI: a text, or a picture and a text.
enum Answer {
    Text(Value),
    Picture(frame::Encoded, Value),
}

/// The result object of `tools/call`.
fn answer(r: Result<Answer, Fail>) -> Value {
    match r {
        Ok(Answer::Text(v)) => json!({"content": [{"type": "text", "text": v.to_string()}]}),
        Ok(Answer::Picture(p, v)) => json!({"content": [
            {"type": "image", "data": p.base64, "mimeType": p.mime},
            {"type": "text", "text": v.to_string()},
        ]}),
        Err(f) => super::stdio::failure(&f),
    }
}

impl Entry {
    /// What the approval depends on, read from the session as it is now.
    fn seen(&self) -> Seen {
        let (round, connected) = {
            let r = self.session.connection_round_state.lock().unwrap();
            (r.round(), r.is_connected())
        };
        let logged_in = self.session.lc.read().unwrap().peer_info.is_some();
        Seen {
            live: connected && logged_in,
            round,
            device: self.link.device(),
            login_screen: self.link.host().login_screen,
        }
    }

    fn layout(&self) -> Layout {
        let p = self.session.ui_handler.qrd_peer();
        Layout {
            displays: p
                .displays
                .iter()
                .map(|d| Display {
                    x: d.x,
                    y: d.y,
                    w: d.width,
                    h: d.height,
                    scale: d.scale,
                })
                .collect(),
            linux: p.platform == "Linux",
            round: self.seen().round,
        }
    }

    /// Releases a held button where it is; without a connection, as soon as there is one.
    ///
    /// 松开还按着的鼠标键；断线时发不出去，等重新连上再松。
    fn let_go(&mut self) {
        if self.held.is_some() && self.seen().live {
            if let Some(h) = self.held.take() {
                self.send(act::button(h.button, false, h.at, Default::default()));
            }
        }
    }

    fn send(&self, m: Message) {
        self.session.send(SessionData::Message(m));
    }

    fn note(&mut self, text: String) {
        if self.log.len() == LOG_LEN {
            self.log.pop_front();
        }
        self.log.push_back((Instant::now(), text));
    }

    /// The user approved the session: frames are copied from now on and the host is told.
    ///
    /// 用户同意了这个会话：从此刻起复制画面、放行工具，并告诉被控端有 AI 在操作。
    fn begin(&mut self) {
        self.link.set_asking(false);
        self.link.set_on(true);
        // Doc 70 §5: the assistant needs the picture, also of a window that nobody sees.
        flutter::sessions::qrd_wake_picture(&self.session);
        self.tap.set_on(true);
        self.shots.clear();
        self.log.clear();
        self.send(act::mark(true));
        log::info!("mcp: {} approved for {}", self.id, self.program.path);
    }

    /// Every way out of an approval goes through here.
    ///
    /// 结束批准的唯一出口：停止复制画面、作废截图、松开按着的键、告诉被控端。新增的结束
    /// 情形也必须走这里。
    fn end(&mut self, why: &'static str) {
        let Some(g) = self.grant.take() else { return };
        self.link.set_asking(false);
        self.ended.insert(g.client, why);
        if !g.approved() {
            return;
        }
        self.tap.set_on(false);
        self.link.set_on(false);
        self.shots.clear();
        self.let_go();
        if self.seen().live {
            self.send(act::mark(false));
        }
        self.held = None;
        log::info!("mcp: {} ended: {why}, {} actions", self.id, g.actions);
    }

    /// A question that its window has not brought before the user: minimized, covered, or on
    /// another desktop, where the system did not let us raise it.
    fn unseen(&self) -> Option<Value> {
        let g = self.grant.as_ref()?;
        let State::Asking { since } = g.state else {
            return None;
        };
        if self.looked || since.elapsed() < UNSEEN_AFTER {
            return None;
        }
        Some(json!({"session": self.id, "client": g.client, "peer": self.session.get_id()}))
    }

    /// The window's state as its bar shows it.
    fn json(&self) -> Value {
        let now = Instant::now();
        let Some(g) = &self.grant else {
            return json!({"state": ""});
        };
        json!({
            "state": match g.state {
                State::Asking { .. } => "asking",
                State::Active if g.user_active(now) => "yielding",
                State::Active => "active",
                State::Reconnecting { .. } => "reconnecting",
                State::Login { .. } => "login",
            },
            "client": g.client,
            "program": self.program.path,
            "pid": self.program.pid,
            "actions": g.actions,
            // A host that shows and records nothing of this.
            "old_host": self.link.host().allows.is_none(),
            // Newest first.
            "log": self.log.iter().rev().map(|(at, text)|
                json!({"age": (now - *at).as_secs(), "text": text})).collect::<Vec<_>>(),
        })
    }
}

impl Hub {
    /// Follows the session windows: new ones get an entry, closed ones lose theirs.
    ///
    /// 跟随会话窗口：新开的加一条，关掉的结束批准后删除。
    fn sync(&mut self) {
        let open: Vec<FlutterSession> = flutter::sessions::get_sessions()
            .into_iter()
            .filter(|s| s.is_default())
            .collect();
        self.entries.retain_mut(|e| {
            let there = open.iter().any(|s| Arc::ptr_eq(s, &e.session));
            if !there {
                e.end("session_gone");
            }
            there
        });
        for s in open {
            if !self.entries.iter().any(|e| Arc::ptr_eq(&s, &e.session)) {
                self.next += 1;
                let link = s.lc.read().unwrap().qrd_agent.clone();
                let tap = s.ui_handler.qrd_tap.clone();
                self.entries.push(Entry {
                    id: format!("s{}", self.next),
                    session: s,
                    link,
                    tap,
                    grant: None,
                    program: Default::default(),
                    shots: Default::default(),
                    log: Default::default(),
                    refreshed: None,
                    held: None,
                    ended: Default::default(),
                    refused: Default::default(),
                    told: String::new(),
                    looked: false,
                });
            }
        }
    }

    fn entry(&mut self, id: &str) -> Result<&mut Entry, Fail> {
        self.sync();
        self.entries.iter_mut().find(|e| e.id == id).ok_or_else(|| {
            Fail::new(
                "session_gone",
                "There is no such session; the user may have closed it. Call list_sessions.",
            )
        })
    }

    /// The entry, if `client` may look at it now.
    fn seeing(&mut self, client: u64, id: &str) -> Result<&mut Entry, Fail> {
        let e = self.entry(id)?;
        e.observe();
        match &e.grant {
            Some(g) => g.may_see(client)?,
            None => return Err(e.why_ended(client)),
        }
        Ok(e)
    }
}

impl Entry {
    /// Why `client` has no approval any more, as the answer to its call.
    fn why_ended(&self, client: u64) -> Fail {
        match self.ended.get(&client) {
            Some(&"stopped_by_user") => Fail::new(
                "stopped_by_user",
                "The user stopped you. Do not attach again unless the user asks you to.",
            ),
            Some(&"refused_by_host") => Fail::new(
                "permission_denied",
                "The remote computer does not allow AI assistants any more.",
            ),
            // 1.0 b60: the question was withdrawn because the connection dropped
            // (or QRDesk was reconnecting) before the user answered; `not_approved`
            // read as if the user had said no.
            Some(&"session_gone") | Some(&"reconnect_timeout") => Fail::new(
                "reconnecting",
                "The connection to the remote computer dropped, so the approval was withdrawn. Wait a few seconds, then call attach_session again.",
            ),
            Some(&"expired") => Fail::new(
                "not_approved",
                "The user did not answer in time. Ask the user to watch the QRDesk window, then call attach_session again.",
            ),
            Some(&"other_device") | Some(&"reconnected_by_user") => Fail::new(
                "not_approved",
                "The session was connected anew, which ends the approval. Call attach_session to ask again.",
            ),
            _ => machine::not_approved(),
        }
    }

    /// Takes in what happened since the last look (user input, reconnect, login screen) and
    /// ends the approval when it no longer holds.
    ///
    /// 看一眼会话现状（用户操作、重连、登录界面、被控端是否仍允许），不再成立就结束批准。
    fn observe(&mut self) {
        let seen = self.seen();
        let (user_at, stop) = self.link.user();
        let Some(g) = &mut self.grant else { return };
        if let Some(t) = user_at {
            g.user_input(t);
        }
        match g.observe(&seen, Instant::now()) {
            Change::None | Change::State => {}
            Change::Resumed => {
                // The login carried the mark already; this is for a host that asks for
                // nothing but is told once more without harm.
                self.let_go();
                self.shots.clear();
                self.tap.forget();
                self.send(act::mark(true));
            }
            Change::End(why) => self.end(why),
        }
        if self.link.host().allows == Some(false) && self.grant.is_some() {
            self.end("refused_by_host");
        }
        if stop && self.grant.is_some() {
            self.end("stopped_by_user");
        }
    }
}

/// Five times a second while the feature is on.
fn observe() {
    {
        let mut h = hub();
        if h.clients.is_empty() {
            // Nobody to follow the sessions for; an entry would keep a closed one in memory.
            h.entries.clear();
            return;
        }
        h.sync();
        for e in h.entries.iter_mut() {
            e.observe();
        }
        let now = Instant::now();
        for c in h.clients.values_mut() {
            if matches!(c.approval, Approval::Asking(t) if now - t >= machine::ASK_FOR) {
                c.approval = Approval::Unknown;
            }
        }
    }
    tell();
}

/// Tells the windows and the waiting calls what changed.
fn tell() {
    let mut events = Vec::new();
    let clients = {
        let mut h = hub();
        for e in h.entries.iter_mut() {
            let v = e.json().to_string();
            if v != e.told {
                e.told = v.clone();
                events.push((e.session.clone(), v));
            }
        }
        let v = clients_json(&h).to_string();
        (v != h.told).then(|| {
            h.told = v.clone();
            v
        })
    };
    if clients.is_none() && events.is_empty() {
        return;
    }
    for (s, v) in events {
        s.push_event("qrd_agent", &[("v", v.as_str())], &[]);
    }
    if let Some(v) = clients {
        let e = json!({"name": "qrd_agent_clients", "v": v}).to_string();
        flutter::push_global_event(flutter::APP_TYPE_MAIN, e);
    }
    CHANGED.notify_waiters();
}

fn clients_json(h: &Hub) -> Value {
    let active = h.entries.iter().filter(|e| e.grant.is_some()).count();
    json!({
        "active": active,
        // Questions nobody can have seen: the main window says where they are.
        "unseen": h.entries.iter().filter_map(Entry::unseen).collect::<Vec<_>>(),
        "clients": h.clients.iter().map(|(id, c)| json!({
            "id": id,
            "program": c.program.path,
            "pid": c.program.pid,
            "asking": matches!(c.approval, Approval::Asking(_)),
            "allowed": c.approval == Approval::Allowed,
            "can_remember": c.program.key.is_some(),
            "remembered": c.program.key.as_ref().is_some_and(|k| h.remembered.contains(k)),
        })).collect::<Vec<_>>(),
    })
}

// ---- what the user does in the windows ----

/// The session window's bar and question: "" asks for the state, the rest changes it.
///
/// 会话窗口的提示条和询问。"allow" 必须带上屏幕上那个问题所问的客户端编号：用户点的是
/// 这一个，不能放行片刻之后才来问的另一个。
pub fn window(session_id: &uuid::Uuid, cmd: &str) -> String {
    {
        let mut h = hub();
        if h.clients.is_empty() {
            return String::new();
        }
        h.sync();
        let Some(s) = flutter::sessions::get_session_by_session_id(session_id) else {
            return String::new();
        };
        let Some(e) = h.entries.iter_mut().find(|e| Arc::ptr_eq(&s, &e.session)) else {
            return String::new();
        };
        // "allow:<client>": the question that was on screen names its client, so
        // a click meant for one AI never lets in another that asked a moment
        // later (doc 46 FL-06). A bare "allow" says yes to nothing.
        let (cmd, of) = match cmd.split_once(':') {
            Some((c, n)) => (c, n.parse::<u64>().ok()),
            None => (cmd, None),
        };
        match cmd {
            "allow" => {
                let seen = e.seen();
                if e.grant
                    .as_mut()
                    .filter(|g| Some(g.client) == of)
                    .is_some_and(|g| g.allow(&seen, Instant::now()))
                {
                    e.begin();
                }
            }
            "deny" => {
                if let Some(g) = e.grant.as_ref().filter(|g| !g.approved()) {
                    e.refused.insert(g.client, Instant::now());
                    e.end("refused");
                }
            }
            "stop" => e.end("stopped_by_user"),
            // The question is in front of the user; the main window need not mention it.
            "looked" => {
                if e.grant.as_ref().is_some_and(|g| Some(g.client) == of) {
                    e.looked = true;
                }
            }
            // The user connects anew by hand: what was approved is over (doc 38 B.5).
            "reconnect" => e.end("reconnected_by_user"),
            _ => return e.json().to_string(),
        }
    }
    tell();
    String::new()
}

/// The main window: "" asks for the state; "<id>:once", "<id>:remember", "<id>:deny",
/// "<id>:revoke" and "stop_all".
///
/// "remember" lasts as long as this process; it is not written to disk.
///
/// 主窗口的询问。应用锁没有解开时不接受同意；“记住”只在本进程内有效，不写入磁盘；
/// 撤回会同时忘掉记住的程序，并结束它的所有会话批准。
pub fn main_window(cmd: &str) -> String {
    if cmd == "config" {
        return config();
    }
    if cmd == "stop_all" {
        stop_all();
    } else if let Some((id, what)) = cmd
        .split_once(':')
        .and_then(|(id, w)| Some((id.parse::<u64>().ok()?, w)))
    {
        {
            let mut h = hub();
            let Some(c) = h.clients.get_mut(&id) else {
                return String::new();
            };
            let asking = matches!(c.approval, Approval::Asking(_));
            let key = c.program.key.clone();
            match what {
                // Not from behind the entry password (doc 46 FL-09): the main
                // window holds the question back until it is unlocked.
                "once" | "remember" if asking && crate::qrd_app_lock::is_unlocked() => {
                    c.approval = Approval::Allowed;
                    if let Some(k) = key.filter(|_| what == "remember") {
                        h.remembered.insert(k);
                    }
                }
                "deny" if asking => c.approval = Approval::Refused(Instant::now()),
                "revoke" => {
                    c.approval = Approval::Refused(Instant::now());
                    if let Some(k) = key {
                        h.remembered.remove(&k);
                    }
                    for e in h.entries.iter_mut() {
                        if e.grant.as_ref().is_some_and(|g| g.client == id) {
                            e.end("stopped_by_user");
                        }
                    }
                }
                _ => {}
            }
        }
        tell();
    }
    clients_json(&hub()).to_string()
}

/// What the user pastes into the AI client.
fn config() -> String {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    #[cfg(target_os = "linux")]
    let exe = if std::fs::canonicalize("/usr/bin/qrdesk").is_ok_and(|p| p.to_string_lossy() == exe)
    {
        "/usr/bin/qrdesk".to_owned()
    } else {
        exe
    };
    let v = json!({"mcpServers": {"qrdesk": {"command": exe, "args": ["--mcp"]}}});
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

fn translated(key: &str) -> String {
    crate::client::translate(key.to_owned())
}

/// Wayland lets no program raise its own window, so the question needs a notification there.
/// It only says that there is one; it cannot be answered from it.
///
/// Wayland 不允许程序自己把窗口提到前面，所以用系统通知提醒。通知里不能作答，只能到
/// QRDesk 窗口里同意。
fn notify(_text: &str) {
    #[cfg(target_os = "linux")]
    {
        let text = _text.to_owned();
        std::thread::spawn(move || {
            let r = dbus::blocking::Connection::new_session().and_then(|c| {
                let p = c.with_proxy(
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    Duration::from_secs(5),
                );
                let hints: dbus::arg::PropMap = Default::default();
                let r: Result<(u32,), _> = p.method_call(
                    "org.freedesktop.Notifications",
                    "Notify",
                    (
                        "QRDesk",
                        0u32,
                        "qrdesk",
                        translated("qrd_agent_title"),
                        text,
                        Vec::<String>::new(),
                        hints,
                        -1i32,
                    ),
                );
                r
            });
            if let Err(e) = r {
                log::info!("mcp: no notification: {e}");
            }
        });
    }
}

/// For the tray, which is another process and read its options when it started.
pub fn enabled_on_disk() -> bool {
    let name = format!("{}_local.toml", crate::get_app_name());
    std::fs::read_to_string(hbb_common::config::Config::path(name)).is_ok_and(|s| {
        s.lines()
            .filter_map(|l| l.split_once('='))
            .any(|(k, v)| k.trim() == OPTION_ENABLE && v.contains('Y'))
    })
}

/// From the tray: the only thing that `_mcp` takes without a hello.
pub fn ask_to_stop_all() {
    #[tokio::main(flavor = "current_thread")]
    async fn send() -> hbb_common::ResultType<()> {
        let mut c = ipc::connect(1000, IPC_POSTFIX).await?;
        c.send(&message(0, &json!({"stop_all": true}))).await?;
        // Until the other side has taken it.
        c.next_timeout(2000).await.ok();
        Ok(())
    }
    std::thread::spawn(|| {
        if let Err(e) = send() {
            log::warn!("mcp: stop all: {e}");
        }
    });
}

/// Ends every approval at once (tray, main window, or the feature being switched off).
///
/// 立即结束所有会话的批准（托盘、主窗口、关闭功能时都用它）。
pub fn stop_all() {
    for e in hub().entries.iter_mut() {
        e.end("stopped_by_user");
    }
    tell();
}

// ---- the tools ----

/// Runs one tool call; the user is asked about a new client first.
///
/// 执行一次工具调用。第一步总是确认这个客户端已被用户放行。
async fn handle(client: u64, call: Call) -> Result<Answer, Fail> {
    let until = TokioInstant::now() + ATTACH_WAIT;
    approve_client(client, until).await?;
    let r = match call {
        Call::List => list(client),
        Call::Attach(s) => attach(client, &s, until).await,
        Call::Detach(s) => detach(client, &s),
        Call::State(s) => state(client, &s),
        Call::Screenshot {
            session,
            display,
            max_width,
            format,
            quality,
            fresh,
        } => {
            let (picture, display, layout) = look(client, &session, display, fresh).await?;
            shoot(
                client, &session, picture, display, layout, max_width, format, quality,
            )
            .await
        }
        Call::Wait {
            session,
            display,
            timeout_ms,
            threshold,
        } => wait_change(client, &session, display, timeout_ms, threshold).await,
        Call::ClipboardGet(s) => {
            let mut h = hub();
            let e = h.seeing(client, &s)?;
            allowed(
                *e.session.server_clipboard_enabled.read().unwrap(),
                "clipboard",
            )?;
            let mut text = e.link.clipboard();
            e.note("clipboard_get".to_owned());
            let cut = text
                .as_mut()
                .is_some_and(|t| cut_to(t, tools::MAX_CLIPBOARD));
            Ok(Answer::Text(json!({"text": text, "truncated": cut})))
        }
        Call::Input(s, i) => input(client, &s, i).await,
    };
    tell();
    r
}

/// Turns a missing session permission into the error the AI sees.
///
/// 会话没有该权限时，返回给 AI 的错误。
fn allowed(yes: bool, what: &str) -> Result<(), Fail> {
    if yes {
        return Ok(());
    }
    Err(Fail::new(
        "permission_denied",
        format!("This session has no {what} permission. Tell the user; you cannot change it."),
    ))
}

/// Whether it was longer.
fn cut_to(text: &mut String, max: usize) -> bool {
    if text.len() <= max {
        return false;
    }
    let end = (0..=max)
        .rev()
        .find(|n| text.is_char_boundary(*n))
        .unwrap_or(0);
    text.truncate(end);
    true
}

fn pending() -> Fail {
    Fail::new(
        "approval_pending",
        "QRDesk is asking the user for permission. Tell the user to answer the question in the QRDesk window, then call this tool again.",
    )
}

fn refused() -> Fail {
    Fail::new(
        "not_approved",
        "The user refused. Do not ask again unless the user tells you to.",
    )
}

/// The user lets the AI client in once, before it learns anything.
///
/// 用户先放行这个 AI 客户端，此前它连有哪些会话都看不到。
async fn approve_client(client: u64, until: TokioInstant) -> Result<(), Fail> {
    loop {
        let changed = CHANGED.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        {
            let mut h = hub();
            let Some(c) = h.clients.get_mut(&client) else {
                return Err(pending());
            };
            match c.approval {
                Approval::Allowed => return Ok(()),
                Approval::Refused(t) if t.elapsed() < ASK_AGAIN => return Err(refused()),
                Approval::Asking(_) => {}
                _ => {
                    c.approval = Approval::Asking(Instant::now());
                    notify(&translated("qrd_agent_client_body"));
                }
            }
        }
        tell();
        if timeout_at(until, changed).await.is_err() {
            return Err(pending());
        }
    }
}

fn list(client: u64) -> Result<Answer, Fail> {
    let mut h = hub();
    h.sync();
    let sessions: Vec<Value> = h
        .entries
        .iter_mut()
        .map(|e| {
            e.observe();
            describe(e, client)
        })
        .collect();
    let mut v = json!({"sessions": sessions});
    if sessions.is_empty() {
        v["note"] = json!("The user has no remote desktop session open. Ask the user to connect to the computer in QRDesk.");
    }
    Ok(Answer::Text(v))
}

fn describe(e: &Entry, client: u64) -> Value {
    let p = e.session.ui_handler.qrd_peer();
    let mine = e.grant.as_ref().is_some_and(|g| g.client == client);
    let state = match &e.grant {
        Some(_) if !mine => "used_by_another_client",
        Some(g) => match g.state {
            State::Asking { .. } => "approval_pending",
            State::Active => "approved",
            State::Reconnecting { .. } => "reconnecting",
            State::Login { .. } => "login_screen",
        },
        None if !e.seen().live => "not_connected",
        None => "not_approved",
    };
    json!({
        "session": e.id,
        "device_id": e.session.get_id(),
        "device_name": p.hostname,
        "platform": p.platform,
        "state": state,
        "displays": p.displays.iter().enumerate().map(|(i, d)| json!({
            "display": i, "width": d.width, "height": d.height, "shown": i == p.current,
        })).collect::<Vec<_>>(),
    })
}

/// Waits for the user's answer until `until`; after that the client has to call again.
///
/// 等用户回答到 `until` 为止，之后要由客户端再次调用。一次调用只问一次；刚被拒绝的
/// 客户端要过 `ASK_AGAIN` 才能再问。
async fn attach(client: u64, id: &str, until: TokioInstant) -> Result<Answer, Fail> {
    // One call asks once, whatever became of the question.
    let mut asked = false;
    loop {
        let changed = CHANGED.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        {
            let mut h = hub();
            let Some(c) = h
                .clients
                .get(&client)
                .filter(|c| c.approval == Approval::Allowed)
            else {
                return Err(refused());
            };
            let program = c.program.clone();
            let e = h.entry(id)?;
            e.observe();
            match &e.grant {
                Some(g) if g.client != client => {
                    return Err(g.may_see(client).err().unwrap_or_else(pending))
                }
                Some(g) if g.approved() => {
                    let v = describe(e, client);
                    return Ok(Answer::Text(v));
                }
                Some(_) => asked = true,
                None if asked && e.ended.get(&client) != Some(&"refused") => {
                    return Err(e.why_ended(client));
                }
                None => {
                    if e.ended.get(&client) == Some(&"refused")
                        && e.refused
                            .get(&client)
                            .is_some_and(|t| t.elapsed() < ASK_AGAIN)
                    {
                        return Err(refused());
                    }
                    if !e.seen().live {
                        return Err(Fail::new(
                            "reconnecting",
                            "The session is not connected at the moment. Try again in a few seconds.",
                        ));
                    }
                    if e.link.host().allows == Some(false) {
                        return Err(Fail::new(
                            "permission_denied",
                            "The remote computer does not allow AI assistants. Only its user can change that, in QRDesk's security settings there.",
                        ));
                    }
                    e.ended.remove(&client);
                    e.program = program;
                    asked = true;
                    e.grant = Some(Grant::ask(client, Instant::now()));
                    e.looked = false;
                    e.link.set_asking(true);
                    notify(&format!(
                        "{}: {}",
                        e.session.get_id(),
                        translated("qrd_agent_ask_body")
                    ));
                }
            }
        }
        tell();
        if timeout_at(until, changed).await.is_err() {
            return Err(pending());
        }
    }
}

fn detach(client: u64, id: &str) -> Result<Answer, Fail> {
    let mut h = hub();
    let e = h.entry(id)?;
    if e.grant.as_ref().is_some_and(|g| g.client == client) {
        e.end("detached");
    }
    Ok(Answer::Text(json!({"detached": true})))
}

fn state(client: u64, id: &str) -> Result<Answer, Fail> {
    let mut h = hub();
    let e = h.entry(id)?;
    e.observe();
    let mut v = describe(e, client);
    let view_only = e.session.lc.read().unwrap().qrd_view_only();
    v["permissions"] = json!({
        "input": !view_only && *e.session.server_keyboard_enabled.read().unwrap(),
        "clipboard": !view_only && *e.session.server_clipboard_enabled.read().unwrap(),
    });
    v["host_shows_ai_mark"] = json!(e.link.host().allows.is_some());
    if let Some(g) = e.grant.as_ref().filter(|g| g.may_see(client).is_ok()) {
        v["user_active"] = json!(g.user_active(Instant::now()));
        let current = e.session.ui_handler.qrd_peer().current;
        v["last_frame_age_ms"] = json!(e
            .tap
            .status(current)
            .last
            .map(|t| t.elapsed().as_millis() as u64));
    }
    Ok(Answer::Text(v))
}

/// The current picture of a display (doc 38 B.6).
async fn look(
    client: u64,
    id: &str,
    display: Option<usize>,
    fresh: bool,
) -> Result<(Arc<Picture>, usize, Layout), Fail> {
    let (tap, display, layout) = {
        let mut h = hub();
        let e = h.seeing(client, id)?;
        let p = e.session.ui_handler.qrd_peer();
        let display = display.unwrap_or(p.current);
        if display >= p.displays.len() {
            return Err(Fail::new(
                "bad_argument",
                format!(
                    "There is no display {display}; there are {}.",
                    p.displays.len()
                ),
            ));
        }
        (e.tap.clone(), display, e.layout())
    };
    if !fresh {
        if let Some(p) = tap.status(display).current() {
            return Ok((p, display, layout));
        }
        // The newest frame was not copied. If the screen is busy the next one comes at once.
        if let Some(p) = next_picture(&tap, display, None, Duration::from_millis(200)).await {
            return Ok((p, display, layout));
        }
    }
    let before = Instant::now();
    loop {
        let wait = {
            let mut h = hub();
            let e = h.seeing(client, id)?;
            let wait = e
                .refreshed
                .and_then(|t| REFRESH_EVERY.checked_sub(t.elapsed()))
                .filter(|d| !d.is_zero());
            if wait.is_none() {
                e.refreshed = Some(Instant::now());
                e.tap.want();
                if tap.status(display).gpu {
                    // The host sends a PNG instead, and a new frame with it.
                    e.send(e.tap.ask(display));
                } else {
                    e.session.refresh_video(display as i32);
                }
            }
            wait
        };
        match wait {
            None => break,
            Some(_) if fresh => {
                return Err(Fail::new(
                    "rate_limited",
                    "`fresh` works at most once in 5 seconds.",
                ))
            }
            // Meanwhile the screen may move by itself.
            Some(d) => {
                if let Some(p) = next_picture(&tap, display, None, d).await {
                    return Ok((p, display, layout));
                }
            }
        }
    }
    match next_picture(&tap, display, Some(before), Duration::from_secs(3)).await {
        Some(p) => {
            // Approved still?
            hub().seeing(client, id)?;
            Ok((p, display, layout))
        }
        None => {
            hub().seeing(client, id)?;
            Err(Fail::new(
                "no_frame",
                "The remote computer sends no picture. Its screen may be locked or off, the display may not be the one shown in the QRDesk window, or the network may be down.",
            ))
        }
    }
}

/// Waits for a picture taken after `after`, or without it for the newest frame's.
async fn next_picture(
    tap: &frame::Tap,
    display: usize,
    after: Option<Instant>,
    wait: Duration,
) -> Option<Arc<Picture>> {
    let until = TokioInstant::now() + wait;
    loop {
        let changed = tap.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let s = tap.status(display);
        let p = match after {
            // Not only the newest: more frames may follow before this looks again.
            Some(t) => s.picture.filter(|p| p.at >= t),
            None => s.current(),
        };
        if p.is_some() {
            return p;
        }
        tap.want();
        timeout_at(until, changed).await.ok()?;
    }
}

#[allow(clippy::too_many_arguments)]
async fn shoot(
    client: u64,
    id: &str,
    picture: Arc<Picture>,
    display: usize,
    layout: Layout,
    max_width: u32,
    format: Format,
    quality: u8,
) -> Result<Answer, Fail> {
    let p = picture.clone();
    // A 4K picture is tens of MB; no more than two are worked on at a time.
    static ENCODING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _turn = ENCODING.acquire().await;
    let (out, thumb) = tokio::task::spawn_blocking(move || {
        frame::encode(&p, max_width, format, quality).map(|e| (e, frame::thumb(&p)))
    })
    .await
    .map_err(|e| Fail::new("no_frame", e.to_string()))??;
    let mut h = hub();
    h.next += 1;
    let frame_id = format!("f{}", h.next);
    let e = h.seeing(client, id)?;
    if e.shots.len() == SHOTS {
        e.shots.pop_front();
    }
    e.shots.push_back((
        frame_id.clone(),
        Shot {
            layout,
            display,
            img: (out.w, out.h),
            thumb: Arc::new(thumb),
        },
    ));
    e.note(format!("screenshot {}x{}", out.w, out.h));
    let v = json!({
        "frame_id": frame_id,
        "display": display,
        "width": out.w,
        "height": out.h,
        "age_ms": picture.at.elapsed().as_millis() as u64,
    });
    Ok(Answer::Picture(out, v))
}

async fn wait_change(
    client: u64,
    id: &str,
    display: Option<usize>,
    timeout_ms: u64,
    threshold: f64,
) -> Result<Answer, Fail> {
    let start = Instant::now();
    let until = TokioInstant::now() + Duration::from_millis(timeout_ms);
    let (first, display, layout) = look(client, id, display, false).await?;
    let mut now = frame::thumb(&first);
    let (tap, base) = {
        let mut h = hub();
        let e = h.seeing(client, id)?;
        // The change may have come before this call: it counts from what the AI has seen.
        let last = e.shots.iter().rev().map(|s| &s.1);
        let last = last
            .filter(|s| s.display == display && s.layout == layout)
            .map(|s| s.thumb.clone())
            .next();
        (e.tap.clone(), last.unwrap_or_else(|| Arc::new(now.clone())))
    };
    let (mut seq, mut asked) = (first.seq, (first.seq, Instant::now()));
    loop {
        {
            // Looked at again every time: the approval may end while this waits.
            let mut h = hub();
            let e = h.seeing(client, id)?;
            // Frames in the GPU are not copied here; the host is asked when there are new ones.
            let s = tap.status(display);
            if s.gpu && s.seq != asked.0 && asked.1.elapsed() >= Duration::from_secs(1) {
                asked = (s.seq, Instant::now());
                e.send(e.tap.ask(display));
            }
        }
        let changed = tap.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if let Some(p) = tap
            .status(display)
            .picture
            .filter(|p| p.seq != seq && p.at > first.at)
        {
            seq = p.seq;
            now = frame::thumb(&p);
        }
        let share = frame::difference(&base, &now);
        if share >= threshold {
            return Ok(Answer::Text(json!({
                "changed": true,
                "share": (share * 1000.0).round() / 1000.0,
                "after_ms": start.elapsed().as_millis() as u64,
            })));
        }
        if TokioInstant::now() >= until {
            return Ok(Answer::Text(json!({"changed": false})));
        }
        // The last frame before a pause is not copied by itself.
        tap.want();
        let step = until.min(TokioInstant::now() + Duration::from_millis(500));
        timeout_at(step, changed).await.ok();
    }
}

/// Checks everything that has to hold for every single message that goes out.
///
/// 每发一条消息都要重新检查：批准仍有效、会话不是只看模式、有键鼠权限。不能只在一次
/// 调用开始时查一遍。
fn acting<'a>(h: &'a mut Hub, client: u64, id: &str) -> Result<&'a mut Entry, Fail> {
    let e = h.seeing(client, id)?;
    let view_only = e.session.lc.read().unwrap().qrd_view_only();
    allowed(
        !view_only && *e.session.server_keyboard_enabled.read().unwrap(),
        "input",
    )?;
    Ok(e)
}

impl Entry {
    fn may_act(&mut self, client: u64) -> Result<(), Fail> {
        match &mut self.grant {
            Some(g) => g.may_act(client, Instant::now()),
            None => Err(machine::not_approved()),
        }
    }

    /// The host's position for one in a screenshot.
    fn place(&self, frame_id: &str, x: f64, y: f64) -> Result<(i32, i32), Fail> {
        let shot = self
            .shots
            .iter()
            .find(|s| s.0 == frame_id)
            .map(|s| &s.1)
            .filter(|s| s.layout == self.layout())
            .ok_or_else(|| {
                Fail::new(
                    "stale_frame",
                    "The displays changed, the session was connected again, or the screenshot is too old. Take a new screenshot and read the position from it.",
                )
            })?;
        shot.layout.to_remote(shot.display, shot.img, x, y)
    }
}

/// Some programs miss a button or key that is down for less.
const PRESS: Duration = Duration::from_millis(30);

async fn input(client: u64, id: &str, i: Input) -> Result<Answer, Fail> {
    let done = || Ok(Answer::Text(json!({"done": true})));
    match i {
        Input::Move(at) => {
            let mut h = hub();
            let e = acting(&mut h, client, id)?;
            let to = e.place(&at.frame, at.x, at.y)?;
            e.may_act(client)?;
            e.send(act::move_to(to));
            e.note(format!("move {},{}", to.0, to.1));
            done()
        }
        Input::Click {
            at,
            button,
            count,
            modifiers,
        } => {
            let to = {
                let mut h = hub();
                let e = acting(&mut h, client, id)?;
                let to = e.place(&at.frame, at.x, at.y)?;
                e.may_act(client)?;
                e.send(act::move_to(to));
                e.note(format!("click {button:?} x{count} {},{}", to.0, to.1));
                to
            };
            for _ in 0..count {
                sleep(PRESS).await;
                let _up = press(client, id, button, to, modifiers)?;
                sleep(PRESS).await;
                release(client, id, to, modifiers)?;
            }
            done()
        }
        Input::Drag {
            at,
            to,
            button,
            duration_ms,
        } => {
            let (from, to) = {
                let mut h = hub();
                let e = acting(&mut h, client, id)?;
                let from = e.place(&at.frame, at.x, at.y)?;
                let to = e.place(&at.frame, to.0, to.1)?;
                e.may_act(client)?;
                e.send(act::move_to(from));
                e.note(format!("drag {},{} {},{}", from.0, from.1, to.0, to.1));
                (from, to)
            };
            sleep(PRESS).await;
            let _up = press(client, id, button, from, Default::default())?;
            let steps = (duration_ms / 20).clamp(2, 250) as i64;
            for n in 1..=steps {
                sleep(Duration::from_millis(duration_ms / steps as u64)).await;
                let along = |a: i32, b: i32| (a as i64 + (b as i64 - a as i64) * n / steps) as i32;
                let p = (along(from.0, to.0), along(from.1, to.1));
                let mut h = hub();
                let e = going_on(&mut h, client, id)?;
                if let Some(held) = &mut e.held {
                    held.at = p;
                }
                e.send(act::move_to(p));
            }
            sleep(PRESS).await;
            release(client, id, to, Default::default())?;
            done()
        }
        Input::Scroll { at, dx, dy } => {
            {
                let mut h = hub();
                let e = acting(&mut h, client, id)?;
                let to = e.place(&at.frame, at.x, at.y)?;
                e.may_act(client)?;
                e.send(act::move_to(to));
                e.note(format!("scroll {dx},{dy} at {},{}", to.0, to.1));
            }
            sleep(PRESS).await;
            for n in 0..dx.abs().max(dy.abs()) {
                let one = |d: i32| if n < d.abs() { d.signum() } else { 0 };
                {
                    let mut h = hub();
                    going_on(&mut h, client, id)?.send(act::wheel(one(dx), one(dy)));
                }
                sleep(Duration::from_millis(8)).await;
            }
            done()
        }
        Input::Key { key, modifiers } => {
            let m = act::key(&key, modifiers)
                .ok_or_else(|| Fail::new("bad_argument", format!("Unknown key `{key}`.")))?;
            let mut h = hub();
            let e = acting(&mut h, client, id)?;
            e.may_act(client)?;
            e.send(m);
            // A single character is typed text.
            let shown = if key.len() == 1 && !(modifiers.ctrl || modifiers.command || modifiers.alt)
            {
                "*".to_owned()
            } else {
                key
            };
            e.note(format!("key {}{shown}", prefix(modifiers)));
            done()
        }
        Input::Text { text, paste } => {
            let n = text.chars().count();
            let platform = {
                let mut h = hub();
                let e = acting(&mut h, client, id)?;
                let platform = e.session.peer_platform();
                if paste {
                    allowed(
                        *e.session.server_clipboard_enabled.read().unwrap(),
                        "clipboard",
                    )?;
                }
                e.may_act(client)?;
                e.send(if paste {
                    act::clipboard(&text)
                } else {
                    act::text(&text)
                });
                // Never the text itself.
                e.note(format!("type {n}"));
                platform
            };
            if paste {
                sleep(Duration::from_millis(150)).await;
                let mut wait = None;
                if let Some(m) = act::paste(&platform) {
                    let mut h = hub();
                    let e = going_on(&mut h, client, id)?;
                    // An older host never skips a paste, and is not asked.
                    if e.link.host().tells_paste {
                        wait = Some((e.link.clone(), e.link.paste_starts()));
                    }
                    e.send(m);
                    if let Some((_, seq)) = &wait {
                        e.send(act::probe(*seq));
                    }
                }
                if let Some((link, seq)) = wait {
                    let pasted = link.pasted(seq, PASTE_ANSWER).await;
                    return paste_answer(pasted, n).map(Answer::Text);
                }
            }
            Ok(Answer::Text(json!({
                "done": true,
                "characters": n,
                "clipboard_replaced": paste || (platform == "Linux" && !text.is_ascii()),
            })))
        }
        Input::ClipboardSet { text } => {
            let mut h = hub();
            let e = acting(&mut h, client, id)?;
            allowed(
                *e.session.server_clipboard_enabled.read().unwrap(),
                "clipboard",
            )?;
            e.may_act(client)?;
            e.send(act::clipboard(&text));
            e.note(format!("clipboard_set {}", text.len()));
            done()
        }
    }
}

/// How long the host has to say what became of a paste. By itself it waits 1.5 s for its clipboard.
const PASTE_ANSWER: Duration = Duration::from_secs(5);

fn paste_answer(pasted: Pasted, characters: usize) -> Result<Value, Fail> {
    match pasted {
        Pasted::Done => Ok(json!({
            "done": true,
            "characters": characters,
            "clipboard_replaced": true,
        })),
        Pasted::Skipped => Err(Fail::new(
            "paste_skipped",
            "Nothing was pasted: the text did not reach the remote clipboard in time. \
                Call type_text again.",
        )),
        Pasted::Unknown => Ok(json!({
            "done": false,
            "unconfirmed": true,
            "characters": characters,
            "clipboard_replaced": true,
            "note": "The remote computer has not confirmed the paste. Take a screenshot to see \
                whether the text is there before you try again.",
        })),
    }
}

fn prefix(m: tools::Modifiers) -> String {
    [
        (m.ctrl, "ctrl+"),
        (m.alt, "alt+"),
        (m.shift, "shift+"),
        (m.command, "command+"),
    ]
    .iter()
    .filter(|x| x.0)
    .map(|x| x.1)
    .collect()
}

/// Like `acting`, for the later messages of a call: the user may have taken over meanwhile.
///
/// 用于一次调用里后续的消息：用户可能中途接手，那样就中止。
fn going_on<'a>(h: &'a mut Hub, client: u64, id: &str) -> Result<&'a mut Entry, Fail> {
    let e = acting(h, client, id)?;
    let now = Instant::now();
    if e.grant.as_ref().is_some_and(|g| g.user_active(now)) {
        return Err(Fail::new(
            "user_active",
            "The user took over, so this was broken off. Take a new screenshot.",
        ));
    }
    Ok(e)
}

/// Presses a mouse button. Dropping the result releases it, so a cancelled call leaves none down.
///
/// 返回值被丢弃时自动松开，调用中途取消也不会留下按着的键。
fn press<'a>(
    client: u64,
    id: &'a str,
    button: tools::Button,
    at: (i32, i32),
    m: tools::Modifiers,
) -> Result<Release<'a>, Fail> {
    let mut h = hub();
    let e = going_on(&mut h, client, id)?;
    if e.held.is_some() {
        return Err(Fail::new(
            "rate_limited",
            "Another mouse action is still going on. Send them one after the other.",
        ));
    }
    e.held = Some(Held { button, at });
    e.send(act::button(button, true, at, m));
    Ok(Release(id))
}

/// Releases what `press` holds down.
///
/// 即使批准已经不在，也要把松开发出去；批准结束时 `end` 已经松过就不再发。
fn release(client: u64, id: &str, at: (i32, i32), m: tools::Modifiers) -> Result<(), Fail> {
    let mut h = hub();
    // Goes out even if nothing else may any more; `end` has done it if the approval is over.
    if let Ok(e) = h.entry(id) {
        if e.seen().live {
            if let Some(held) = e.held.take() {
                e.send(act::button(held.button, false, at, m));
            }
        }
    }
    h.seeing(client, id).map(|_| ())
}

/// However a call ends, also cancelled, it leaves no button down.
struct Release<'a>(&'a str);

impl Drop for Release<'_> {
    fn drop(&mut self) {
        if let Ok(e) = hub().entry(self.0) {
            e.let_go();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn qrd_mcp_text_is_cut_between_characters() {
        let mut s = "ab\u{4f60}".to_owned();
        assert!(!super::cut_to(&mut s, 5));
        assert!(super::cut_to(&mut s, 4));
        assert_eq!(s, "ab");
    }

    #[test]
    fn qrd_mcp_a_paste_is_done_only_when_the_host_says_so() {
        use super::{paste_answer, Pasted};
        assert_eq!(paste_answer(Pasted::Done, 3).unwrap()["done"], true);
        let v = paste_answer(Pasted::Unknown, 3).unwrap();
        assert!(v["done"] == false && v["unconfirmed"] == true);
        let f = paste_answer(Pasted::Skipped, 3).unwrap_err();
        assert_eq!(f.code, "paste_skipped");
    }
}
