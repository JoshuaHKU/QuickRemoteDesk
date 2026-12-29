//! The connection window in two processes (doc 58).
//!
//! The backend (`--cm-no-ui --with-ui`) is the connection manager: it owns the connections, file
//! access, the clipboard and the chat history. The window (`--cm --on-demand`) is started by it
//! only when there is something to show, talks to it over the `_cm_ui` ipc and may end at any
//! time. The option `qrd-cm-split` = `N` brings back the single process.
//!
//! 连接窗口拆成两个进程。
//!
//! 后台（`--cm-no-ui --with-ui`）就是连接管理：持有连接、文件访问、剪贴板和聊天记录。窗口
//! （`--cm --on-demand`）只在有东西要显示时由后台启动，经 `_cm_ui` 通道与它通信，随时可以结束。
//! 选项 `qrd-cm-split` = `N` 恢复单进程。
//!
//! 因此窗口崩溃或被结束不影响会话：有人等待接受，或没有托盘图标时，后台会重新启动窗口，每分钟
//! 最多三次；重启不了就只记日志，等待中的请求保持未授权。窗口的命令可以放行连接，所以 `_cm_ui`
//! 只接受本用户、同一程序的连接。

use crate::{
    ipc::{self, Data},
    qrd_cm_tray, ui_cm_interface as cm,
};
use hbb_common::{
    config::Config,
    log,
    tokio::{self, sync::mpsc},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

pub const POSTFIX: &str = "_cm_ui";
/// First argument: the process, second: that it is one half of the split window.
const BACKEND: [&str; 2] = ["--cm-no-ui", "--with-ui"];
const WINDOW: [&str; 2] = ["--cm", "--on-demand"];

/// An ended connection stays in the list this long.
const KEEP_ENDED: Duration = Duration::from_secs(10);
/// The backend ends this long after the last connection.
const IDLE_EXIT: Duration = Duration::from_secs(300);
/// The tray needs a moment to say that its icon is there.
/// 托盘需要一点时间才能报告图标已加上。
const ICON_GRACE: Duration = Duration::from_secs(4);
/// A window that has not connected by then is not coming.
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// Something shown to a window that ended this soon after was not seen.
const UNSEEN: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(250);
/// Kept per peer (chat) and per connection (files).
const MAX_HISTORY: usize = 200;

// ---- which process ----

fn is_args(want: &[&str; 2]) -> bool {
    let mut args = std::env::args().skip(1);
    args.next().as_deref() == Some(want[0]) && args.next().as_deref() == Some(want[1])
}

pub fn is_backend() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| is_args(&BACKEND))
}

pub fn is_window() -> bool {
    static V: OnceLock<bool> = OnceLock::new();
    *V.get_or_init(|| is_args(&WINDOW))
}

/// What the server starts for its connections.
pub fn manager_args() -> Vec<&'static str> {
    if Config::get_option("qrd-cm-split") == "N" {
        vec!["--cm"]
    } else {
        BACKEND.to_vec()
    }
}

// ---- messages ----

/// A click in the window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "t")]
pub enum Cmd {
    Login {
        id: i32,
        ok: bool,
    },
    Close {
        id: i32,
    },
    Remove {
        id: i32,
    },
    Chat {
        id: i32,
        text: String,
    },
    Permission {
        id: i32,
        name: String,
        on: bool,
    },
    SwitchBack {
        id: i32,
    },
    Elevate {
        id: i32,
    },
    VoiceAnswer {
        id: i32,
        accept: bool,
    },
    VoiceClose {
        id: i32,
    },
    Click {
        id: i32,
    },
    /// Stops the restart or shutdown that is counting down.
    PowerStop,
    /// The window is open, or only a bar / minimised.
    State {
        open: bool,
    },
    /// The window is about to end.
    Bye,
}

/// Why the window is started, and where it should be.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Start {
    pub reason: Reason,
    /// The connection to show, 0: any.
    pub id: i32,
    /// A point of the screen to open on.
    pub at: Option<(i32, i32)>,
}

/// In order of importance.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    /// There is no tray icon to go by: only a bar.
    /// 没有可依靠的托盘图标：只留小条。
    #[default]
    Bar,
    /// Somebody connected; gone after a few seconds.
    Notice,
    /// Asked for in the tray menu or by the controller.
    Show,
    Chat,
    Voice,
    /// Somebody waits to be let in.
    Answer,
    /// The computer is about to restart or shut down (doc 72 §7.5).
    Power,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
enum Msg {
    // window -> backend
    Cmd {
        cmd: Cmd,
    },
    // backend -> window
    Snapshot {
        clients: Vec<Value>,
        tray: String,
        /// `icon_tucked_away`; not sent before b89.
        /// `icon_tucked_away`；b89 之前不发送。
        #[serde(default)]
        tucked: bool,
        /// For Dart, as it is.
        start: Value,
    },
    /// `json` is what `push_event` would have given Dart in a single process.
    Event {
        json: Option<String>,
        clients: Option<Vec<Value>>,
    },
    Tray {
        status: String,
        #[serde(default)]
        tucked: bool,
    },
    ClickTime {
        ms: i64,
    },
    Quit,
}

fn encode(m: &Msg) -> ResultType<Data> {
    Ok(Data::QrdCmUi(serde_json::to_string(m)?))
}

// ---- backend ----

enum Note {
    Event(String, Map<String, Value>),
    ClickTime(i64),
}

static NOTES: OnceLock<mpsc::UnboundedSender<Note>> = OnceLock::new();
/// The window is open and somebody may be looking at it.
static OPEN: AtomicBool = AtomicBool::new(false);

/// Called with every event for the window; whether it was taken from the event stream.
/// May be called with the connections locked.
///
/// 每个要给窗口的事件都会经过这里；返回是否已从事件流中取走。调用时可能正持有连接表的锁，因此这
/// 里绝不能再去锁它，只能排队。
pub fn on_event(name: &str, fields: &HashMap<&str, Value>) -> bool {
    if !is_backend() {
        return false;
    }
    if let Some(tx) = NOTES.get() {
        let fields = fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        tx.send(Note::Event(name.to_owned(), fields)).ok();
    }
    true
}

pub fn on_click_time(ms: i64) {
    if let Some(tx) = NOTES.get() {
        tx.send(Note::ClickTime(ms)).ok();
    }
}

/// While the window is open, a connection that ends stays in it for a moment.
pub fn keep_ended() -> bool {
    is_backend() && OPEN.load(Ordering::SeqCst)
}

pub fn start_backend() {
    if !is_backend() {
        return;
    }
    let (tx, rx) = mpsc::unbounded_channel();
    if NOTES.set(tx).is_ok() {
        std::thread::spawn(move || run_backend(rx));
    }
}

fn text(f: &Map<String, Value>, k: &str) -> String {
    match f.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

fn number(f: &Map<String, Value>, k: &str) -> i32 {
    text(f, k).parse().unwrap_or(0)
}

/// The client in an event, which holds it as JSON inside JSON.
fn client(f: &Map<String, Value>) -> Value {
    serde_json::from_str(&text(f, "client")).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
struct Line {
    mine: bool,
    text: String,
    /// Unix time in ms.
    at: i64,
}

/// What the window would otherwise lose when it ends.
///
/// 窗口结束时本会丢失的内容。
#[derive(Default)]
struct History {
    /// By peer id: a peer that comes back continues its chat.
    chats: HashMap<String, VecDeque<Line>>,
    /// Messages that came while there was no window.
    unread: HashMap<String, u32>,
    /// By connection: (action, log).
    files: HashMap<i32, VecDeque<(String, Value)>>,
}

impl History {
    fn add_chat(&mut self, peer: &str, mine: bool, text: &str, seen: bool) {
        let lines = self.chats.entry(peer.to_owned()).or_default();
        if lines.len() >= MAX_HISTORY {
            lines.pop_front();
        }
        lines.push_back(Line {
            mine,
            text: text.to_owned(),
            at: hbb_common::get_time(),
        });
        if !mine && !seen {
            *self.unread.entry(peer.to_owned()).or_default() += 1;
        }
    }

    /// Adds the entries of a file event; a running transfer is kept only once, in its latest state.
    fn add_files(&mut self, action: &str, log: &str) {
        let entries = match serde_json::from_str::<Value>(log) {
            Ok(Value::Array(v)) => v,
            Ok(v @ Value::Object(_)) => vec![v],
            _ => return,
        };
        for e in entries {
            let conn = e.get("connId").and_then(Value::as_i64).unwrap_or(0) as i32;
            let list = self.files.entry(conn).or_default();
            if action == "transfer" {
                let id = e.get("id");
                let old = list
                    .iter_mut()
                    .find(|(a, o)| a == "transfer" && o.get("id") == id);
                if let Some((_, old)) = old {
                    *old = e;
                    continue;
                }
            }
            if list.len() >= MAX_HISTORY {
                list.pop_front();
            }
            list.push_back((action.to_owned(), e));
        }
    }

    /// Forgets the peers and connections that are no longer in the list.
    fn retain(&mut self, peers: &HashSet<String>, ids: &HashSet<i32>) {
        self.chats.retain(|p, _| peers.contains(p));
        self.unread.retain(|p, _| peers.contains(p));
        self.files.retain(|id, _| ids.contains(id));
    }

    fn take(&mut self, start: &Start, elevation: bool) -> Value {
        let chats: Vec<Value> = self
            .chats
            .iter()
            .map(|(p, l)| {
                json!({"peer": p, "unread": self.unread.get(p).copied().unwrap_or(0), "lines": l})
            })
            .collect();
        self.unread.clear();
        let files: Vec<Value> = self
            .files
            .iter()
            .flat_map(|(id, l)| {
                l.iter()
                    .map(move |(a, e)| json!({"id": id, "action": a, "log": e.to_string()}))
            })
            .collect();
        json!({
            "reason": start.reason,
            "id": start.id,
            "at": start.at.map(|(x, y)| vec![x, y]),
            "elevation": elevation,
            "chats": chats,
            "files": files,
            "power": crate::qrd_power::notice::json(),
        })
    }
}

/// Whether an event needs a window. `known`: the connections seen so far and whether they were
/// let in; an event for one of them again is no news.
///
/// 这个事件是否需要窗口。`known`：已见过的连接以及是否已放行；同一状态再次报告不算新消息。
fn wanted(name: &str, f: &Map<String, Value>, known: &mut HashMap<i32, bool>) -> Option<Start> {
    let start = |reason, id| {
        Some(Start {
            reason,
            id,
            at: None,
        })
    };
    match name {
        "add_connection" => {
            let c = client(f);
            let id = c.get("id").and_then(Value::as_i64)? as i32;
            let authorized = c.get("authorized").and_then(Value::as_bool)?;
            if known.insert(id, authorized) == Some(authorized) {
                return None;
            }
            if !authorized {
                return start(Reason::Answer, id);
            }
            // The user's own devices come and go without a word (doc 58 §15 1).
            (c.get("auth_kind").and_then(Value::as_str) != Some("same_account"))
                .then_some(())
                .and_then(|_| start(Reason::Notice, id))
        }
        "on_client_remove" => {
            known.remove(&number(f, "id"));
            None
        }
        "chat_server_mode" => start(Reason::Chat, number(f, "id")),
        "update_voice_call_state" => {
            let c = client(f);
            (c.get("incoming_voice_call").and_then(Value::as_bool) == Some(true))
                .then(|| c.get("id").and_then(Value::as_i64).unwrap_or(0) as i32)
                .and_then(|id| start(Reason::Voice, id))
        }
        "show_elevation" => (text(f, "show") == "true" && cm::can_elevate())
            .then_some(())
            .and_then(|_| start(Reason::Notice, 0)),
        "qrd_power_notice" => (!text(f, "notice").is_empty())
            .then_some(())
            .and_then(|_| start(Reason::Power, 0)),
        "qrd_cm_show" => Some(Start {
            reason: Reason::Show,
            id: number(f, "id"),
            at: text(f, "x").parse().ok().zip(text(f, "y").parse().ok()),
        }),
        _ => None,
    }
}

/// What is left of a reason once the window is up: the request may be answered or gone, or the
/// caller has hung up (`calls`: who still waits), and then the window is only a notice.
///
/// 窗口起来之后，原先的理由还剩什么：请求可能已被处理或已消失，来电可能已挂断（`calls`：仍在等待
/// 接听的连接），那时窗口只作提示。
fn still_due(start: Start, connections: &[(i32, String, bool, bool)], calls: &[i32]) -> Start {
    let moot = start.id != 0
        && match connections.iter().find(|c| c.0 == start.id) {
            Some(c) => match start.reason {
                Reason::Answer => c.3,
                Reason::Voice => !calls.contains(&c.0),
                _ => false,
            },
            None => true,
        };
    if moot {
        Start {
            reason: Reason::Notice,
            ..Default::default()
        }
    } else {
        start
    }
}

/// Whether the tray icon is notice enough. On macOS the menu bar goes away in full screen, so an
/// icon that was seen counts for as long as the tray lives.
///
/// 托盘图标是否已足以提示。macOS 全屏时菜单栏会隐藏，所以图标只要显示过，在托盘进程存活期间都算
/// 数。
fn icon_is_enough(status: &str, was: bool, macos: bool) -> bool {
    status == "visible" || (macos && was && status == "alive")
}

/// The window that has to be there now: for `waiting`, a request or a call nobody has answered, or
/// as a bar once there has been no icon to go by for `no_icon`. None: the tray icon is enough.
///
/// 此刻必须有的窗口：有未答复的请求或来电（`waiting`）时用来答复；没有可依靠的托盘图标已达 `no_icon`
/// 之久时是小条。None 表示有托盘图标就够了。
fn needed(waiting: Option<(Reason, i32)>, no_icon: Option<Duration>) -> Option<Start> {
    match waiting {
        Some((reason, id)) => Some(Start {
            reason,
            id,
            at: None,
        }),
        None => no_icon
            .filter(|t| *t > ICON_GRACE)
            .map(|_| Start::default()),
    }
}

/// At most three restarts a minute, in case the window keeps failing.
///
/// 一分钟内最多重启三次，免得窗口不断失败时反复拉起。
#[derive(Default)]
struct Restarts(VecDeque<Instant>);

impl Restarts {
    fn allow(&mut self, now: Instant) -> bool {
        while self
            .0
            .front()
            .map_or(false, |t| now.duration_since(*t) > Duration::from_secs(60))
        {
            self.0.pop_front();
        }
        if self.0.len() >= 3 {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

enum FromWindow {
    New(mpsc::UnboundedSender<Msg>),
    Cmd(Cmd),
    Gone,
}

/// The state of the backend, all on its own thread. The window goes from none, to started but
/// not connected (`pending`), to connected (`window`), and back when it ends.
///
/// 后台的全部状态，只在它自己的线程上访问。窗口的状态依次是：没有、已启动但未连上
/// （`pending`）、已连上（`window`），结束后回到没有。
struct Backend {
    history: History,
    known: HashMap<i32, bool>,
    elevation: bool,
    /// The connected window: its number and the way to it.
    window: Option<(u32, mpsc::UnboundedSender<Msg>)>,
    child: Option<std::process::Child>,
    /// The start that no window has picked up yet.
    pending: Option<(Start, Instant)>,
    /// The last thing the window had to show.
    last: Option<(Start, Instant)>,
    /// Transfers that changed since they were last sent.
    moved: Vec<String>,
    ended: HashMap<i32, Instant>,
    tray: &'static str,
    tucked: bool,
    icon_ok: bool,
    no_icon: Option<Instant>,
    idle: Instant,
    restarts: Restarts,
    warned: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn run_backend(mut notes: mpsc::UnboundedReceiver<Note>) {
    let (tx, mut from_window) = mpsc::unbounded_channel::<(u32, FromWindow)>();
    tokio::spawn(listen(tx));
    let mut b = Backend {
        history: Default::default(),
        known: Default::default(),
        elevation: false,
        window: None,
        child: None,
        pending: None,
        last: None,
        moved: vec![],
        ended: Default::default(),
        tray: "",
        tucked: false,
        icon_ok: false,
        no_icon: None,
        idle: Instant::now(),
        restarts: Default::default(),
        warned: false,
    };
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            Some(n) = notes.recv() => match n {
                Note::Event(name, fields) => b.event(&name, fields),
                Note::ClickTime(ms) => b.send(Msg::ClickTime { ms }),
            },
            Some((n, m)) = from_window.recv() => b.from_window(n, m),
            _ = tick.tick() => b.tick(),
        }
    }
}

async fn listen(tx: mpsc::UnboundedSender<(u32, FromWindow)>) {
    use hbb_common::futures::StreamExt;
    let mut incoming = match ipc::new_listener(POSTFIX).await {
        Ok(v) => v,
        Err(e) => {
            log::error!("connection window: no ipc: {e}");
            cm::quit_cm();
            return;
        }
    };
    let mut n = 0;
    while let Some(stream) = incoming.next().await {
        match stream {
            Ok(stream) => {
                n += 1;
                tokio::spawn(serve(ipc::Connection::new(stream), n, tx.clone()));
            }
            Err(e) => log::error!("connection window: {e}"),
        }
    }
}

/// One connection of a window. The peer must be this program, run by this user: its commands
/// can let a controller in.
///
/// 一条窗口连接。对方必须是本用户运行的本程序：它的命令可以放行控制端。
async fn serve(mut c: ipc::Connection, n: u32, tx: mpsc::UnboundedSender<(u32, FromWindow)>) {
    if ipc::authorize_same_app(&c, POSTFIX).is_err() {
        return;
    }
    let (out, mut rx) = mpsc::unbounded_channel::<Msg>();
    tx.send((n, FromWindow::New(out))).ok();
    loop {
        tokio::select! {
            m = rx.recv() => {
                let Some(m) = m else { break };
                let Ok(d) = encode(&m) else { continue };
                if c.send(&d).await.is_err() {
                    break;
                }
            }
            r = c.next() => match r {
                Ok(Some(Data::QrdCmUi(s))) => match serde_json::from_str(&s) {
                    Ok(Msg::Cmd { cmd }) => { tx.send((n, FromWindow::Cmd(cmd))).ok(); }
                    _ => log::warn!("connection window: unknown message"),
                },
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    tx.send((n, FromWindow::Gone)).ok();
}

impl Backend {
    fn send(&mut self, m: Msg) {
        if let Some((_, tx)) = &self.window {
            tx.send(m).ok();
        }
    }

    fn send_clients(&mut self) {
        self.send(Msg::Event {
            json: None,
            clients: Some(cm::qrd_clients()),
        });
    }

    fn event(&mut self, name: &str, mut fields: Map<String, Value>) {
        let start = wanted(name, &fields, &mut self.known);
        match name {
            "chat_server_mode" => {
                if let Some(peer) = cm::qrd_peer_of(number(&fields, "id")) {
                    let seen = self.window.is_some();
                    let t = text(&fields, "text");
                    self.history.add_chat(&peer, false, &t, seen);
                }
            }
            "cm_file_transfer_log" => {
                for (action, log) in &fields {
                    let log = log.as_str().unwrap_or_default();
                    if log.is_empty() || log == "[]" {
                        return;
                    }
                    self.history.add_files(action, log);
                    // One per block of a file; a few times a second is enough to look at.
                    if action == "transfer" {
                        if self.window.is_some() {
                            self.moved.push(log.to_owned());
                        }
                        return;
                    }
                }
            }
            "show_elevation" => self.elevation = text(&fields, "show") == "true",
            _ => {}
        }
        fields.insert("name".to_owned(), json!(name));
        let list = matches!(
            name,
            "add_connection" | "on_client_remove" | "update_voice_call_state"
        );
        if self.window.is_some() {
            let json = serde_json::to_string(&fields).ok();
            let clients = list.then(cm::qrd_clients);
            self.send(Msg::Event { json, clients });
        }
        if let Some(start) = start {
            self.show(start);
        }
    }

    /// The window has the event already when there is one.
    ///
    /// 已有窗口时事件已经发给它，只记下最近一次；正在启动时保留更重要的理由；否则启动一个。
    fn show(&mut self, start: Start) {
        if self.window.is_some() {
            self.last = Some((start, Instant::now()));
            return;
        }
        if let Some((p, _)) = &mut self.pending {
            if start.reason >= p.reason {
                *p = start;
            }
            return;
        }
        log::info!(
            "connection window: start ({:?}, #{})",
            start.reason,
            start.id
        );
        match crate::run_me(WINDOW.to_vec()) {
            Ok(c) => {
                self.child = Some(c);
                self.pending = Some((start, Instant::now()));
            }
            Err(e) => log::error!("connection window: failed to start: {e}"),
        }
    }

    /// Only the current window's messages count; a second window is told to quit and the first
    /// is shown instead.
    ///
    /// 只处理当前窗口的消息；第二个窗口会被要求退出，改为显示原来那个。
    fn from_window(&mut self, n: u32, m: FromWindow) {
        let current = self.window.as_ref().map(|w| w.0);
        match m {
            FromWindow::New(tx) => {
                if current.is_some() {
                    // The one that is there comes to the front.
                    tx.send(Msg::Quit).ok();
                    self.event("qrd_cm_show", Default::default());
                    return;
                }
                let start = self.pending.take().map(|p| p.0).unwrap_or(Start {
                    reason: Reason::Show,
                    ..Default::default()
                });
                let start = still_due(start, &cm::qrd_connections(), &cm::qrd_incoming_calls());
                let snapshot = Msg::Snapshot {
                    clients: cm::qrd_clients(),
                    tray: self.tray.to_owned(),
                    tucked: self.tucked,
                    start: self.history.take(&start, self.elevation),
                };
                OPEN.store(start.reason != Reason::Bar, Ordering::SeqCst);
                self.last = Some((start, Instant::now()));
                self.moved.clear();
                self.window = Some((n, tx));
                self.send(snapshot);
            }
            FromWindow::Cmd(cmd) if current == Some(n) => self.command(cmd),
            FromWindow::Gone if current == Some(n) => self.closed(),
            _ => {}
        }
    }

    fn closed(&mut self) {
        self.window = None;
        OPEN.store(false, Ordering::SeqCst);
        // It ended while this was on its way.
        if let Some((start, t)) = self.last.take() {
            if t.elapsed() < UNSEEN
                && start.reason > Reason::Show
                && self.restarts.allow(Instant::now())
            {
                self.show(start);
            }
        }
    }

    /// Carries out a click of the window. The list sent back afterwards is what the window
    /// shows, so both stay in step.
    ///
    /// 执行窗口里的点击。之后把最新列表发回，窗口以它为准，两边保持一致。
    fn command(&mut self, cmd: Cmd) {
        let mut list = false;
        match cmd {
            Cmd::Login { id, ok: true } => {
                cm::authorize(id);
                self.known.insert(id, true);
                list = true;
            }
            Cmd::Login { id, ok: false } | Cmd::Close { id } => cm::close(id),
            Cmd::Remove { id } => {
                cm::remove(id);
                list = true;
            }
            Cmd::Chat { id, text } => {
                if let Some(peer) = cm::qrd_peer_of(id) {
                    self.history.add_chat(&peer, true, &text, true);
                }
                cm::send_chat(id, text);
            }
            Cmd::Permission { id, name, on } => {
                cm::switch_permission(id, name, on);
                list = true;
            }
            Cmd::SwitchBack { id } => cm::switch_back(id),
            Cmd::Elevate { id } => {
                self.elevation = false;
                cm::elevate_portable(id);
            }
            Cmd::VoiceAnswer { id, accept } => cm::handle_incoming_voice_call(id, accept),
            Cmd::VoiceClose { id } => cm::close_voice_call(id),
            Cmd::Click { id } => cm::check_click_time(id),
            Cmd::PowerStop => crate::qrd_power::notice::stop(),
            Cmd::State { open } => OPEN.store(open, Ordering::SeqCst),
            Cmd::Bye => self.closed(),
        }
        if list {
            self.send_clients();
        }
    }

    /// Four times a second: forwards transfer progress, forgets ended connections, restarts a
    /// window that is needed but missing, and ends the backend after five idle minutes.
    ///
    /// 每秒四次：转发传输进度，清除已结束的连接，重启该有却不在的窗口，空闲五分钟后结束后台。
    fn tick(&mut self) {
        let now = Instant::now();
        self.flush_transfers();
        self.reap(now);
        self.drop_ended(now);

        let status = qrd_cm_tray::tray_status();
        self.icon_ok = icon_is_enough(status, self.icon_ok, cfg!(target_os = "macos"));
        let status = if self.icon_ok { "visible" } else { status };
        let tucked = qrd_cm_tray::icon_tucked_away();
        if (status, tucked) != (self.tray, self.tucked) {
            self.tray = status;
            self.tucked = tucked;
            self.send(Msg::Tray {
                status: status.to_owned(),
                tucked,
            });
        }

        let connections = cm::qrd_connections();
        let live = connections.iter().any(|c| c.2);
        if !live || self.icon_ok {
            self.no_icon = None;
        } else {
            self.no_icon.get_or_insert(now);
        }
        // A window that must be there and is not: it crashed, or was ended.
        let request = connections.iter().find(|c| c.2 && !c.3).map(|c| c.0);
        let waiting = request.map(|id| (Reason::Answer, id)).or_else(|| {
            cm::qrd_incoming_calls()
                .first()
                .map(|id| (Reason::Voice, *id))
        });
        let start = needed(waiting, self.no_icon.map(|t| now.duration_since(t)));
        if let (Some(start), None, None) = (start, &self.window, &self.pending) {
            if self.restarts.allow(now) {
                self.warned = false;
                self.show(start);
            } else if !self.warned {
                self.warned = true;
                log::error!("connection window: it keeps ending although it is needed");
            }
        }

        if !connections.is_empty() || self.window.is_some() || self.pending.is_some() {
            self.idle = now;
        } else if now.duration_since(self.idle) > IDLE_EXIT {
            log::info!("connection manager: no connections, ending");
            cm::quit_cm();
        }
    }

    /// Only the latest state of each transfer.
    fn flush_transfers(&mut self) {
        let mut latest: Vec<Value> = vec![];
        for s in std::mem::take(&mut self.moved) {
            let entries = match serde_json::from_str(&s) {
                Ok(Value::Array(v)) => v,
                Ok(v) => vec![v],
                _ => continue,
            };
            for e in entries {
                let key = |v: &Value| (v.get("connId").cloned(), v.get("id").cloned());
                match latest.iter_mut().find(|l| key(l) == key(&e)) {
                    Some(l) => *l = e,
                    None => latest.push(e),
                }
            }
        }
        if !latest.is_empty() {
            let log = Value::Array(latest).to_string();
            let json = json!({"name": "cm_file_transfer_log", "transfer": log}).to_string();
            self.send(Msg::Event {
                json: Some(json),
                clients: None,
            });
        }
    }

    fn reap(&mut self, now: Instant) {
        let ended = match &mut self.child {
            Some(c) => !matches!(c.try_wait(), Ok(None)),
            None => false,
        };
        if ended {
            self.child = None;
        }
        // It never came: crashed on the way, or hangs.
        if let Some((start, t)) = &self.pending {
            if ended || now.duration_since(*t) > START_TIMEOUT {
                log::error!("connection window: no window for {:?}", start.reason);
                self.pending = None;
            }
        }
    }

    fn drop_ended(&mut self, now: Instant) {
        let connections = cm::qrd_connections();
        let gone: HashSet<i32> = connections.iter().filter(|c| !c.2).map(|c| c.0).collect();
        self.ended.retain(|id, _| gone.contains(id));
        for id in gone {
            let since = *self.ended.entry(id).or_insert(now);
            if now.duration_since(since) > KEEP_ENDED {
                cm::remove(id);
                let mut f = Map::new();
                f.insert("id".to_owned(), json!(id.to_string()));
                f.insert("close".to_owned(), json!("true"));
                self.event("on_client_remove", f);
            }
        }
        let left = cm::qrd_connections();
        let peers = left.iter().map(|c| c.1.clone()).collect();
        let ids = left.iter().map(|c| c.0).collect();
        self.history.retain(&peers, &ids);
    }
}

// ---- window ----

enum Out {
    Cmd(Cmd),
    /// Answered once everything before it was written.
    Flush(std::sync::mpsc::Sender<()>),
}

/// The backend's state as the window last heard it, for the calls that want an answer at once.
#[derive(Default)]
struct Mirror {
    clients: Vec<Value>,
    tray: String,
    tucked: bool,
    click_ms: i64,
    start: Option<Value>,
    /// Events that came before Dart took the snapshot; None once it did.
    held: Option<Vec<String>>,
    out: Option<mpsc::UnboundedSender<Out>>,
}

lazy_static::lazy_static! {
    static ref MIRROR: Mutex<Mirror> = Mutex::new(Mirror {
        held: Some(vec![]),
        ..Default::default()
    });
}

/// Connects to the backend and waits for its snapshot.
pub fn start_window() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || run_window(tx));
    if rx.recv_timeout(Duration::from_secs(5)).is_err() {
        log::error!("connection window: no answer from the connection manager");
        cm::quit_cm();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn run_window(ready: std::sync::mpsc::Sender<()>) {
    if let Err(e) = window_loop(ready).await {
        log::info!("connection window: ending: {e}");
    }
    cm::quit_cm();
}

async fn window_loop(ready: std::sync::mpsc::Sender<()>) -> ResultType<()> {
    let mut c = ipc::connect(3000, POSTFIX).await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    MIRROR.lock().unwrap().out = Some(tx);
    loop {
        tokio::select! {
            o = rx.recv() => match o {
                Some(Out::Cmd(cmd)) => c.send(&encode(&Msg::Cmd { cmd })?).await?,
                Some(Out::Flush(done)) => { done.send(()).ok(); }
                None => {}
            },
            r = c.next() => {
                let Some(Data::QrdCmUi(s)) = r? else { continue };
                match serde_json::from_str(&s)? {
                    Msg::Snapshot { clients, tray, tucked, start } => {
                        {
                            let mut m = MIRROR.lock().unwrap();
                            m.clients = clients;
                            m.tray = tray;
                            m.tucked = tucked;
                            m.start = Some(start);
                        }
                        ready.send(()).ok();
                    }
                    Msg::Event { json, clients } => {
                        let mut m = MIRROR.lock().unwrap();
                        if let Some(clients) = clients {
                            m.clients = clients;
                        }
                        if let Some(json) = json {
                            match &mut m.held {
                                Some(held) => held.push(json),
                                None => push(json),
                            }
                        }
                    }
                    Msg::Tray { status, tucked } => {
                        let mut m = MIRROR.lock().unwrap();
                        m.tray = status;
                        m.tucked = tucked;
                    }
                    Msg::ClickTime { ms } => MIRROR.lock().unwrap().click_ms = ms,
                    Msg::Quit => return Ok(()),
                    Msg::Cmd { .. } => {}
                }
            }
        }
    }
}

fn push(json: String) {
    if crate::flutter::push_global_event(crate::flutter::APP_TYPE_CM, json).is_none() {
        log::warn!("connection window: no event stream");
    }
}

/// Sends a click to the backend; false in any other process, which does it itself.
///
/// 把点击发给后台；在其他进程中返回 `false`，由调用者自己处理。
pub fn forward(cmd: Cmd) -> bool {
    if !is_window() {
        return false;
    }
    let mut m = MIRROR.lock().unwrap();
    if let Cmd::Remove { id } = &cmd {
        let id = *id as i64;
        m.clients
            .retain(|c| c.get("id").and_then(Value::as_i64) != Some(id));
    }
    if let Cmd::Click { .. } = &cmd {
        // Until the answer is here the click counts as the controller's own, so a late
        // answer refuses it instead of letting it through.
        // 应答到达之前，先把这次点击当作控制端自己点的：应答来迟时拒绝，而不是放行。
        m.click_ms = i64::MAX;
    }
    if let Some(out) = &m.out {
        out.send(Out::Cmd(cmd)).ok();
    }
    true
}

/// Tells the backend that this window ends, before it does.
///
/// 窗口结束前先告诉后台，免得被当作崩溃而重新启动。
pub fn bye() {
    forward(Cmd::Bye);
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(out) = &MIRROR.lock().unwrap().out {
        out.send(Out::Flush(tx)).ok();
    }
    rx.recv_timeout(Duration::from_millis(500)).ok();
}

pub fn clients() -> Option<Vec<Value>> {
    is_window().then(|| MIRROR.lock().unwrap().clients.clone())
}

pub fn click_time() -> Option<i64> {
    is_window().then(|| MIRROR.lock().unwrap().click_ms)
}

pub fn tray_status() -> Option<String> {
    is_window().then(|| MIRROR.lock().unwrap().tray.clone())
}

/// `qrd_cm_tray::icon_tucked_away` of the backend; None in any other process.
/// 后台的 `qrd_cm_tray::icon_tucked_away`；在其他进程里为 None。
pub fn icon_tucked_away() -> Option<bool> {
    is_window().then(|| MIRROR.lock().unwrap().tucked)
}

/// The countdown the window was started with (doc 72 §7.5). It is asked for before anything is
/// drawn: with no connection to show, the window would quit at once.
///
/// 窗口启动时已有的倒计时（文档 72 §7.5）。在画出任何内容之前就要问：没有连接可显示时窗口会立即退出。
pub fn start_power() -> Option<String> {
    is_window().then(|| {
        let m = MIRROR.lock().unwrap();
        let power = m.start.as_ref().and_then(|v| v["power"].as_str());
        power.unwrap_or_default().to_owned()
    })
}

/// What Dart restores the window from; the events that came since follow on the stream.
pub fn take_start() -> String {
    let mut m = MIRROR.lock().unwrap();
    for e in m.held.take().unwrap_or_default() {
        push(e);
    }
    m.start.take().map(|v| v.to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    fn login(id: i32, authorized: bool, auth_kind: &str) -> Map<String, Value> {
        let c = json!({"id": id, "authorized": authorized, "auth_kind": auth_kind});
        fields(json!({ "client": c.to_string() }))
    }

    fn reason(s: Option<Start>) -> Option<Reason> {
        s.map(|s| s.reason)
    }

    #[test]
    fn who_gets_a_window() {
        let mut k = HashMap::new();
        let add =
            |k: &mut _, id, ok, how: &str| reason(wanted("add_connection", &login(id, ok, how), k));
        assert_eq!(add(&mut k, 1, true, "same_account"), None);
        assert_eq!(add(&mut k, 2, true, "password"), Some(Reason::Notice));
        // The same connection again (privacy mode rolled back).
        assert_eq!(add(&mut k, 2, true, "password"), None);
        assert_eq!(add(&mut k, 3, false, ""), Some(Reason::Answer));
        // Let in by a password typed meanwhile.
        assert_eq!(add(&mut k, 3, true, "password"), Some(Reason::Notice));
        wanted("on_client_remove", &fields(json!({"id": "3"})), &mut k);
        assert!(!k.contains_key(&3));
    }

    #[test]
    fn events_that_need_a_window() {
        let mut k = HashMap::new();
        let mut w = |n: &str, v: Value| wanted(n, &fields(v), &mut k);
        let chat = w("chat_server_mode", json!({"id": "4", "text": "hi"})).unwrap();
        assert_eq!((chat.reason, chat.id), (Reason::Chat, 4));
        let voice =
            |on: bool| json!({"client": json!({"id": 5, "incoming_voice_call": on}).to_string()});
        assert_eq!(
            reason(w("update_voice_call_state", voice(true))),
            Some(Reason::Voice)
        );
        assert_eq!(w("update_voice_call_state", voice(false)), None);
        let show = w("qrd_cm_show", json!({"id": "6", "x": "-1920", "y": "0"})).unwrap();
        assert_eq!((show.id, show.at), (6, Some((-1920, 0))));
        assert_eq!(w("qrd_cm_show", json!({"id": "0"})).unwrap().at, None);
        for n in ["theme", "language", "qrd_input_activity"] {
            assert_eq!(w(n, json!({})), None);
        }
        assert!(Reason::Answer > Reason::Chat && Reason::Chat > Reason::Notice);
        assert!(Reason::Notice > Reason::Bar);
    }

    #[test]
    fn a_request_can_be_over_before_the_window_is_up() {
        let list = [
            (1, "A".to_owned(), true, true),
            (2, "B".into(), true, false),
            (4, "C".into(), true, true),
        ];
        let now = |reason, id| {
            let at = None;
            let s = still_due(Start { reason, id, at }, &list, &[4]);
            (s.reason, s.id)
        };
        assert_eq!(now(Reason::Answer, 2), (Reason::Answer, 2));
        assert_eq!(now(Reason::Answer, 3), (Reason::Notice, 0));
        assert_eq!(now(Reason::Answer, 1), (Reason::Notice, 0));
        assert_eq!(now(Reason::Voice, 4), (Reason::Voice, 4));
        // The caller hung up, or is gone altogether, while another one still waits.
        assert_eq!(now(Reason::Voice, 1), (Reason::Notice, 0));
        assert_eq!(now(Reason::Voice, 3), (Reason::Notice, 0));
        assert_eq!(now(Reason::Chat, 1), (Reason::Chat, 1));
        assert_eq!(now(Reason::Bar, 0), (Reason::Bar, 0));
    }

    #[test]
    fn when_the_icon_is_enough() {
        assert!(icon_is_enough("visible", false, false));
        assert!(!icon_is_enough("alive", true, false));
        assert!(icon_is_enough("alive", true, true));
        assert!(!icon_is_enough("alive", false, true));
        assert!(!icon_is_enough("", true, true));
    }

    /// Doc 99 §2: tray state x platform x somebody waits for an answer.
    #[test]
    fn when_a_window_is_needed() {
        use qrd_cm_tray::{icon_report, windows_place, Place, WindowsIcons};
        let w10 = WindowsIcons::default();
        let w11 = WindowsIcons {
            windows_11: true,
            ..w10
        };
        let no_arrow = WindowsIcons {
            arrow: Some(0),
            ..w11
        };
        let long = ICON_GRACE + Duration::from_secs(1);
        // The tray (None: it does not run; whether its icon is up; where), on a Mac, a bar.
        for (what, tray, macos, bar) in [
            ("stopped", None, false, true),
            ("stopped, Mac", None, true, true),
            // `qrd_tray_icon::IconWatch` has not found it, or it was taken down.
            (
                "lost, Windows 10",
                Some((false, windows_place(w10))),
                false,
                true,
            ),
            (
                "lost, Windows 11",
                Some((false, windows_place(w11))),
                false,
                true,
            ),
            (
                "could not be made, Linux",
                Some((false, Place::Nowhere)),
                false,
                true,
            ),
            (
                "hidden by a setting, Mac",
                Some((false, Place::Nowhere)),
                true,
                true,
            ),
            ("Windows 10", Some((true, windows_place(w10))), false, false),
            ("Windows 11", Some((true, windows_place(w11))), false, false),
            (
                "Windows 11, no arrow",
                Some((true, windows_place(no_arrow))),
                false,
                true,
            ),
            (
                "Linux, no tray icons",
                Some((true, Place::Nowhere)),
                false,
                true,
            ),
            ("Linux", Some((true, Place::InSight)), false, false),
            ("Mac", Some((true, Place::InSight)), true, false),
        ] {
            let status = match tray {
                None => "",
                Some((there, place)) if icon_report(there, place).0 => "visible",
                Some(_) => "alive",
            };
            let no_icon = (!icon_is_enough(status, false, macos)).then_some(long);
            let want = bar.then_some(Reason::Bar);
            assert_eq!(reason(needed(None, no_icon)), want, "{what}");
            // Whoever waits is shown whatever the tray says.
            for why in [Reason::Answer, Reason::Voice] {
                let start = needed(Some((why, 7)), no_icon).unwrap();
                assert_eq!((start.reason, start.id), (why, 7), "{what}");
            }
        }
        // A tray that is only slow does not bring up a bar.
        assert_eq!(needed(None, Some(ICON_GRACE)), None);
    }

    #[test]
    fn three_bars_a_minute() {
        let mut r = Restarts::default();
        let t = Instant::now();
        assert!((0..3).all(|_| r.allow(t)));
        assert!(!r.allow(t + Duration::from_secs(59)));
        assert!(r.allow(t + Duration::from_secs(61)));
    }

    #[test]
    fn chats_are_kept_and_bounded() {
        let mut h = History::default();
        for i in 0..MAX_HISTORY + 5 {
            h.add_chat("A", false, &i.to_string(), i > 2);
        }
        h.add_chat("A", true, "mine", true);
        assert_eq!(h.chats["A"].len(), MAX_HISTORY);
        let start = Start {
            reason: Reason::Chat,
            id: 7,
            at: None,
        };
        let v = h.take(&start, false);
        assert_eq!(v["reason"], "chat");
        assert_eq!(v["chats"][0]["unread"], 3);
        assert_eq!(v["chats"][0]["lines"][MAX_HISTORY - 1]["text"], "mine");
        // Handed over: the next window does not count them again.
        assert_eq!(h.take(&start, false)["chats"][0]["unread"], 0);
        h.retain(&Default::default(), &Default::default());
        assert!(h.chats.is_empty());
    }

    #[test]
    fn a_transfer_is_one_entry() {
        let mut h = History::default();
        for done in 0..3 {
            let l = json!([{"connId": 1, "id": 9, "finishedSize": done}]);
            h.add_files("transfer", &l.to_string());
        }
        h.add_files("remove", &json!({"connId": 1, "id": 9}).to_string());
        h.add_files("transfer", "not json");
        let l = &h.files[&1];
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].1["finishedSize"], 2);
    }

    #[test]
    fn messages_survive_the_ipc() {
        let cmd = Cmd::Permission {
            id: 1,
            name: "file".into(),
            on: false,
        };
        let Data::QrdCmUi(s) = encode(&Msg::Cmd { cmd: cmd.clone() }).unwrap() else {
            panic!()
        };
        assert!(matches!(serde_json::from_str(&s).unwrap(), Msg::Cmd { cmd: c } if c == cmd));
        let Data::QrdCmUi(s) = encode(&Msg::Quit).unwrap() else {
            panic!()
        };
        assert!(matches!(serde_json::from_str(&s).unwrap(), Msg::Quit));
        // As sent before b89.
        let old = r#"{"t":"Tray","status":"visible"}"#;
        assert!(matches!(
            serde_json::from_str(old).unwrap(),
            Msg::Tray { status, tucked: false } if status == "visible"
        ));
    }
}
