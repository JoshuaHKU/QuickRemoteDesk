//! QRDesk (doc 36 A.16): a headless login screen for remote access, the way GNOME Remote Login
//! (RDP) gets one.
//!
//! GNOME Shell refuses screen capture and input on a greeter that runs on a seat: with or
//! without a monitor attached, Mutter answers "Session creation inhibited" (A.15). GDM's remote
//! display factory starts a second greeter with no seat; its Mutter runs headless, where that
//! refusal does not apply. After a login through it, GDM starts the user's session headless too,
//! on a display that carries the same remote id. The greeter on seat0 is not touched.
//!
//! GDM neither ends nor resets the greeter a login came from: it leaves that to the remote
//! desktop software (g-r-d logs it out). Left running it shows nothing, so each greeter here is
//! used for one login only. The rules are in [`plan`]; the flow chart is in doc 36 A.16.
//!
//! The root service runs this; GDM's bus policy lets root use the factory. `RemoteLoginEnable`
//! defaults to true in GDM, so the factory is there without GNOME Remote Login being set up.
//!
//! 供远程访问使用的无头登录界面（Linux / GNOME）。
//!
//! GNOME Shell 不允许对座位上的登录界面截屏和输入，因此向 GDM 的远程显示工厂另要一个不属于任何
//! 座位的登录界面，它以无头方式运行，没有这个限制；经它登录后，用户的会话同样是无头的。seat0 上
//! 的登录界面不受影响。
//!
//! GDM 不会自行结束用过的登录界面，留着也不再显示内容，所以这里的每个登录界面只用一次。规则都在
//! [`plan`] 里。
//!
//! 由 root 服务运行。只处理远程 ID 带本程序前缀的显示，绝不结束 GNOME 远程登录的会话，也绝不结
//! 束用户会话。GDM 拒绝或没有回应时不提供登录界面，按逐步拉长的间隔（30 秒到 10 分钟）重试。

use crate::platform::qrd_linux_pace::{Hold, Kept, Marks, LOGIND};
use hbb_common::{
    log,
    platform::linux::{
        asking_logind, get_display_server_of_session, get_values_of_seat0_with_gdm_wayland,
        get_values_of_seatless_user_session, is_gdm_user, run_loginctl,
    },
};
use std::{
    collections::HashSet,
    path::Path,
    sync::{
        atomic::{AtomicU32, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const GDM: &str = "org.gnome.DisplayManager";
const FACTORY_PATH: &str = "/org/gnome/DisplayManager/RemoteDisplayFactory";
const FACTORY_IFACE: &str = "org.gnome.DisplayManager.RemoteDisplayFactory";
const DISPLAYS_PATH: &str = "/org/gnome/DisplayManager/Displays";
const REMOTE_IFACE: &str = "org.gnome.DisplayManager.RemoteDisplay";
/// Our displays' remote ids start with this; GNOME Remote Login's do not.
const REMOTE_ID_PREFIX: &str = "/com/quickremotedesk/Greeter/";
const DBUS_TIMEOUT: Duration = Duration::from_secs(10);

/// A GDM remote display, as its D-Bus object reports it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RemoteDisplay {
    pub remote_id: String,
    pub session: String,
}

/// A live logind session: `[sid, uid, user]` in the order `Desktop` uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Session {
    pub sid: String,
    pub uid: String,
    pub user: String,
}

impl Session {
    fn is_greeter(&self) -> bool {
        is_gdm_user(&self.user)
    }

    pub fn values(&self) -> Vec<String> {
        vec![self.sid.clone(), self.uid.clone(), self.user.clone()]
    }
}

/// What one check decides.
#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    /// The greeter to serve, if one is usable.
    pub serve: Option<Session>,
    /// Greeter sessions to end, with the reason.
    pub end: Vec<(String, &'static str)>,
    /// Ask GDM for a new greeter (subject to the caller's backoff).
    pub want_new: bool,
}

/// The state [`plan`] decides from.
///
/// [`plan`] 做决定所依据的状态。
#[derive(Debug, Default)]
pub struct World {
    /// Our remote displays (remote id has [`REMOTE_ID_PREFIX`]), with their live session if any.
    pub displays: Vec<(RemoteDisplay, Option<Session>)>,
    /// seat0 shows the GNOME login screen on Wayland.
    pub seat0_greeter: bool,
    /// A user is logged in on seat0.
    pub seat0_user: bool,
    /// A user has a seatless (headless) graphical session.
    pub seatless_user: bool,
}

/// The rules of doc 36 A.16. `run_tag` marks ids this service process created.
///
/// 决定提供哪个登录界面、结束哪些、是否再要一个。不访问系统，便于测试。`run_tag` 标记由本次服务
/// 进程创建的 ID；只会结束登录界面，不会结束用户会话。
pub fn plan(world: &World, run_tag: &str) -> Plan {
    let mut p = Plan::default();
    // Remote ids a user session was started from: their greeter has been used.
    let used: HashSet<&str> = world
        .displays
        .iter()
        .filter(|(_, s)| s.as_ref().map_or(false, |s| !s.is_greeter()))
        .map(|(d, _)| d.remote_id.as_str())
        .collect();
    for (d, s) in &world.displays {
        let Some(s) = s.as_ref().filter(|s| s.is_greeter()) else {
            continue;
        };
        let reason = if !is_ours_from_run(&d.remote_id, run_tag) {
            Some("left from an earlier service run")
        } else if used.contains(d.remote_id.as_str()) {
            Some("a user logged in through it")
        } else if world.seat0_user {
            Some("a user is logged in on seat0")
        } else {
            None
        };
        match reason {
            Some(r) => p.end.push((s.sid.clone(), r)),
            None if p.serve.is_none() => p.serve = Some(s.clone()),
            // A second usable greeter: one is enough.
            None => p.end.push((s.sid.clone(), "a spare")),
        }
    }
    p.want_new =
        world.seat0_greeter && !world.seat0_user && !world.seatless_user && p.serve.is_none();
    p
}

/// The display was opened by the service process with this `run_tag`.
fn is_ours_from_run(remote_id: &str, run_tag: &str) -> bool {
    remote_id
        .strip_prefix(REMOTE_ID_PREFIX)
        .map_or(false, |rest| rest.starts_with(run_tag))
}

/// Tells our displays from those an earlier run of the service left behind.
fn run_tag() -> String {
    format!("p{}n", std::process::id())
}

/// The greeter the service last decided to serve; read by `Desktop::pick_session`.
static SERVE: Mutex<Option<Session>> = Mutex::new(None);
/// A greeter was asked for and is not up yet (doc 36 A.17): seat0's greeter is not served
/// meanwhile, since GNOME refuses capture there and the peer would get a screen-share prompt.
static WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a headless greeter is on its way; `Desktop::pick_session` then serves nothing on
/// seat0's greeter.
///
/// 无头登录界面是否正在启动。此时 `Desktop::pick_session` 不提供 seat0 的登录界面：GNOME 在那里
/// 拒绝截屏，对方只会看到一个屏幕共享的询问。
pub fn waiting() -> bool {
    WAITING.load(Ordering::Relaxed)
}

/// `[sid, uid, user]` of the headless greeter to serve, or empty strings.
pub fn greeter_values() -> Vec<String> {
    match SERVE.lock().unwrap().as_ref() {
        Some(s) => s.values(),
        None => vec![String::new(); 3],
    }
}

/// Keeps the headless greeter per [`plan`]; `tick` runs in the service loop.
pub struct Manager {
    next_check: Instant,
    next_create: Instant,
    backoff: Duration,
    /// When the last request to GDM succeeded, while its greeter is not up yet.
    asked_at: Option<Instant>,
    sessions: Sessions,
    hold: Hold,
}

/// What a check found.
enum Seen {
    World(World),
    /// GDM could not be asked. There is none, or it is starting again and its greeters are gone.
    NoGdm,
    /// logind could not be asked.
    NoLogind,
}

/// What `loginctl` said, while it holds (doc 89b §1). A session is asked for again whenever GDM names
/// another one.
///
/// `loginctl` 的回答，在有效期内沿用（文档 89b §1）。GDM 给出另一个会话编号时会重新询问。
#[derive(Default)]
struct Sessions {
    seats: Kept<(), Seats>,
    live: Kept<String, Option<Session>>,
}

#[derive(Clone, Copy)]
struct Seats {
    seat0_greeter: bool,
    seat0_user: bool,
    seatless_user: bool,
}

impl Manager {
    const CHECK_EVERY: Duration = Duration::from_secs(2);
    const FIRST_BACKOFF: Duration = Duration::from_secs(30);
    const MAX_BACKOFF: Duration = Duration::from_secs(600);
    /// How long seat0's greeter stays unserved while a requested greeter comes up (about 3 s
    /// on the test host).
    const WAIT_FOR_GREETER: Duration = Duration::from_secs(20);

    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            next_check: now,
            next_create: now,
            backoff: Self::FIRST_BACKOFF,
            asked_at: None,
            sessions: Sessions::default(),
            hold: Hold::new("headless greeter"),
        }
    }

    /// Called by the service loop: ends used or left-over greeters and opens one when needed.
    ///
    /// 由服务循环调用：结束用过或遗留的登录界面，需要时再要一个。
    pub fn tick(&mut self) {
        let now = Instant::now();
        if now < self.next_check {
            return;
        }
        self.next_check = now + Self::CHECK_EVERY;
        // Before anything is asked: a change in between is then seen the next time.
        let marks = Marks::read(Path::new(LOGIND));
        let seen = observe(&mut self.sessions, marks.clone(), now);
        self.act(seen, marks, now);
    }

    fn act(&mut self, seen: Seen, marks: Option<Marks>, now: Instant) {
        let world = match seen {
            Seen::World(world) => world,
            Seen::NoLogind if self.goes_on(&marks, now) => {
                let waiting = waiting() && self.is_coming(now);
                WAITING.store(waiting, Ordering::Relaxed);
                return;
            }
            Seen::NoGdm | Seen::NoLogind => {
                *SERVE.lock().unwrap() = None;
                self.asked_at = None;
                WAITING.store(false, Ordering::Relaxed);
                return;
            }
        };
        self.hold.answered(Instant::now(), &marks);
        let p = plan(&world, &run_tag());
        for (sid, why) in &p.end {
            end_session(sid, why);
        }
        if !p.want_new {
            // A greeter is up, or none is needed: the next request (after a logout, say) goes
            // out at once. The backoff only spaces out requests that bring nothing up.
            self.backoff = Self::FIRST_BACKOFF;
            self.next_create = now;
            self.asked_at = None;
        }
        *SERVE.lock().unwrap() = p.serve;
        if p.want_new && now >= self.next_create {
            match create() {
                Ok(id) => {
                    log::info!("headless greeter: asked GDM for one ({id})");
                    self.asked_at = Some(now);
                }
                Err(e) => {
                    log::warn!("headless greeter: GDM refused: {e}");
                    self.asked_at = None;
                }
            }
            self.next_create = now + self.backoff;
            self.backoff = (self.backoff * 2).min(Self::MAX_BACKOFF);
        }
        let waiting = p.want_new && self.is_coming(now);
        WAITING.store(waiting, Ordering::Relaxed);
    }

    fn is_coming(&self, now: Instant) -> bool {
        self.asked_at
            .map_or(false, |t| now.duration_since(t) < Self::WAIT_FOR_GREETER)
    }

    /// logind could not be asked: whether what was decided last stands for now.
    ///
    /// 问不到 logind：上次的决定现在是否仍然有效。
    fn goes_on(&mut self, marks: &Option<Marks>, seen: Instant) -> bool {
        let sid = greeter_values().swap_remove(0);
        self.hold.goes_on(seen, Instant::now(), marks, &sid)
    }

    /// On service exit: end the greeters this process opened.
    pub fn shutdown(&self) {
        let tag = run_tag();
        for (d, s) in remote_displays(live_session).unwrap_or_default() {
            if let Some(s) = s.filter(|s| s.is_greeter()) {
                if is_ours_from_run(&d.remote_id, &tag) {
                    end_session(&s.sid, "the service is stopping");
                }
            }
        }
        *SERVE.lock().unwrap() = None;
        WAITING.store(false, Ordering::Relaxed);
    }
}

fn observe(sessions: &mut Sessions, marks: Option<Marks>, now: Instant) -> Seen {
    sessions.live.begin(marks.clone(), now);
    sessions.seats.begin(marks, now);
    let live = &mut sessions.live;
    let mut unknown = false;
    let displays = remote_displays(|sid| {
        if unknown {
            return None;
        }
        let ask = || asking_logind(|| live_session(sid));
        let session = live.get(sid.to_owned(), now, ask);
        unknown = session.is_none();
        session.flatten()
    });
    let Some(displays) = displays else {
        return Seen::NoGdm;
    };
    if unknown {
        return Seen::NoLogind;
    }
    let Some(seats) = sessions.seats.get((), now, || asking_logind(seats)) else {
        return Seen::NoLogind;
    };
    Seen::World(World {
        displays,
        seat0_greeter: seats.seat0_greeter,
        seat0_user: seats.seat0_user,
        seatless_user: seats.seatless_user,
    })
}

fn seats() -> Seats {
    let seat0 = get_values_of_seat0_with_gdm_wayland(&[0, 2]);
    let is_greeter = is_gdm_user(&seat0[1]);
    Seats {
        seat0_greeter: !seat0[0].is_empty()
            && is_greeter
            && get_display_server_of_session(&seat0[0]) == "wayland",
        seat0_user: !seat0[0].is_empty() && !is_greeter,
        seatless_user: !get_values_of_seatless_user_session(&[0])[0].is_empty(),
    }
}

/// Asks GDM for a headless greeter. Returns the remote id given to it.
fn create() -> Result<String, String> {
    use dbus::arg::{PropMap, RefArg, Variant};
    static N: AtomicU32 = AtomicU32::new(0);
    let id = format!(
        "{REMOTE_ID_PREFIX}{}{}",
        run_tag(),
        N.fetch_add(1, Ordering::Relaxed)
    );
    let path = dbus::Path::new(id.clone())?;
    let conn = dbus::blocking::Connection::new_system().map_err(|e| e.to_string())?;
    let proxy = conn.with_proxy(GDM, FACTORY_PATH, DBUS_TIMEOUT);
    // GDM 49+ takes a property map; older GDM (46 on Ubuntu 24.04) takes the remote id alone.
    let mut props = PropMap::new();
    props.insert(
        "remote-id".to_owned(),
        Variant(Box::new(path.clone()) as Box<dyn RefArg>),
    );
    let r: Result<(), dbus::Error> =
        proxy.method_call(FACTORY_IFACE, "CreateRemoteDisplay", (props,));
    match r {
        Ok(()) => Ok(id),
        Err(e) if is_signature_mismatch(&e) => {
            let r: Result<(), dbus::Error> =
                proxy.method_call(FACTORY_IFACE, "CreateRemoteDisplay", (path,));
            r.map(|_| id).map_err(|e| format!("{e}"))
        }
        Err(e) => Err(format!("{e}")),
    }
}

fn is_signature_mismatch(e: &dbus::Error) -> bool {
    let msg = e.message().unwrap_or_default();
    matches!(
        e.name(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
            | Some("org.freedesktop.DBus.Error.UnknownMethod")
    ) && !msg.contains("remote-id")
}

/// Our remote displays with their live sessions. None when GDM cannot be asked.
fn remote_displays(
    mut live: impl FnMut(&str) -> Option<Session>,
) -> Option<Vec<(RemoteDisplay, Option<Session>)>> {
    use dbus::blocking::stdintf::org_freedesktop_dbus::ObjectManager;
    let conn = dbus::blocking::Connection::new_system().ok()?;
    let proxy = conn.with_proxy(GDM, DISPLAYS_PATH, DBUS_TIMEOUT);
    let objects = proxy.get_managed_objects().ok()?;
    let mut out = vec![];
    for ifaces in objects.values() {
        let Some(props) = ifaces.get(REMOTE_IFACE) else {
            continue;
        };
        let get = |k: &str| {
            props
                .get(k)
                .and_then(|v| v.0.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let d = RemoteDisplay {
            remote_id: get("RemoteId"),
            session: get("SessionId"),
        };
        if !d.remote_id.starts_with(REMOTE_ID_PREFIX) {
            continue;
        }
        let s = if d.session.is_empty() {
            None
        } else {
            live(&d.session)
        };
        out.push((d, s));
    }
    Some(out)
}

/// A live seatless session, from `loginctl show-session`.
fn live_session(sid: &str) -> Option<Session> {
    let props = ["-p", "User", "-p", "Name", "-p", "State", "-p", "Seat"];
    let args = [&["show-session"][..], &props, &[sid]].concat();
    let out = run_loginctl(Some(args)).ok()?;
    parse_session(sid, &String::from_utf8_lossy(&out.stdout))
}

/// From the `Key=value` lines of `loginctl show-session`.
fn parse_session(sid: &str, props: &str) -> Option<Session> {
    let get = |k: &str| {
        props
            .lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let (uid, user, state) = (get("User"), get("Name"), get("State"));
    if uid.is_empty() || user.is_empty() || !get("Seat").is_empty() {
        return None;
    }
    if state != "active" && state != "online" {
        return None;
    }
    Some(Session {
        sid: sid.to_owned(),
        uid,
        user,
    })
}

fn end_session(sid: &str, why: &str) {
    match std::process::Command::new("loginctl")
        .args(["terminate-session", sid])
        .status()
    {
        Ok(st) if st.success() => log::info!("headless greeter: ended session {sid} ({why})"),
        Ok(st) => log::warn!("headless greeter: ending session {sid} ({why}) failed: {st}"),
        Err(e) => log::warn!("headless greeter: ending session {sid} ({why}) failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "p100n";

    fn id(rest: &str) -> String {
        format!("{REMOTE_ID_PREFIX}{rest}")
    }

    fn greeter(sid: &str, n: u32) -> Session {
        Session {
            sid: sid.into(),
            uid: format!("{}", 60580 + n),
            user: format!("gdm-greeter-{n}"),
        }
    }

    fn user(sid: &str) -> Session {
        Session {
            sid: sid.into(),
            uid: "1000".into(),
            user: "alice".into(),
        }
    }

    fn disp(remote: &str, s: Option<Session>) -> (RemoteDisplay, Option<Session>) {
        let session = s.as_ref().map(|s| s.sid.clone()).unwrap_or_default();
        (
            RemoteDisplay {
                remote_id: id(remote),
                session,
            },
            s,
        )
    }

    fn at_login_screen(displays: Vec<(RemoteDisplay, Option<Session>)>) -> World {
        World {
            displays,
            seat0_greeter: true,
            ..Default::default()
        }
    }

    #[test]
    fn nothing_yet_asks_for_one() {
        let p = plan(&at_login_screen(vec![]), TAG);
        assert_eq!(p.serve, None);
        assert!(p.end.is_empty());
        assert!(p.want_new);
    }

    #[test]
    fn fresh_greeter_is_served() {
        let g = greeter("c4", 2);
        let p = plan(&at_login_screen(vec![disp("p100n0", Some(g.clone()))]), TAG);
        assert_eq!(p.serve, Some(g));
        assert!(p.end.is_empty());
        assert!(!p.want_new);
    }

    #[test]
    fn pending_display_still_asks_backoff_decides() {
        // GDM made the display but the greeter is not up yet: the caller's backoff keeps it to
        // one request.
        let p = plan(&at_login_screen(vec![disp("p100n0", None)]), TAG);
        assert_eq!(p.serve, None);
        assert!(p.end.is_empty());
        assert!(p.want_new);
    }

    #[test]
    fn greeter_from_earlier_run_is_ended_and_replaced() {
        // The 12-15 black screen: c4 was opened by a service process that no longer runs.
        let p = plan(
            &at_login_screen(vec![disp("p99n0", Some(greeter("c4", 2)))]),
            TAG,
        );
        assert_eq!(p.serve, None);
        assert_eq!(
            p.end,
            vec![("c4".to_string(), "left from an earlier service run")]
        );
        assert!(p.want_new);
    }

    #[test]
    fn greeter_a_user_logged_in_through_is_ended() {
        let w = World {
            displays: vec![
                disp("p100n0", Some(greeter("c4", 2))),
                disp("p100n0", Some(user("7"))),
            ],
            seat0_greeter: true,
            seatless_user: true,
            ..Default::default()
        };
        let p = plan(&w, TAG);
        assert_eq!(p.serve, None);
        assert_eq!(
            p.end,
            vec![("c4".to_string(), "a user logged in through it")]
        );
        // The user's headless session is served instead; no new greeter while it runs.
        assert!(!p.want_new);
    }

    #[test]
    fn after_logout_a_new_greeter_is_asked_for() {
        // The used greeter was ended at login; the user session is gone now.
        let p = plan(&at_login_screen(vec![]), TAG);
        assert!(p.want_new);
    }

    #[test]
    fn user_on_seat0_ends_greeters() {
        let w = World {
            displays: vec![disp("p100n0", Some(greeter("c4", 2)))],
            seat0_user: true,
            ..Default::default()
        };
        let p = plan(&w, TAG);
        assert_eq!(p.serve, None);
        assert_eq!(
            p.end,
            vec![("c4".to_string(), "a user is logged in on seat0")]
        );
        assert!(!p.want_new);
    }

    #[test]
    fn rdp_user_session_means_no_new_greeter() {
        let w = World {
            seat0_greeter: true,
            seatless_user: true,
            ..Default::default()
        };
        assert!(!plan(&w, TAG).want_new);
    }

    #[test]
    fn spare_greeter_is_ended() {
        let w = at_login_screen(vec![
            disp("p100n0", Some(greeter("c4", 2))),
            disp("p100n1", Some(greeter("c5", 3))),
        ]);
        let p = plan(&w, TAG);
        assert_eq!(p.serve.map(|s| s.sid), Some("c4".to_string()));
        assert_eq!(p.end, vec![("c5".to_string(), "a spare")]);
    }

    #[test]
    fn x11_or_no_gdm_never_asks() {
        assert!(!plan(&World::default(), TAG).want_new);
    }

    #[test]
    fn run_tag_needs_exact_pid() {
        assert!(is_ours_from_run(&id("p100n3"), "p100n"));
        assert!(!is_ours_from_run(&id("p1000n3"), "p100n"));
        assert!(!is_ours_from_run(
            "/org/gnome/RemoteDesktop/Clients/5",
            "p100n"
        ));
    }

    #[test]
    fn parse_session_props() {
        let live = "User=60581\nName=gdm-greeter-2\nState=active\nSeat=\n";
        let want = Session {
            sid: "c4".into(),
            uid: "60581".into(),
            user: "gdm-greeter-2".into(),
        };
        assert_eq!(parse_session("c4", live), Some(want));
        assert_eq!(
            parse_session(
                "c1",
                "User=60578\nName=gdm-greeter\nState=active\nSeat=seat0\n"
            ),
            None
        );
        assert_eq!(
            parse_session(
                "c4",
                "User=60581\nName=gdm-greeter-2\nState=closing\nSeat=\n"
            ),
            None
        );
        assert_eq!(parse_session("c4", ""), None);
    }

    /// Someone logs in through the greeter that is served, and `loginctl` fails when asked about the
    /// new session.
    #[test]
    fn qrd_gdm_greeter_is_not_withdrawn_when_loginctl_fails() {
        let mut m = Manager::new();
        let now = Instant::now();
        let serves = || greeter_values().swap_remove(0);
        let world = World {
            displays: vec![disp(&format!("{}0", run_tag()), Some(greeter("c4", 1)))],
            ..Default::default()
        };
        m.act(Seen::World(world), None, now);
        assert_eq!(serves(), "c4");
        m.act(Seen::NoLogind, None, now);
        assert_eq!(serves(), "c4", "nothing is decided");
        // The files say that something has changed: not for long.
        let folder = std::env::temp_dir().join(format!("qrd-greeter-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("sessions")).unwrap();
        std::fs::write(folder.join("sessions/c4"), "").unwrap();
        let marks = Marks::read(&folder);
        std::fs::remove_dir_all(&folder).ok();
        assert!(marks.is_some());
        m.act(Seen::NoLogind, marks.clone(), now);
        assert_eq!(serves(), "c4");
        m.hold.long_ago();
        m.act(Seen::NoLogind, marks, now);
        assert_eq!(serves(), "");
    }
}
