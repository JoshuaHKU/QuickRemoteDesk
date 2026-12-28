//! "Always relay", for one device or for all: whole connections through [`FakeNet`].
//!
//! “始终走中继”（单台设备或全局）：经 [`FakeNet`] 走完整个连接过程。

use super::{
    qrd_fake_net::{Answer, FakeNet, Setup, ID},
    qrd_relay_wish::Via,
    *,
};
use crate::qrd_candidates::{PathPrefer, PREFER};

#[derive(Clone, Default)]
struct Ui {
    lc: Arc<RwLock<LoginConfigHandler>>,
}

#[async_trait]
impl Interface for Ui {
    fn send(&self, _: Data) {}
    fn msgbox(&self, _: &str, _: &str, _: &str, _: &str) {}
    fn handle_login_error(&self, _: &str) -> bool {
        false
    }
    fn handle_peer_info(&self, _: PeerInfo) {}
    fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
    async fn handle_hash(&self, _: &str, _: Hash, _: &mut Stream) {}
    async fn handle_login_from_ui(&self, _: String, _: String, _: String, _: bool, _: &mut Stream) {
    }
    async fn handle_test_delay(&self, _: TestDelay, _: &mut Stream) {}
    fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
        self.lc.clone()
    }
    fn get_id(&self) -> String {
        ID.to_owned()
    }
}

const TYPES: [ConnType; 6] = [
    ConnType::DEFAULT_CONN,
    ConnType::FILE_TRANSFER,
    ConnType::PORT_FORWARD,
    ConnType::RDP,
    ConnType::VIEW_CAMERA,
    ConnType::TERMINAL,
];

/// Which of the two settings is on.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Set {
    Device,
    Global,
}

type Path = Result<(&'static str, bool), String>;

/// Connects `ui`: the kind of the path and whether it counts as direct, or the error, and what
/// keeps the connection open.
async fn connect(net: &mut FakeNet, ui: Ui, conn_type: ConnType) -> (Path, Box<dyn std::any::Any>) {
    net.aim(&ui.lc);
    match Client::start(ID, &net.key, "", conn_type, ui).await {
        Ok(((stream, direct, pk, kcp, typ, addr), rest)) => {
            let mut leg = None;
            if typ.starts_with("Relay") {
                leg = timeout(120_000, net.legs.recv()).await.unwrap();
                assert!(leg.is_some(), "nobody at the relay");
            }
            let kept = Box::new((stream, kcp, pk, addr, rest, leg));
            (Ok((typ, direct)), kept)
        }
        Err(e) => (Err(e.to_string()), Box::new(())),
    }
}

async fn go(net: &mut FakeNet, set: Set, conn_type: ConnType) -> (Path, Box<dyn std::any::Any>) {
    let ui = Ui::default();
    if set == Set::Device {
        ui.lc.write().unwrap().qrd_relay_wish.ask();
    }
    qrd_relay_wish::VIA.with(|v| v.set(Some(Via::Neither)));
    PREFER.with(|p| {
        p.set(Some(match set {
            Set::Global => PathPrefer::Relay,
            _ => PathPrefer::Auto,
        }))
    });
    connect(net, ui, conn_type).await
}

/// With the connections still open: an attempt that is only made later has been made by then.
async fn later() {
    hbb_common::sleep(3.).await;
}

async fn only_relay(setup: impl Fn() -> Setup, typ: &str) {
    if setup().answer == Answer::Relay && !FakeNet::has_candidates() {
        eprintln!("skipped: no private IPv4 address here, so nothing to connect to directly");
        return;
    }
    let mut all = Vec::new();
    for set in [Set::Device, Set::Global] {
        for conn_type in TYPES {
            let mut net = FakeNet::new(setup()).await;
            let what = format!("{set:?}, {:?}, {conn_type:?}", setup().answer);
            let (got, kept) = go(&mut net, set, conn_type).await;
            assert_eq!(got, Ok((typ, false)), "{what}");
            all.push((net, what, kept));
        }
    }
    later().await;
    for (net, what, _kept) in &all {
        let seen = net.seen.lock().unwrap();
        assert!(seen.direct.is_empty(), "{what}: {:?}", seen.direct);
        for ph in &seen.punches {
            assert!(ph.force_relay, "{what}");
            assert_eq!(ph.nat_type, NatType::SYMMETRIC.into(), "{what}");
            assert!(ph.socket_addr_v6.is_empty() && ph.udp_port == 0, "{what}");
        }
    }
}

#[tokio::test]
async fn qrd_relay_only_when_the_device_offers_a_relay() {
    only_relay(Setup::default, "Relay").await;
}

#[tokio::test]
async fn qrd_relay_only_when_the_hole_is_punched() {
    let setup = || Setup {
        answer: Answer::Punched,
        ..Default::default()
    };
    only_relay(setup, "Relay").await;
}

#[tokio::test]
async fn qrd_relay_only_at_the_same_exit() {
    let setup = || Setup {
        answer: Answer::Local,
        ..Default::default()
    };
    only_relay(setup, "Relay").await;
}

#[tokio::test]
async fn qrd_relay_only_may_use_udp_to_the_relay() {
    for answer in [Answer::Relay, Answer::Local] {
        let setup = || Setup {
            answer,
            relay_udp: true,
            ..Default::default()
        };
        only_relay(setup, "Relay-UDP").await;
    }
}

/// Without a relay there is an error, and nothing else is tried.
#[tokio::test]
async fn qrd_relay_only_fails_without_a_relay() {
    let mut nets = Vec::new();
    for set in [Set::Device, Set::Global] {
        for answer in [Answer::Punched, Answer::Local] {
            let mut net = FakeNet::new(Setup {
                answer,
                relay: false,
                ..Default::default()
            })
            .await;
            let got = go(&mut net, set, ConnType::DEFAULT_CONN).await.0;
            let e = got.expect_err("no relay");
            assert!(e.contains("Failed to connect via relay server"), "{e}");
            nets.push((net, format!("{set:?}, {answer:?}")));
        }
    }
    later().await;
    for (net, what) in nets {
        let direct = &net.seen.lock().unwrap().direct;
        assert!(direct.is_empty(), "{what}: {direct:?}");
    }
}

/// What `force-always-relay` says of a device, and who wrote it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Marked {
    No,
    /// By b81 or earlier, on its own or for the user.
    Old,
    ByUser,
}

/// A device with that mark, and a session with it.
fn session_with(id: &str, mark: Marked, ask: bool) -> Ui {
    let mut c = PeerConfig::default();
    match mark {
        Marked::No => {}
        Marked::Old => {
            c.options.insert("force-always-relay".into(), "Y".into());
        }
        Marked::ByUser => {
            qrd_relay_wish::set_option(&mut c.options, "force-always-relay", "Y");
        }
    }
    c.store(id);
    let ui = Ui::default();
    let kind = ConnType::DEFAULT_CONN;
    let mut lc = ui.lc.write().unwrap();
    lc.initialize(id.to_owned(), kind, None, ask, None, None, None);
    drop(lc);
    ui
}

/// Who asked for nothing gets the paths of b81. Over a WebSocket or a proxy that is the relay, or
/// the private addresses a device offers together with one; a mark that b81 left there changes
/// nothing. Only what the user asked for leaves the relay alone, and an old mark where it can only
/// be from the user.
#[tokio::test]
async fn qrd_relay_marks_and_the_paths_taken() {
    if !FakeNet::has_candidates() {
        eprintln!("skipped: no private IPv4 address here, so nothing to connect to directly");
        return;
    }
    PREFER.with(|p| p.set(Some(PathPrefer::Auto)));
    let mut all = Vec::new();
    for via in [Via::Neither, Via::WebSocket, Via::Proxy] {
        for mark in [Marked::No, Marked::Old, Marked::ByUser] {
            for answer in [Answer::Relay, Answer::Punched, Answer::Local] {
                let what = format!("{via:?}, mark {mark:?}, {answer:?}");
                let only = match mark {
                    Marked::No => false,
                    Marked::Old => via == Via::Neither,
                    Marked::ByUser => true,
                };
                let direct = !only && (via == Via::Neither || answer == Answer::Relay);
                let mut net = FakeNet::new(Setup {
                    answer,
                    // Which of the two is the quicker does not matter here.
                    relay: !direct,
                    ..Default::default()
                })
                .await;
                qrd_relay_wish::VIA.with(|v| v.set(Some(via)));
                let ui = session_with("relay-marks", mark, false);
                PeerConfig::remove("relay-marks");
                let (got, kept) = connect(&mut net, ui, ConnType::DEFAULT_CONN).await;
                if direct {
                    assert!(matches!(got, Ok((_, true))), "{what}: {got:?}");
                } else {
                    assert_eq!(got, Ok(("Relay", false)), "{what}");
                }
                all.push((net, what, only, direct, kept));
            }
        }
    }
    later().await;
    for (net, what, only, direct, _kept) in &all {
        let seen = net.seen.lock().unwrap();
        assert_eq!(
            !seen.direct.is_empty(),
            *direct,
            "{what}: {:?}",
            seen.direct
        );
        assert_eq!(seen.punches[0].force_relay, *only, "{what}");
    }
}

/// The options of a device that say something about the relay.
fn relay_options(id: &str) -> Vec<(String, String)> {
    let mut v: Vec<_> = PeerConfig::load(id).options.into_iter().collect();
    v.retain(|(k, _)| k.contains("relay"));
    v.sort();
    v
}

/// Does `f` while the file of the device is there but cannot be read: a folder is in its place.
pub(super) fn while_unreadable<T>(id: &str, f: impl FnOnce() -> T) -> T {
    let file = Config::path(format!("peers/{id}.toml"));
    let kept = file.with_extension("kept");
    std::fs::rename(&file, &kept).unwrap();
    std::fs::create_dir(&file).unwrap();
    let done = f();
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&kept, &file).unwrap();
    done
}

/// Nobody knows then whether the user wants the relay only, so nothing else is tried.
#[tokio::test]
async fn qrd_relay_only_when_the_settings_cannot_be_read() {
    let id = "relay-unread";
    qrd_relay_wish::VIA.with(|v| v.set(Some(Via::Neither)));
    PREFER.with(|p| p.set(Some(PathPrefer::Auto)));
    // With something from the user, or a list of devices that is loaded elsewhere removes the file.
    crate::ui_interface::set_peer_option(id.into(), "alias".into(), "x".into());
    let open = || {
        let ui = Ui::default();
        let mut lc = ui.lc.write().unwrap();
        let kind = ConnType::DEFAULT_CONN;
        lc.initialize(id.to_owned(), kind, None, false, None, None, None);
        drop(lc);
        ui
    };
    assert!(!open().lc.read().unwrap().qrd_relay_only());
    let mut nets = Vec::new();
    for answer in [Answer::Relay, Answer::Punched, Answer::Local] {
        let ui = while_unreadable(id, open);
        let mut net = FakeNet::new(Setup {
            answer,
            ..Default::default()
        })
        .await;
        let lc = ui.lc.clone();
        let (got, kept) = connect(&mut net, ui, ConnType::DEFAULT_CONN).await;
        assert_eq!(got, Ok(("Relay", false)), "{answer:?}");
        nets.push((net, answer, kept));
        // It is not saved as a wish of the user.
        lc.write().unwrap().id = id.to_owned();
        lc.write().unwrap().handle_peer_info(&Default::default());
        assert_eq!(relay_options(id), vec![], "{answer:?}");
    }
    PeerConfig::remove(id);
    later().await;
    for (net, answer, _kept) in &nets {
        let seen = net.seen.lock().unwrap();
        assert!(seen.direct.is_empty(), "{answer:?}: {:?}", seen.direct);
    }
}

/// "Always relay" can be set in the menu of a device never logged in to. The lists of devices, which
/// are loaded again and again, leave it alone, and the next session uses nothing but the relay.
#[test]
fn qrd_a_relay_mark_outlives_the_lists_of_devices() {
    let id = "relay-listed";
    let set = |v| crate::ui_interface::set_peer_option(id.into(), "force-always-relay".into(), v);
    set("Y".into());
    let marked = relay_options(id);
    PeerConfig::peers(Some(vec![id.into()]));
    assert_eq!(relay_options(id), marked);
    let ui = Ui::default();
    let kind = ConnType::DEFAULT_CONN;
    let mut lc = ui.lc.write().unwrap();
    lc.initialize(id.to_owned(), kind, None, false, None, None, None);
    assert_eq!(lc.qrd_relay_wish.why(), Some("set for this device"));
    set(String::new());
    PeerConfig::peers(Some(vec![id.into()]));
    assert!(!PeerConfig::exists(id));
}

/// Only what the user asked for is saved with a device, and says so: neither a WebSocket or a proxy
/// nor the setting for all devices leaves a mark, and an old one stays as it is.
#[test]
fn qrd_relay_marks_are_only_from_the_user() {
    let id = "relay-saved";
    let own = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let old = own("force-always-relay", "Y");
    let by_user = vec![old.clone(), own("qrd-force-relay-by", "user")];
    let set = |v| crate::ui_interface::set_peer_option(id.into(), "force-always-relay".into(), v);
    for via in [Via::Neither, Via::WebSocket, Via::Proxy] {
        qrd_relay_wish::VIA.with(|v| v.set(Some(via)));
        for all in [PathPrefer::Auto, PathPrefer::Relay] {
            PREFER.with(|p| p.set(Some(all)));
            let what = format!("{via:?}, {all:?}");
            let saved = |mark, ask| {
                let ui = session_with(id, mark, ask);
                ui.lc.write().unwrap().handle_peer_info(&Default::default());
                relay_options(id)
            };
            assert_eq!(saved(Marked::No, false), vec![], "{what}");
            assert_eq!(saved(Marked::Old, false), vec![old.clone()], "{what}");
            assert_eq!(saved(Marked::ByUser, false), by_user, "{what}");
            // `/r`
            assert_eq!(saved(Marked::No, true), by_user, "{what}");
            assert_eq!(saved(Marked::Old, true), by_user, "{what}");
        }
    }
    // "Connect via relay" in a session, and the user takes it back in the menu: a reconnect of the
    // same session does not bring it back.
    let ui = session_with(id, Marked::No, false);
    ui.lc.write().unwrap().qrd_relay_wish.ask();
    ui.lc.write().unwrap().handle_peer_info(&Default::default());
    assert_eq!(relay_options(id), by_user);
    set(String::new());
    ui.lc.write().unwrap().handle_peer_info(&Default::default());
    assert_eq!(relay_options(id), vec![]);
    // The menu of a device: off takes an old mark away, on says who it was.
    drop(session_with(id, Marked::Old, false));
    set(String::new());
    assert_eq!(relay_options(id), vec![]);
    set("Y".into());
    assert_eq!(relay_options(id), by_user);
    set(String::new());
    assert_eq!(relay_options(id), vec![]);
    PeerConfig::remove(id);
    qrd_relay_wish::VIA.with(|v| v.set(None));
    PREFER.with(|p| p.set(None));
}
