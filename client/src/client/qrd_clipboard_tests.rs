//! The clipboard loop of the controller, on Linux with an X server of its own (see
//! `qrd_x11_clipboard`), and a session that only writes down what it is to send.

use super::*;
use crate::{
    flutter::{sessions, FlutterSession},
    qrd_x11_clipboard::qrd_tests::{
        alone, copy_elsewhere, hide_display, own_elsewhere, silent_server, until, use_own_display,
        Answers, XServer,
    },
    ui_session_interface::InvokeUiSession,
};
use hbb_common::tokio::sync::mpsc::UnboundedReceiver as Sent;

struct Peer {
    window: hbb_common::uuid::Uuid,
    session: FlutterSession,
    round: u32,
    sent: Sent<Data>,
}

impl Peer {
    /// As after a login, but for "sync clipboard at start", which is off.
    fn connect(id: &str) -> Self {
        let peer = Self::open(id);
        peer.log_in();
        peer
    }

    /// Connected, and somebody has to type the password.
    fn open(id: &str) -> Self {
        let session = FlutterSession::default();
        session.lc.write().unwrap().id = id.to_owned();
        *session.server_clipboard_enabled.write().unwrap() = true;
        *session.server_keyboard_enabled.write().unwrap() = true;
        let (tx, sent) = unbounded_channel();
        *session.sender.write().unwrap() = Some(tx);
        let round = {
            let mut state = session.connection_round_state.lock().unwrap();
            let round = state.new_round();
            state.set_connected();
            round
        };
        let window = hbb_common::uuid::Uuid::new_v4();
        sessions::insert_session(window, ConnType::DEFAULT_CONN, session.clone());
        Self {
            window,
            session,
            round,
            sent,
        }
    }

    fn log_in(&self) {
        let info = PeerInfo {
            version: "1.4.0".to_owned(),
            platform: "Linux".to_owned(),
            ..Default::default()
        };
        self.session.ui_handler.set_peer_info(&info);
        self.session.lc.write().unwrap().peer_info = Some(info);
        Client::try_start_clipboard(None);
        crate::flutter::update_text_clipboard_required();
    }

    /// The other side takes the permission away, or gives it back.
    fn allow(&self, on: bool) {
        *self.session.server_clipboard_enabled.write().unwrap() = on;
        crate::flutter::update_text_clipboard_required();
    }

    /// "View only" in the toolbar.
    fn view_only(&self, on: bool) {
        self.session.qrd_set_view_only_once(on);
        crate::flutter::update_text_clipboard_required();
    }

    /// The clipboard is off for this session: the switch in the menu.
    fn switch(&self) {
        self.session.toggle_option("disable-clipboard".to_owned());
        crate::flutter::update_text_clipboard_required();
    }

    fn close_window(self) {
        sessions::remove_session_by_session_id(&self.window);
        self.disconnect();
    }

    fn disconnect(&self) {
        let mut state = self.session.connection_round_state.lock().unwrap();
        assert!(state.set_disconnected(self.round));
        drop(state);
        Client::try_stop_clipboard();
    }

    fn texts(&mut self) -> Vec<String> {
        let mut all = vec![];
        while let Ok(data) = self.sent.try_recv() {
            let Data::Message(msg) = data else { continue };
            let Some(message::Union::MultiClipboards(m)) = &msg.union else {
                continue;
            };
            let format = Ok(hbb_common::message_proto::ClipboardFormat::Text);
            let mut texts = m.clipboards.iter();
            let text = texts.find(|c| c.format.enum_value() == format).unwrap();
            all.push(String::from_utf8(text.content.to_vec()).unwrap());
        }
        all
    }

    fn wait_for(&mut self, text: &str) {
        let mut all = vec![];
        until(text, || {
            all.extend(self.texts());
            all.iter().any(|t| t == text)
        });
    }
}

/// Longer than the loop needs to start again after one or two failures.
fn wait() {
    std::thread::sleep(Duration::from_secs(5));
}

/// Review M2: no X server, the session is ended, and the next one begins at once.
#[test]
fn qrd_next_session_keeps_its_clipboard() {
    alone(
        "client::qrd_clipboard_tests::qrd_next_session_keeps_its_clipboard",
        || {
            use_own_display();
            let first = Peer::connect("111111111");
            std::thread::sleep(Duration::from_millis(300));
            first.disconnect();
            std::thread::sleep(Duration::from_millis(200));
            let mut second = Peer::connect("222222222");
            let _x = XServer::start();
            wait();
            assert!(CLIPBOARD_STATE.lock().unwrap().running, "the loop ended");
            for text in ["one", "two"] {
                copy_elsewhere(text);
                second.wait_for(text);
            }
        },
    );
}

/// Review M3: the switches in the window and the end of a session do not wait.
#[test]
fn qrd_silent_server_does_not_hold_up_the_window() {
    alone(
        "client::qrd_clipboard_tests::qrd_silent_server_does_not_hold_up_the_window",
        || {
            silent_server();
            let (tx, done) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let peer = Peer::connect("111111111");
                std::thread::sleep(Duration::from_millis(300));
                Client::set_is_text_clipboard_required(false);
                peer.disconnect();
                tx.send(()).ok();
            });
            done.recv_timeout(Duration::from_secs(2))
                .expect("somebody waits for the X server");
        },
    );
}

/// Review M4: the listener could not start when the session began.
#[test]
fn qrd_controller_does_not_send_what_was_copied_before() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_does_not_send_what_was_copied_before",
        || {
            let _x = XServer::start();
            copy_elsewhere("before");
            hide_display();
            let mut peer = Peer::connect("111111111");
            std::thread::sleep(Duration::from_millis(300));
            use_own_display();
            wait();
            assert_eq!(peer.texts(), [""; 0], "sent what was copied before");
            copy_elsewhere("in the session");
            peer.wait_for("in the session");
        },
    );
}

/// Review M4: a listener that stops, with somebody who connects in the meantime.
#[test]
fn qrd_controller_catches_up_for_the_same_session_only() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_catches_up_for_the_same_session_only",
        || {
            let mut x = XServer::start();
            let mut first = Peer::connect("111111111");
            std::thread::sleep(Duration::from_secs(1));
            hide_display();
            x.stop();
            std::thread::sleep(Duration::from_millis(300));
            let _x = XServer::start();
            hide_display();
            copy_elsewhere("missed");
            let mut later = Peer::connect("222222222");
            use_own_display();
            wait();
            assert_eq!(later.texts(), [""; 0], "sent to one who came later");
            assert_eq!(first.texts(), ["missed"]);
            copy_elsewhere("for both");
            first.wait_for("for both");
            later.wait_for("for both");
        },
    );
}

/// Review S2: a picture is read and sent once, not once for every change behind it.
#[test]
fn qrd_changes_that_pile_up_are_read_once() {
    let (tx, rx) = std::sync::mpsc::channel();
    for n in 0..20 {
        tx.send((CallbackResult::Next, Some(n))).unwrap();
    }
    let mut who = None;
    assert!(crate::qrd_clip_read::next_of(&rx, &mut who).is_none());
    assert!(rx.try_recv().is_err());
    assert_eq!(who, Some(19), "for those who were there at the last one");
    tx.send((CallbackResult::Next, Some(20))).unwrap();
    tx.send((CallbackResult::Stop, Some(21))).unwrap();
    let next = crate::qrd_clip_read::next_of(&rx, &mut who);
    assert!(matches!(next, Some((CallbackResult::Stop, Some(21)))));
    assert_eq!(who, Some(20));
}

/// Review M4 and S1: what was there before the listener stopped is not sent after it.
#[test]
fn qrd_controller_sends_nothing_old_after_a_break() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_sends_nothing_old_after_a_break",
        || {
            let mut x = XServer::start();
            copy_elsewhere("before");
            let mut peer = Peer::connect("111111111");
            std::thread::sleep(Duration::from_secs(1));
            hide_display();
            x.stop();
            let _x = XServer::start();
            hide_display();
            copy_elsewhere("before");
            use_own_display();
            wait();
            assert_eq!(peer.texts(), [""; 0], "sent what was there before");
        },
    );
}

/// Review S2, from the X server to the session.
#[test]
fn qrd_controller_sends_once_what_changed_many_times() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_sends_once_what_changed_many_times",
        || {
            let _x = XServer::start();
            let mut peer = Peer::connect("111111111");
            std::thread::sleep(Duration::from_secs(1));
            own_elsewhere(20, "many", Answers::Pieces(Duration::ZERO));
            wait();
            let sent = peer.texts();
            // The first may be read before the others are there.
            assert!((1..=3).contains(&sent.len()), "sent {} times", sent.len());
        },
    );
}

/// Somebody connects while a text from before that is still being read.
#[test]
fn qrd_controller_sends_a_late_text_to_the_sessions_of_that_time() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_sends_a_late_text_to_the_sessions_of_that_time",
        || {
            let _x = XServer::start();
            let mut first = Peer::connect("111111111");
            std::thread::sleep(Duration::from_secs(1));
            own_elsewhere(1, "before", Answers::Late(Duration::from_secs(2)));
            std::thread::sleep(Duration::from_millis(500));
            let mut later = Peer::connect("222222222");
            first.wait_for("before");
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(later.texts(), [""; 0], "sent to one who came later");
            copy_elsewhere("for both");
            first.wait_for("for both");
            later.wait_for("for both");
        },
    );
}

/// Review N1: the window of one of two sessions is closed, and opened again for the same peer.
#[test]
fn qrd_controller_a_window_opened_again_is_another_session() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_a_window_opened_again_is_another_session",
        || {
            let mut x = XServer::start();
            let mut other = Peer::connect("111111111");
            let first = Peer::connect("222222222");
            std::thread::sleep(Duration::from_secs(1));
            hide_display();
            x.stop();
            std::thread::sleep(Duration::from_millis(300));
            let _x = XServer::start();
            hide_display();
            first.close_window();
            copy_elsewhere("before");
            let mut again = Peer::connect("222222222");
            use_own_display();
            wait();
            assert_eq!(again.texts(), [""; 0], "sent what was copied before");
            assert_eq!(other.texts(), ["before"]);
            copy_elsewhere("for both");
            again.wait_for("for both");
            other.wait_for("for both");
        },
    );
}

/// Review N1: a session is there when it is logged in, and not when it asks for the password.
#[test]
fn qrd_controller_a_session_begins_with_the_login() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_a_session_begins_with_the_login",
        || {
            let mut x = XServer::start();
            let mut other = Peer::connect("111111111");
            let mut asked = Peer::open("222222222");
            std::thread::sleep(Duration::from_secs(1));
            hide_display();
            x.stop();
            std::thread::sleep(Duration::from_millis(300));
            let _x = XServer::start();
            hide_display();
            copy_elsewhere("before");
            asked.log_in();
            use_own_display();
            wait();
            assert_eq!(asked.texts(), [""; 0], "sent what was copied before");
            assert_eq!(other.texts(), ["before"]);
        },
    );
}

/// Review N2: what is copied while a session may not have the clipboard is never for it.
#[test]
fn qrd_controller_never_sends_what_was_copied_while_off() {
    alone(
        "client::qrd_clipboard_tests::qrd_controller_never_sends_what_was_copied_while_off",
        || {
            let mut x = XServer::start();
            let mut other = Peer::connect("111111111");
            let ids = ["222222222", "333333333", "444444444"];
            let mut peers = ids.map(Peer::connect);
            std::thread::sleep(Duration::from_secs(1));
            hide_display();
            x.stop();
            std::thread::sleep(Duration::from_millis(300));
            let _x = XServer::start();
            hide_display();
            peers[0].allow(false);
            peers[1].view_only(true);
            peers[2].switch();
            copy_elsewhere("secret");
            peers[0].allow(true);
            peers[1].view_only(false);
            peers[2].switch();
            use_own_display();
            wait();
            let got = peers.each_mut().map(|p| p.texts());
            assert_eq!(got, [vec![], vec![], vec![""; 0]], "sent a secret");
            assert_eq!(other.texts(), ["secret"]);
            copy_elsewhere("for all");
            for p in &mut peers {
                p.wait_for("for all");
            }

            // Off and on while a text is still being read.
            own_elsewhere(1, "late secret", Answers::Late(Duration::from_secs(2)));
            std::thread::sleep(Duration::from_millis(500));
            peers[0].allow(false);
            peers[0].allow(true);
            peers[1].wait_for("late secret");
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(peers[0].texts(), [""; 0], "sent a secret after all");
        },
    );
}
