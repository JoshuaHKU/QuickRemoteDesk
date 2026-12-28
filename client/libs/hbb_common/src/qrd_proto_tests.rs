//! Doc 63 §6, doc 70 §1, doc 71 §6.5: the fields added ahead of their features do not change how older versions and
//! this one understand each other. "Older" is this message.proto with the new fields taken out.
//! `PunchHole` is covered in qrd_web_ticket.rs.

use crate::message_proto::*;
use protobuf::{
    reflect::{FileDescriptor, MessageDescriptor},
    Message as _, MessageDyn,
};

/// Message, field, number: also a guard against renumbering.
const NEW: [(&str, &str, i32); 15] = [
    ("LoginRequest", "qrd_web_sig", 1007),
    ("LoginRequest", "qrd_power", 1008),
    ("Misc", "qrd_held", 1010),
    ("Misc", "qrd_power_result", 1011),
    ("Misc", "qrd_ui_query", 1012),
    ("Misc", "qrd_ui_tree", 1013),
    ("Misc", "qrd_os_password", 1014),
    ("Misc", "qrd_os_password_result", 1015),
    ("LoginRequest", "qrd_web_files", 1020),
    ("Misc", "qrd_web_file", 1020),
    ("Misc", "qrd_web_lock", 1021),
    ("Hash", "qrd_caps", 1002),
    ("FileTransfer", "qrd_downloads", 3),
    ("FileDirectory", "qrd_downloads", 4),
    ("FileDirectory", "qrd_error", 5),
];

fn older(message: &str) -> MessageDescriptor {
    let mut file = file_descriptor().proto().clone();
    for (m, name, number) in NEW {
        let m = file.message_type.iter_mut().find(|x| x.name() == m);
        let fields = &mut m.unwrap().field;
        let i = fields.iter().position(|f| f.name() == name).unwrap();
        assert_eq!(fields.remove(i).number(), number, "{name}");
        assert!(fields.iter().all(|f| f.number() != number), "{}", name);
    }
    FileDescriptor::new_dynamic(file, &[])
        .unwrap()
        .message_by_package_relative_name(message)
        .unwrap()
}

fn read_by_older(bytes: &[u8]) -> Box<dyn MessageDyn> {
    older("Message").parse_from_bytes(bytes).unwrap()
}

/// What the older version makes of `bytes`, as text: the numbers it does not know in the
/// `inner` message (`login_request` or `misc`), and everything it does know.
fn understood(bytes: &[u8], inner: &str) -> (Vec<u32>, String) {
    let mut m = read_by_older(bytes);
    let field = m.descriptor_dyn().field_by_name(inner).unwrap();
    let unknown = field.mut_message(&mut *m).mut_unknown_fields_dyn();
    let mut numbers: Vec<u32> = unknown.iter().map(|(n, _)| n).collect();
    numbers.sort_unstable();
    unknown.clear();
    (numbers, protobuf::text_format::print_to_string_pretty(&*m))
}

fn login() -> LoginRequest {
    LoginRequest {
        my_id: "111111111".into(),
        password: vec![1, 2, 3].into(),
        version: "1.0.0".into(),
        qrd_caps: 1,
        ..Default::default()
    }
}

fn message(set: impl FnOnce(&mut Message)) -> Message {
    let mut m = Message::new();
    set(&mut m);
    m
}

#[test]
fn messages_without_the_new_fields_are_unchanged() {
    let mut misc = Misc::new();
    misc.set_qrd_show_cm(true);
    for m in [
        message(|m| m.set_login_request(login())),
        message(|m| m.set_misc(misc)),
    ] {
        let bytes = m.write_to_bytes().unwrap();
        let old = read_by_older(&bytes);
        // The older version writes the same bytes, and we read them back as before.
        assert_eq!(old.write_to_bytes_dyn().unwrap(), bytes);
        assert_eq!(Message::parse_from_bytes(&bytes).unwrap(), m);
    }
    let lr = LoginRequest::parse_from_bytes(&login().write_to_bytes().unwrap()).unwrap();
    assert!(lr.qrd_web_sig.is_empty() && lr.union.is_none());
}

#[test]
fn older_versions_ignore_the_new_login_fields() {
    let plain = message(|m| m.set_login_request(login()));
    let (none, want) = understood(&plain.write_to_bytes().unwrap(), "login_request");
    assert!(none.is_empty() && want.contains("111111111"));

    let mut lr = login();
    lr.qrd_web_sig = vec![5; 64].into();
    // Exactly why the controller has to check the version before it asks for a restart:
    // to an older version this is an ordinary login.
    lr.set_qrd_power(QrdPower {
        action: qrd_power::Action::Restart.into(),
        request_id: vec![6; 16].into(),
        ..Default::default()
    });
    let m = message(|m| m.set_login_request(lr));
    let bytes = m.write_to_bytes().unwrap();
    assert_eq!(Message::parse_from_bytes(&bytes).unwrap(), m);
    let (unknown, text) = understood(&bytes, "login_request");
    assert_eq!(unknown, [1007, 1008]);
    assert_eq!(text, want);
}

#[test]
fn older_versions_see_the_new_misc_messages_as_empty() {
    let mut key = KeyEvent::new();
    key.set_control_key(ControlKey::Shift);
    let sets: [Box<dyn FnOnce(&mut Misc)>; 8] = [
        Box::new(|m| {
            m.set_qrd_held(QrdHeld {
                keys: vec![key],
                buttons: 1,
                ..Default::default()
            })
        }),
        Box::new(|m| {
            m.set_qrd_power_result(QrdPowerResult {
                status: qrd_power_result::Status::Accepted.into(),
                countdown_secs: 10,
                disk_encrypted: option_message::BoolOption::Yes.into(),
                ..Default::default()
            })
        }),
        Box::new(|m| {
            m.set_qrd_ui_query(QrdUiQuery {
                id: 1,
                ..Default::default()
            })
        }),
        Box::new(|m| {
            m.set_qrd_ui_tree(QrdUiTree {
                id: 1,
                elements: vec![QrdUiElement {
                    role: "button".into(),
                    x: -5,
                    ..Default::default()
                }],
                ..Default::default()
            })
        }),
        Box::new(|m| {
            m.set_qrd_os_password(QrdOsPassword {
                password: "not-a-real-password".into(),
                by_hand: true,
                anyway: true,
                ..Default::default()
            })
        }),
        Box::new(|m| {
            m.set_qrd_os_password_result(QrdOsPasswordResult {
                result: qrd_os_password_result::Result::BUSY.into(),
                ..Default::default()
            })
        }),
        Box::new(|m| {
            let mut file = QrdWebFile::new();
            file.set_ask(true);
            m.set_qrd_web_file(file);
        }),
        Box::new(|m| {
            m.set_qrd_web_lock(QrdWebLock {
                state: qrd_web_lock::State::LOCKED.into(),
                ..Default::default()
            })
        }),
    ];
    let empty = message(|m| m.set_misc(Misc::new()));
    let (_, want) = understood(&empty.write_to_bytes().unwrap(), "misc");
    for (number, set) in (1010..1016).chain(1020..).zip(sets) {
        let mut misc = Misc::new();
        set(&mut misc);
        let m = message(|m| m.set_misc(misc));
        let bytes = m.write_to_bytes().unwrap();
        assert_eq!(Message::parse_from_bytes(&bytes).unwrap(), m);
        assert_eq!(understood(&bytes, "misc"), (vec![number], want.clone()));
    }
}

/// Doc 71 §6.13: an older host takes the file connection of a browser for an ordinary login, so
/// the page must hang up when it is sent a screen.
#[test]
fn older_versions_see_a_file_connection_as_a_plain_login() {
    let mut lr = login();
    lr.set_qrd_web_files(QrdWebFiles {
        token: vec![7; 32].into(),
        ..Default::default()
    });
    let bytes = message(|m| m.set_login_request(lr))
        .write_to_bytes()
        .unwrap();
    let plain = message(|m| m.set_login_request(login()));
    let (_, want) = understood(&plain.write_to_bytes().unwrap(), "login_request");
    assert_eq!(understood(&bytes, "login_request"), (vec![1020], want));
}

/// Doc 72 §7.4: an older controller ignores the bit, an older host does not send it.
#[test]
fn an_older_version_reads_the_challenge_without_the_new_bit() {
    let hash = Hash {
        salt: "s".into(),
        challenge: "c".into(),
        qrd_caps: 1,
        ..Default::default()
    };
    let (unknown, text) = understood(
        &message(|m| m.set_hash(hash.clone()))
            .write_to_bytes()
            .unwrap(),
        "hash",
    );
    assert_eq!(unknown, [1002]);
    let old = Hash {
        qrd_caps: 0,
        ..hash
    };
    let bytes = message(|m| m.set_hash(old)).write_to_bytes().unwrap();
    assert_eq!(understood(&bytes, "hash"), (vec![], text));
    assert_eq!(
        Message::parse_from_bytes(&bytes).unwrap().hash().qrd_caps,
        0
    );
}

/// Doc 72 §0: the fields added to the two power messages keep their numbers.
#[test]
fn numbers_of_the_power_messages() {
    let numbers = |name: &str| -> Vec<(String, i32)> {
        let file = file_descriptor().proto();
        let m = file.message_type.iter().find(|x| x.name() == name);
        m.unwrap()
            .field
            .iter()
            .map(|f| (f.name().to_owned(), f.number()))
            .collect()
    };
    let has = |m: &str, f: &str, n: i32| numbers(m).contains(&(f.to_owned(), n));
    for (f, n) in [
        ("action", 1),
        ("request_id", 2),
        ("time", 3),
        ("sig", 4),
        ("auth_restart", 5),
        ("force", 6),
        ("expect_boot_id", 7),
    ] {
        assert!(has("QrdPower", f, n), "{f}");
    }
    for (f, n) in [
        ("boot_id", 8),
        ("sig", 9),
        ("local_idle_secs", 10),
        ("logged_in", 11),
        ("safe_restart", 12),
        ("uptime_secs", 13),
    ] {
        assert!(has("QrdPowerResult", f, n), "{f}");
    }
}

/// Doc 89e T6: an older host sees an empty `dir`, for which it lists the home directory. An older
/// controller never asks, and would see a folder without entries.
#[test]
fn qrd_downloads_is_an_empty_dir_for_an_older_host() {
    let new = FileTransfer {
        show_hidden: true,
        qrd_downloads: true,
        ..Default::default()
    };
    let got = older("FileTransfer")
        .parse_from_bytes(&new.write_to_bytes().unwrap())
        .unwrap();
    assert_eq!(
        protobuf::text_format::print_to_string(&*got).trim(),
        "show_hidden: true 3: 1"
    );
    let old = FileDirectory::parse_from_bytes(&[0x12, 2, b'/', b'x']).unwrap();
    assert_eq!(
        (&*old.path, old.qrd_downloads, &*old.qrd_error),
        ("/x", false, "")
    );
}
