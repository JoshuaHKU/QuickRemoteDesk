//! The server's key when programs start at the same time in an empty directory, as on a first
//! installation, and when it cannot be read.
//!
//! 首次安装时几个程序在空目录里同时启动，以及密钥读不出时的情况。
#![cfg(unix)]

mod ports;

use hbb_common::sodiumoxide::crypto::sign;
use std::{
    path::Path,
    process::{Child, Command, ExitStatus},
    time::{Duration, Instant},
};

/// For a busy machine.
const LONG: Duration = Duration::from_secs(60);
const SERVER: &str = env!("CARGO_BIN_EXE_QRDeskServer");
const RELAY: &str = env!("CARGO_BIN_EXE_QRDeskRelay");

struct Program {
    child: Child,
    log: std::path::PathBuf,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Program {
    fn start(program: &str, dir: &Path, logs: &Path, port: u16) -> Self {
        let log = logs.join(port.to_string());
        let out = std::fs::File::create(&log).unwrap();
        let child = Command::new(program)
            .current_dir(dir)
            .args(["-p", &port.to_string(), "-b", "127.0.0.1", "-k", "_"])
            .env("API_BIND", "127.0.0.1")
            .env("QRD_TLS_DIR", logs.join("tls"))
            .env("QRD_BACKUP_DIR", logs.join("backup"))
            .env("QRD_SECRET_KEY", logs.join("secret.key"))
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        Self { child, log }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// The public key it says it uses.
    fn key(&mut self) -> String {
        let t0 = Instant::now();
        loop {
            let log = self.log();
            let line = log.split_inclusive('\n').find(|l| l.contains(" Key: "));
            if let Some(l) = line.filter(|l| l.ends_with('\n')) {
                return l.split(" Key: ").nth(1).unwrap().trim().to_owned();
            }
            assert!(self.child.try_wait().unwrap().is_none(), "ended: {log}");
            assert!(t0.elapsed() < LONG, "no key: {log}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn end(&mut self) -> ExitStatus {
        let t0 = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s;
            }
            assert!(t0.elapsed() < LONG, "still runs: {}", self.log());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The public key, after checking that the two files are a pair.
fn pair(dir: &Path) -> String {
    let sk = std::fs::read_to_string(dir.join("id_ed25519")).unwrap();
    let sk = sign::SecretKey::from_slice(&base64::decode(sk).unwrap()).unwrap();
    let pk = std::fs::read_to_string(dir.join("id_ed25519.pub")).unwrap();
    assert_eq!(pk, base64::encode(sk.public_key()));
    pk
}

fn connects(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// A first installation, however the two are started: the server makes the key, and also its
/// database, which it does not if it finds a key that is not its own.
#[test]
fn the_relay_leaves_the_key_to_the_server() {
    let ports = ports::take();
    let (server_port, relay_port) = (ports.base + 2, ports.base + 3);
    for relay_first in [true, false, true, false] {
        let (dir, logs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let start = |program, port| Program::start(program, dir.path(), logs.path(), port);
        let mut relay = start(RELAY, relay_port);
        if relay_first {
            std::thread::sleep(Duration::from_secs(1));
            // The log is written once a second.
            let t0 = Instant::now();
            while !relay.log().contains("waiting up to 10 s") {
                assert!(t0.elapsed() < Duration::from_secs(5), "{}", relay.log());
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(!connects(relay_port) && !dir.path().join("id_ed25519").exists());
        }
        let mut server = start(SERVER, server_port);
        let key = server.key();
        assert_eq!(relay.key(), key);
        assert_eq!(pair(dir.path()), key);
        assert!(!relay.log().contains("making it here"), "{}", relay.log());
        for (p, port) in [(&mut server, server_port), (&mut relay, relay_port)] {
            let t0 = Instant::now();
            while !connects(port) {
                assert!(p.child.try_wait().unwrap().is_none(), "ended: {}", p.log());
                assert!(t0.elapsed() < LONG, "does not listen: {}", p.log());
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        assert!(dir.path().join("db_v2.sqlite3").exists());
        // A second start does not wait.
        drop(relay);
        let mut relay = start(RELAY, relay_port);
        assert_eq!(relay.key(), key);
        assert!(!relay.log().contains("waiting"), "{}", relay.log());
    }
}

/// One server and five relays, many times.
#[test]
fn programs_that_start_together_have_one_key() {
    let ports = ports::take();
    for round in 0..15 {
        let (dir, logs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let start = |program, n| Program::start(program, dir.path(), logs.path(), ports.base + n);
        let mut all = vec![start(SERVER, 2)];
        // Whether a port is free does not matter: the key is read before.
        all.extend([3, 5, 7, 8, 4].map(|n| start(RELAY, n)));
        let keys: Vec<_> = all.iter_mut().map(Program::key).collect();
        let pk = pair(dir.path());
        assert!(
            keys.iter().all(|k| *k == pk),
            "round {round}: {pk} {keys:?}"
        );
    }
}

/// Without a server a relay makes its key after 10 s, and does not listen before. Here five in
/// each of several directories do so at the same moment.
#[test]
fn relays_alone_make_one_key_in_the_end() {
    let ports = ports::take();
    let dirs: Vec<_> = (0..8)
        .map(|_| (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()))
        .collect();
    let t0 = Instant::now();
    let mut all: Vec<Vec<Program>> = dirs
        .iter()
        .map(|(d, logs)| {
            [3, 5, 7, 8, 4]
                .map(|n| Program::start(RELAY, d.path(), logs.path(), ports.base + n))
                .into()
        })
        .collect();
    while t0.elapsed() < Duration::from_secs(9) {
        assert!(!connects(ports.base + 3));
        assert!(dirs
            .iter()
            .all(|(d, _)| !d.path().join("id_ed25519").exists()));
        std::thread::sleep(Duration::from_millis(500));
    }
    for ((dir, _), relays) in dirs.iter().zip(&mut all) {
        let keys: Vec<_> = relays.iter_mut().map(Program::key).collect();
        let pk = pair(dir.path());
        assert!(keys.iter().all(|k| *k == pk), "{pk} {keys:?}");
    }
    assert!(connects(ports.base + 3));
}

/// A key but no database: the rule stands, and the server says what to do.
#[test]
fn a_lost_database_is_not_replaced() {
    let ports = ports::take();
    let (dir, logs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let start = || Program::start(SERVER, dir.path(), logs.path(), ports.base + 2);
    start().key();
    for f in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(dir.path().join(format!("db_v2.sqlite3{f}")));
    }
    let mut p = start();
    assert!(!p.end().success());
    for part in [
        "there is no database",
        "restore a backup",
        "--init or QRD_DB_INIT=Y",
    ] {
        assert!(p.log().contains(part), "{part}: {}", p.log());
    }
    assert!(!dir.path().join("db_v2.sqlite3").exists());
}

#[test]
fn without_a_usable_key_neither_runs() {
    let ports = ports::take();
    let public = "A public key that must stay";
    // The private key, and what is said.
    let cases: [(Option<&str>, &str); 3] = [
        (None, "no private key"),
        (Some("not a key"), "malformed private key"),
        (Some(""), "malformed private key"),
    ];
    for (private, says) in cases {
        for (program, port) in [(SERVER, 2), (RELAY, 3)] {
            let (dir, logs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let file = |n: &str| dir.path().join(n);
            std::fs::write(file("id_ed25519.pub"), public).unwrap();
            if let Some(b) = private {
                std::fs::write(file("id_ed25519"), b).unwrap();
            }
            let mut p = Program::start(program, dir.path(), logs.path(), ports.base + port);
            assert_eq!(p.end().code(), Some(1), "{}", p.log());
            assert!(p.log().contains(says), "{}", p.log());
            assert_eq!(
                std::fs::read_to_string(file("id_ed25519.pub")).unwrap(),
                public
            );
            let now = std::fs::read_to_string(file("id_ed25519")).ok();
            assert_eq!(now.as_deref(), private);
        }
    }
}

/// Permissions do not stop root.
#[test]
fn a_key_that_may_not_be_read_or_made_ends_both() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { hbb_common::libc::geteuid() } == 0 {
        return;
    }
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let ports = ports::take();
    for (program, port) in [(SERVER, 2), (RELAY, 3)] {
        for unreadable in [true, false] {
            let (dir, logs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let file = |n: &str| dir.path().join(n);
            if unreadable {
                std::fs::write(file("id_ed25519"), "private").unwrap();
                std::fs::write(file("id_ed25519.pub"), "public").unwrap();
                mode(&file("id_ed25519"), 0);
            } else {
                mode(dir.path(), 0o500);
            }
            let mut p = Program::start(program, dir.path(), logs.path(), ports.base + port);
            let code = p.end().code();
            mode(dir.path(), 0o700);
            assert_eq!(code, Some(1), "{}", p.log());
            if unreadable {
                mode(&file("id_ed25519"), 0o600);
                assert_eq!(std::fs::read(file("id_ed25519")).unwrap(), b"private");
                assert_eq!(std::fs::read(file("id_ed25519.pub")).unwrap(), b"public");
            } else {
                assert!(!file("id_ed25519").exists() && !file("id_ed25519.pub").exists());
            }
        }
    }
}
