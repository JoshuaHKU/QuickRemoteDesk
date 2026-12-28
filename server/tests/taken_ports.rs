//! Ports that another program has when the server or the relay starts: everything else is
//! served, and they are opened once they are free, without a restart.
//!
//! 启动时端口被别的程序占用：其余照常工作，端口空出来后自动打开，不用重启。
#![cfg(unix)]

mod ports;

use hbb_common::{
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message::Union, RendezvousMessage},
};
use std::{
    net::{TcpListener, TcpStream, UdpSocket},
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

/// For a busy machine; the ports are tried every 5 s.
const LONG: Duration = Duration::from_secs(60);

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(program: &str, dir: &Path, port: u16) -> Killed {
    let log = std::fs::File::create(dir.join("log")).unwrap();
    let child = Command::new(program)
        .current_dir(dir)
        .args(["-p", &port.to_string(), "-b", "127.0.0.1"])
        .env("API_BIND", "127.0.0.1")
        .env("QRD_PLAIN_API", "full")
        .env("QRD_TLS_DIR", dir.join("tls"))
        .env("QRD_BACKUP_DIR", dir.join("backup"))
        .env("QRD_SECRET_KEY", dir.join("secret.key"))
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    Killed(child)
}

struct Log<'a>(&'a Path);

impl Log<'_> {
    fn all(&self) -> String {
        std::fs::read_to_string(self.0.join("log")).unwrap()
    }

    fn count(&self, what: &str) -> usize {
        self.all().matches(what).count()
    }

    #[track_caller]
    fn until(&self, what: &str, mut f: impl FnMut() -> bool) {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < LONG, "waited for {what}: {}", self.all());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn connects(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// Whether the UDP port tells the kind of NAT, as both do.
fn answers(port: u16) -> bool {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut m = RendezvousMessage::new();
    m.set_test_nat_request(Default::default());
    s.send_to(&m.write_to_bytes().unwrap(), ("127.0.0.1", port))
        .unwrap();
    let mut b = [0; 1500];
    let Ok(n) = s.recv(&mut b) else { return false };
    let m = RendezvousMessage::parse_from_bytes(&b[..n]).unwrap();
    matches!(m.union, Some(Union::TestNatResponse(_)))
}

fn health(port: u16) -> String {
    use std::io::{Read, Write};
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /api/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut b = String::new();
    s.read_to_string(&mut b).unwrap();
    b.split(' ').nth(1).unwrap_or_default().to_owned()
}

#[test]
fn the_server_opens_its_ports_once_they_are_free() {
    let dir = tempfile::tempdir().unwrap();
    let ports = ports::take();
    let port = ports.base + 2;
    let tcp = |p| TcpListener::bind(("127.0.0.1", p)).unwrap();
    let udp = |p| UdpSocket::bind(("127.0.0.1", p)).unwrap();
    let (plain, https) = (tcp(port - 2), tcp(port + 4));
    let (nat, main) = (udp(port - 1), udp(port));
    let mut server = start(env!("CARGO_BIN_EXE_QRDeskServer"), dir.path(), port);
    let log = Log(dir.path());
    let failed = "cannot be opened, trying again";
    log.until("four ports in use", || log.count(failed) == 4);
    // Signalling over TCP and WebSocket, and the port for NAT tests.
    for p in [port, port + 2, port - 1] {
        log.until("the other ports", || connects(p));
    }
    // Tried again meanwhile, and not a word of it.
    std::thread::sleep(Duration::from_secs(11));
    assert_eq!(log.count(failed), 4, "{}", log.all());

    // One at a time: none waits for another.
    drop(plain);
    log.until("the HTTP API", || connects(port - 2));
    log.until("its line", || {
        log.count(&format!("API server listening on 127.0.0.1:{}\n", port - 2)) == 1
    });
    // Nobody registers over UDP yet.
    assert_eq!(health(port - 2), "503");
    drop(main);
    log.until("the main UDP port", || answers(port));
    assert_eq!(health(port - 2), "200");
    drop(nat);
    log.until("the UDP port for NAT tests", || answers(port - 1));
    assert_eq!(log.count("is open now, after"), 3, "{}", log.all());
    // The check that ends the process when signalling does not answer had nothing to say.
    assert!(server.0.try_wait().unwrap().is_none(), "{}", log.all());

    // Stopped while it waits for the last one.
    let t0 = Instant::now();
    let pid = server.0.id().to_string();
    assert!(Command::new("kill").arg(pid).status().unwrap().success());
    log.until("the end", || server.0.try_wait().unwrap().is_some());
    assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
    assert_eq!(log.count(failed), 4, "{}", log.all());
    drop(https);
}

/// A second server in the same directory ends at once and touches nothing. `--version` still
/// works there.
#[test]
fn a_second_server_ends_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let ports = ports::take();
    let program = env!("CARGO_BIN_EXE_QRDeskServer");
    let mut first = start(program, dir.path(), ports.base + 2);
    let log = Log(dir.path());
    log.until("the first", || connects(ports.base + 4));
    let other = |args: &[&str]| {
        Command::new(program)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let out = other(&["-p", &(ports.base + 2).to_string()]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("already runs in this directory"), "{said}");
    assert!(other(&["--version"]).status.success());
    // However the first one ends, the next may start.
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    let _next = start(program, dir.path(), ports.base + 2);
    log.until("the next", || connects(ports.base + 4));
}

/// A pipe in the place of the lock file: the server runs all the same and says so.
#[cfg(unix)]
#[test]
fn a_pipe_for_a_lock_file_does_not_stop_it() {
    let dir = tempfile::tempdir().unwrap();
    let ports = ports::take();
    let made = Command::new("mkfifo")
        .arg(dir.path().join("QRDeskServer.lock"))
        .status();
    assert!(made.unwrap().success());
    let _server = start(
        env!("CARGO_BIN_EXE_QRDeskServer"),
        dir.path(),
        ports.base + 2,
    );
    let log = Log(dir.path());
    log.until("the server", || connects(ports.base + 4));
    assert_eq!(log.count("No protection against a second server"), 1);
}

#[test]
fn the_relay_opens_its_udp_port_once_it_is_free() {
    let dir = tempfile::tempdir().unwrap();
    let ports = ports::take();
    let port = ports.base;
    let taken = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let mut relay = start(env!("CARGO_BIN_EXE_QRDeskRelay"), dir.path(), port);
    let log = Log(dir.path());
    let failed = "cannot be opened, trying again";
    log.until("the port in use", || log.count(failed) == 1);
    log.until("TCP meanwhile", || connects(port));
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(log.count(failed), 1, "{}", log.all());
    drop(taken);
    let open = || log.count("Listening on udp") == 1 && log.count("is open now, after") == 1;
    log.until("the UDP port", open);
    assert!(UdpSocket::bind(("127.0.0.1", port)).is_err());
    assert!(relay.0.try_wait().unwrap().is_none());
}
