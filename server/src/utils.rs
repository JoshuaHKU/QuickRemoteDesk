//! QRDesk-utils: the administrator's command line on the server (keys, accounts,
//! devices, tokens, releases, backups, checks). It works on the same database
//! as the running service, and when started with sudo it switches to the
//! service account, so files it creates stay readable to the service.
//!
//! QRDesk-utils：服务器上的管理命令行（密钥、账号、设备、令牌、发布、备份、检查）。
//! 与运行中的服务共用同一个数据库；用 sudo 启动时会切换到服务账号，
//! 免得新建的文件属于 root、服务读不了。

#![deny(unsafe_op_in_unsafe_fn)]

use dns_lookup::{lookup_addr, lookup_host};
// The tokio::main macro expands to `tokio::...` paths, so the name has to be in
// scope here even though hbb_common owns the dependency.
use hbb_common::tokio;
use hbb_common::{bail, ResultType};
use sodiumoxide::crypto::sign;
use std::{
    env,
    net::{IpAddr, TcpStream},
    process, str,
};

/// Prints the command overview (also shown for an unknown command).
fn print_help() {
    println!(
        "Usage:
    QRDesk-utils [command]\n
Available Commands:
    genkeypair                                   Generate a new keypair
    validatekeypair [public key] [secret key]    Validate an existing keypair
    doctor <server-address> [--port P]           Check a server's ports from here (see below)

  Accounts:
    user list                                    List accounts
    user add [name] [password]                   Create an account (prompts for the password
                                                 when omitted -- preferred, keeps it out of
                                                 shell history; at least 10 characters)
    user passwd [name] [password]                Reset an account's password (prompts likewise)
    user disable [name]                          Disable an account (signs it out everywhere)
    user enable [name]                           Enable an account
    user delete [name]                           Delete an account, its sign-ins and bindings
    user totp bind|status|reset [name]           Two-step verification of browser control and
                                                 the web console: issue a bind code (24 hours,
                                                 once), show the state, or turn it off (lost
                                                 phone and codes). The web console does it too
    user admin [name] on|off                     Grant / revoke admin (one enabled admin stays)
    user devices [name]                          List the devices bound to an account
    user bind [name] [device-id]                 Bind a device to an account
    user unbind [device-id]                      Remove a device's account binding

  Backups:
    backup [--out DIR] [--keep N] [--recipients FILE] [--tls DIR]
                                                 Encrypted backup of the database, keys, TLS
                                                 files and release manifests (age; the key
                                                 to decrypt is not on this server). Defaults:
                                                 /home/QRDServer/backup, 14 kept, recipients
                                                 <data>/backup-recipients.txt, TLS dir of
                                                 $QRD_TLS_CERT or <data>/../tls

  Sign-ins:
    token list [name]                            Sign-ins (8-char id, user, device, kind, dates)
    token revoke <id-prefix|--user name|--device id>
                                                 Sign out one login, an account or a device

  Records and devices:
    audit list [--device ID] [--kind conn|file|alarm] [--limit N]
                                                 Show access records (newest first)
    audit purge --days N                         Delete records older than N days
    peer nics [device-id] [mac,mac,...]          Register MACs by hand for remote wake
    peer proof-reset                             After restoring an older database: let every
                                                 device register again once (doc 72)

  Releases:
    release add <manifest.json> <manifest.sig> <file> [--pubkey B64]
                                                 Publish a signed QRDesk build (key: --pubkey,
                                                 env QRD_RELEASE_PUBKEY, or ./release.pub)
    release list                                 Published builds
    release withdraw|promote <platform> <build>  Stop handing out / move test -> stable
                                                 (test manifests with issued_at: use reissue)
    release reissue <manifest.json> <manifest.sig> [--pubkey B64]
                                                 Replace a build's manifest by a newly signed
                                                 one (promote test to stable; renew issued_at)
    release target <device-id> <stable|test>     Which channel a device follows
    release status                               Build and last update result per device

  DDNS (configure on the console's DDNS page; these view, test and repair):
    ddns list                                    Configurations and their last result
    ddns show <name>                             One configuration and its state (no secret)
    ddns ifaces                                  Interfaces, IPv6 labels, what auto picks
    ddns secret <name>                           Set the provider secret (prompted)
    ddns test <name>                             Sign in and read the records (writes nothing)
    ddns update-now <name>                       Compare with DNS at once
    ddns enable|disable|rm <name>

  Relays (the list clients are given; also on the console's relay page):
    relay list                                   Table relays and their last check
    relay add <name> <host:port>                 Add (enabled)
    relay addr <name> <host:port>                Change the address
    relay enable|disable|rm <name>
    relay test <name|host:port>                  TCP and KCP (UDP) check from this host
                                                 (-r relays in the service file are listed by
                                                 the console only)

  Primary / backup mirror (QRD_ROLE, QRD_CLUSTER_PEER in the service file):
    cluster status                               Role, peer, last pull, log size
    cluster resync                               Backup: take a full snapshot from the
                                                 primary at the next pull. Primary: skip
                                                 the backup's older changes
    idsrv list                                   Backup ID servers handed to clients (S6b)
    idsrv add <name> <host:port> [https://api]   Add (enabled; API default: port + 4)
    idsrv edit <name> <host:port> [https://api]
    idsrv enable|disable|rm <name>
                                                 On a backup server (QRD_ROLE=backup) account,
                                                 release, relay and idsrv changes are refused:
                                                 make them on the primary

  Console whitelist (LAN addresses / ranges; loopback is always allowed):
    admin-allow list
    admin-allow add <address|range> [note]
    admin-allow rm <address|range>

  Diagnostics:
    doctor [--host H] [--ca CA.pem] [--cert P] [--key P]
                                                 Local checks: file ownership, default admin
                                                 password, outbound connections, the TLS
                                                 certificate (loads with its key, not expired,
                                                 covers domain H, chains to CA.pem) and the
                                                 key-bound certificate (H may be an IP address;
                                                 --domain is an alias of --host)
    doctor devices [--port P]                    Which scheme/Host each device uses for the API
    doctor <server-address> [--port P]           Check a server's TCP ports P-2 ... P+4 from
                                                 here (P = base port, default 21116)

  Devices in the same account reach each other without a password.
  A device normally binds itself after signing in from the client; `user bind`
  lets you do it here instead of signing in on every machine.

  The database is db_v2.sqlite3 in the data directory (/home/QRDServer/data, or
  $QRD_DATA), or $DB_URL. Commands that touch it switch to that directory and,
  when run as another user with sudo available, re-run themselves as `qrdesk`, so
  the database's -wal/-shm files never end up owned by root. After a change, the
  running server is told (SIGUSR1) to pick it up at once.

  If the database schema is older than this tool, commands refuse to run (a
  running older server would sign everyone out). Stop the service, install the
  new binaries, start it (it migrates), then retry -- or add --migrate."
    );
    process::exit(0x0001);
}

fn error_then_help(msg: &str) {
    eprintln!("ERROR: {msg}\n");
    print_help();
}

/// `genkeypair`: prints a new Ed25519 key pair in base64.
fn gen_keypair() {
    let (pk, sk) = sign::gen_keypair();
    let public_key = base64::encode(pk);
    let secret_key = base64::encode(sk);
    println!("Public Key:  {public_key}");
    println!("Secret Key:  {secret_key}");
}

/// `validatekeypair`: checks that both keys decode and that the secret key
/// belongs to the public key.
fn validate_keypair(pk: &str, sk: &str) -> ResultType<()> {
    let sk1 = base64::decode(sk);
    if sk1.is_err() {
        bail!("Invalid secret key");
    }
    let sk1 = sk1.unwrap();

    let secret_key = sign::SecretKey::from_slice(sk1.as_slice());
    if secret_key.is_none() {
        bail!("Invalid Secret key");
    }
    let secret_key = secret_key.unwrap();

    let pk1 = base64::decode(pk);
    if pk1.is_err() {
        bail!("Invalid public key");
    }
    let pk1 = pk1.unwrap();

    let public_key = sign::PublicKey::from_slice(pk1.as_slice());
    if public_key.is_none() {
        bail!("Invalid Public key");
    }
    let public_key = public_key.unwrap();

    let random_data_to_test = b"This is meh.";
    let signed_data = sign::sign(random_data_to_test, &secret_key);
    let verified_data = sign::verify(&signed_data, &public_key);
    if verified_data.is_err() {
        bail!("Key pair is INVALID");
    }
    let verified_data = verified_data.unwrap();

    if random_data_to_test != &verified_data[..] {
        bail!("Key pair is INVALID");
    }

    Ok(())
}

/// Tries a TCP connection to `address:port` and prints OK with the time, or
/// the failure.
fn doctor_tcp(address: std::net::IpAddr, port: &str, desc: &str) {
    let start = std::time::Instant::now();
    let conn = format!("{address}:{port}");
    if let Ok(_stream) = TcpStream::connect(conn.as_str()) {
        let elapsed = std::time::Instant::now().duration_since(start);
        println!(
            "TCP Port {} ({}): OK in {} ms",
            port,
            desc,
            elapsed.as_millis()
        );
    } else {
        println!("TCP Port {port} ({desc}): ERROR");
    }
}

/// Remote doctor for one address: reverse DNS (compared with the name given,
/// if any) and a TCP check of each port of base port `base`.
fn doctor_ip(server_ip_address: std::net::IpAddr, server_address: Option<&str>, base: u16) {
    println!("\nChecking IP address: {server_ip_address}");
    println!("Is IPV4: {}", server_ip_address.is_ipv4());
    println!("Is IPV6: {}", server_ip_address.is_ipv6());

    // reverse dns lookup
    // Informational only: a miss (seen on macOS) does not fail the check.
    let reverse = match lookup_addr(&server_ip_address) {
        Ok(r) => r,
        Err(e) => {
            println!("Reverse DNS lookup failed: {e}");
            String::new()
        }
    };
    if let (Some(server_address), false) = (server_address, reverse.is_empty()) {
        if reverse == server_address {
            println!("Reverse DNS lookup: '{reverse}' MATCHES server address");
        } else {
            println!(
                "Reverse DNS lookup: '{reverse}' DOESN'T MATCH server address '{server_address}'"
            );
        }
    }

    // port check TCP (UDP is hard to check)
    for (port, desc) in doctor_ports(base).unwrap_or_default() {
        doctor_tcp(server_ip_address, &port.to_string(), desc);
    }
}

/// Default base port P (the QRDeskServer port); the others are relative to it.
const DOCTOR_DEFAULT_PORT: u16 = 21116;

/// The TCP ports `doctor <server-address>` checks for base port `p`
/// (P-2 ... P+4, the layout install.sh writes into the unit files).
/// `None` when P is outside 1026..=65531.
fn doctor_ports(p: u16) -> Option<Vec<(u16, &'static str)>> {
    if !(1026..=65531).contains(&p) {
        return None;
    }
    Some(vec![
        (p - 2, "plain HTTP API, off by default"),
        (p - 1, "NAT type test"),
        (p, "QRDeskServer"),
        (p + 1, "QRDeskRelay"),
        (p + 2, "WebSocket signaling, not normally exposed"),
        (p + 3, "WebSocket relay, off by default (QRD_RELAY_WS)"),
        (p + 4, "HTTPS API and console"),
    ])
}

/// `--port P` from the arguments, or the default; exits on a bad value.
fn doctor_base_port(args: &[String]) -> u16 {
    let Some(i) = args.iter().position(|a| a == "--port") else {
        return DOCTOR_DEFAULT_PORT;
    };
    match args.get(i + 1).and_then(|p| p.parse::<u16>().ok()) {
        Some(p) if doctor_ports(p).is_some() => p,
        _ => {
            eprintln!("ERROR: --port needs the base port P (1026-65531)");
            process::exit(1);
        }
    }
}

/// `doctor <server-address>`: resolves a name (or takes an IP) and runs
/// [`doctor_ip`] on every address found.
fn doctor(server_address_unclean: &str, base: u16) {
    let server_address3 = server_address_unclean.trim();
    let server_address2 = server_address3.to_lowercase();
    let server_address = server_address2.as_str();
    println!("Checking server:  {server_address} (base port {base})\n");
    if let Ok(server_ipaddr) = server_address.parse::<IpAddr>() {
        // user requested an ip address
        doctor_ip(server_ipaddr, None, base);
    } else {
        // the passed string is not an ip address
        let ips: Vec<std::net::IpAddr> = match lookup_host(server_address) {
            Ok(v) => v,
            Err(e) => {
                println!("DNS lookup of {server_address} failed: {e}");
                return;
            }
        };
        println!("Found {} IP addresses: ", ips.len());

        ips.iter().for_each(|ip| println!(" - {ip}"));

        ips.iter()
            .for_each(|ip| doctor_ip(*ip, Some(server_address), base));
    }
}

// ---------------------------------------------------------------- service context

/// The service's account and data directory.
const SERVICE_USER: &str = "qrdesk";
const DEFAULT_DATA_DIR: &str = "/home/QRDServer/data";

fn data_dir() -> String {
    std::env::var("QRD_DATA").unwrap_or_else(|_| DEFAULT_DATA_DIR.to_owned())
}

/// The login name of `uid` from the password database.
#[cfg(unix)]
fn user_name_of(uid: u32) -> Option<String> {
    // SAFETY: getpwuid returns a pointer into static storage or NULL; we copy
    // the name out before any other passwd call.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        Some(
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// The uid of login `name`, if such a user exists.
#[cfg(unix)]
fn uid_of(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: as above.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            None
        } else {
            Some((*pw).pw_uid)
        }
    }
}

fn which(cmd: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(cmd))
        .find(|p| p.is_file())
}

/// Before touching the database: become `qrdesk` (via sudo, when this is
/// another user and sudo exists) and move to the data directory. A CLI run as
/// root used to leave root-owned -wal/-shm files behind, after which the
/// service could no longer write its own database.
fn enter_service_context(args: &mut Vec<String>) {
    // `release add` takes paths relative to where the admin stands; pin them
    // before the directory changes.
    if args.get(1).map(|s| s.as_str()) == Some("release")
        && matches!(
            args.get(2).map(|s| s.as_str()),
            Some("add") | Some("reissue")
        )
    {
        for a in args.iter_mut().skip(3).take(3) {
            if let Ok(p) = std::fs::canonicalize(&*a) {
                *a = p.to_string_lossy().into_owned();
            }
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no arguments and cannot fail.
        let me = user_name_of(unsafe { libc::geteuid() }).unwrap_or_default();
        if me != SERVICE_USER
            && std::env::var_os("QRD_REEXEC").is_none()
            && uid_of(SERVICE_USER).is_some()
        {
            match (which("sudo"), std::env::current_exe()) {
                (Some(sudo), Ok(exe)) => {
                    let mut cmd = std::process::Command::new(sudo);
                    cmd.args(["-u", SERVICE_USER, "--", "env", "QRD_REEXEC=1"]);
                    cmd.arg(format!("QRD_DATA={}", data_dir()));
                    for k in ["DB_URL", "QRD_RELEASE_PUBKEY", "QRD_RELEASE_DIR", "MAX_DATABASE_CONNECTIONS", "QRD_TLS_CERT"] {
                        if let Ok(v) = std::env::var(k) {
                            cmd.arg(format!("{k}={v}"));
                        }
                    }
                    cmd.arg(exe).args(&args[1..]);
                    if ALLOW_MIGRATE.load(std::sync::atomic::Ordering::Relaxed) {
                        cmd.arg("--migrate");
                    }
                    eprintln!("(running as {SERVICE_USER} via sudo)");
                    match cmd.status() {
                        Ok(st) => process::exit(st.code().unwrap_or(1)),
                        Err(e) => {
                            eprintln!("ERROR: cannot run sudo: {e}");
                            process::exit(1);
                        }
                    }
                }
                _ => eprintln!(
                    "WARNING: running as {me}, not {SERVICE_USER}; files this creates may not be writable by the service"
                ),
            }
        }
    }
    let dir = data_dir();
    let p = std::path::Path::new(&dir);
    if p.is_dir() {
        let here = std::env::current_dir()
            .ok()
            .and_then(|d| std::fs::canonicalize(d).ok());
        let there = std::fs::canonicalize(p).ok();
        if here != there {
            if let Err(e) = std::env::set_current_dir(p) {
                eprintln!("WARNING: cannot enter {dir}: {e}");
            }
        }
    }
}

/// Tell the running service to reload accounts/bindings/caches now (SIGUSR1).
/// The PID comes from the service's pidfile and is checked to really be a
/// QRDeskServer process before anything is sent.
fn notify_server() {
    #[cfg(unix)]
    {
        let Ok(raw) = std::fs::read_to_string(qrdeskserver::common::PID_FILE) else {
            return;
        };
        let Ok(pid) = raw.trim().parse::<i32>() else {
            return;
        };
        if pid <= 1 || !is_server_process(pid) {
            return;
        }
        // SAFETY: plain kill(2) on a validated PID.
        let r = unsafe { libc::kill(pid, libc::SIGUSR1) };
        if r == 0 {
            println!("(running server notified)");
        } else {
            println!(
                "(could not notify the running server; it picks the change up within a minute)"
            );
        }
    }
}

/// Whether `pid` is a QRDeskServer process (by `/proc/<pid>/comm`, else
/// `ps`), so a stale PID file never makes us signal an unrelated process.
#[cfg(unix)]
fn is_server_process(pid: i32) -> bool {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .or_else(|| {
            std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "comm="])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .unwrap_or_default();
    let comm = comm.trim();
    comm.rsplit('/').next() == Some("QRDeskServer")
}

/// A new password: prompted twice when not given (preferred), else the
/// argument with a warning. Enforces the minimum length.
fn new_password(arg: Option<&String>) -> Result<String, String> {
    let pw = match arg {
        Some(p) => {
            eprintln!(
                "WARNING: a password on the command line is kept in shell history and visible in ps; \
                 omit it to be prompted instead"
            );
            p.clone()
        }
        None => {
            let a = rpassword::prompt_password("New password: ").unwrap_or_default();
            let b = rpassword::prompt_password("Repeat password: ").unwrap_or_default();
            if a != b {
                return Err("the passwords differ".to_owned());
            }
            a
        }
    };
    qrdeskserver::account::check_new_password(&pw).map_err(|e| e.to_string())?;
    Ok(pw)
}

/// An error on stderr, exit status 1.
fn die(e: impl std::fmt::Display) -> ! {
    eprintln!("ERROR: {e}");
    process::exit(1);
}

// ---------------------------------------------------------------- command results

/// What a database command printed on success, and whether the running
/// server should be told (SIGUSR1) afterwards.
#[derive(Debug, Default, PartialEq)]
struct Done {
    lines: Vec<String>,
    notify: bool,
    /// Printed on stderr as `WARNING: ...` (the exit status stays 0).
    warnings: Vec<String>,
}

impl Done {
    fn say(line: impl Into<String>) -> Self {
        Done {
            lines: vec![line.into()],
            ..Default::default()
        }
    }

    /// One line, and the running server should be told.
    fn notify(line: impl Into<String>) -> Self {
        Done {
            lines: vec![line.into()],
            notify: true,
            ..Default::default()
        }
    }

    /// The given lines, or `empty` as the only line when there are none.
    fn lines(lines: Vec<String>, empty: &str) -> Self {
        if lines.is_empty() {
            Done::say(empty)
        } else {
            Done {
                lines,
                ..Default::default()
            }
        }
    }

    fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }
}

/// Why a database command failed: bad arguments (message, then the help) or
/// the operation itself. Both end with exit status 1 and the message on stderr.
#[derive(Debug, PartialEq)]
enum CliError {
    Usage(String),
    Fail(String),
}

type CliResult = Result<Done, CliError>;

fn fail(e: impl std::fmt::Display) -> CliError {
    CliError::Fail(e.to_string())
}

fn usage(m: &str) -> CliError {
    CliError::Usage(m.to_owned())
}

/// Print a command's outcome: lines on stdout (then notify the server), or
/// the error on stderr with exit status 1.
fn finish(r: CliResult) {
    match r {
        Ok(d) => {
            for l in &d.lines {
                println!("{l}");
            }
            for w in &d.warnings {
                eprintln!("WARNING: {w}");
            }
            if d.notify {
                notify_server();
            }
        }
        Err(CliError::Usage(m)) => error_then_help(&m),
        Err(CliError::Fail(m)) => die(m),
    }
}

// ---------------------------------------------------------------- accounts

fn db_url() -> String {
    // Same resolution the server uses, so the CLI always edits the database the
    // running service actually reads.
    std::env::var("DB_URL").unwrap_or_else(|_| "db_v2.sqlite3".to_owned())
}

/// `--migrate`: allow this CLI to upgrade the schema (never by default).
static ALLOW_MIGRATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Opens the server database for a CLI command (migrating only with
/// `--migrate`); exits with a message when it cannot.
async fn open_db() -> qrdeskserver::database::Database {
    let url = db_url();
    let allow = ALLOW_MIGRATE.load(std::sync::atomic::Ordering::Relaxed);
    match qrdeskserver::database::Database::open_cli(&url, allow).await {
        Ok(db) => db,
        Err(e)
            if e.downcast_ref::<qrdeskserver::database::NeedsMigration>()
                .is_some() =>
        {
            die(e)
        }
        Err(e) => {
            eprintln!("ERROR: cannot open {url}: {e}");
            eprintln!("Run this in the data directory, or set QRD_DATA / DB_URL.");
            process::exit(1);
        }
    }
}

/// Who and where, in notifications about something done with this tool.
const CLI: &str = "QRDesk-utils";

/// Sends `n` and says in the outcome how that went: a channel on a private
/// address works only with the service's environment, which this tool lacks.
async fn pushed(
    db: &qrdeskserver::database::Database,
    n: qrdeskserver::qrd::Notice,
    mut done: Done,
) -> Done {
    let (sent, failed) = qrdeskserver::qrd::push_now(db, n).await;
    if sent > 0 {
        done.lines
            .push(format!("(told {sent} notification channel(s))"));
    }
    if failed > 0 {
        done.warnings.push(format!(
            "{failed} notification channel(s) could not be reached"
        ));
    }
    done
}

/// Whether the account can no longer sign in with a browser before two-step verification is set
/// up for it.
async fn totp_needed(
    db: &qrdeskserver::database::Database,
    u: &qrdeskserver::database::User,
) -> Result<bool, CliError> {
    let s = qrdeskserver::totp::status(db, &u.guid).await;
    Ok(s.map_err(fail)?.must_bind)
}

/// Runs `change` and, if it took away the last admin the rules on two-step verification rest on
/// (`totp::rules_rest`), returns the line that says so.
///
/// 执行 `change`；若因此没有了维持两步验证规则的最后一位管理员（`totp::rules_rest`），返回一行说明。
async fn pausing<T>(
    db: &qrdeskserver::database::Database,
    change: impl std::future::Future<Output = Result<T, CliError>>,
) -> Result<(T, Option<String>), CliError> {
    let rest = || qrdeskserver::totp::rules_rest(db);
    let before = rest().await.map_err(fail)?;
    let done = change.await?;
    let paused = !before && rest().await.map_err(fail)?;
    Ok((
        done,
        paused.then(|| {
            "no enabled admin has two-step verification now: the requirement set on the console and \
             the rule that new admins need it first are paused, and every admin signs in with the \
             password alone, until one has it again: `user totp bind [name]`"
                .to_owned()
        }),
    ))
}

/// The account `name`, or a failure naming it.
async fn account(
    db: &qrdeskserver::database::Database,
    name: &str,
) -> Result<qrdeskserver::database::User, CliError> {
    match db.get_user_by_name(name).await {
        Ok(Some(u)) => Ok(u),
        Ok(None) => Err(fail(format!("no such account '{name}'"))),
        Err(e) => Err(fail(e)),
    }
}

/// A database error, or the refusal to leave the server without an enabled
/// admin (checked inside the change's own transaction).
fn admin_guard(e: hbb_common::anyhow::Error, name: &str, what: &str) -> CliError {
    if e.downcast_ref::<qrdeskserver::database::LastAdmin>()
        .is_some()
    {
        fail(format!(
            "'{name}' is the last enabled admin; refusing to {what} it"
        ))
    } else {
        fail(e)
    }
}

/// S6b (doc 17 §3.1): on a backup server (its recorded role is `B`) the
/// changes only the primary makes are refused here too -- accounts,
/// releases, relays and ID servers come from the primary's mirror.
async fn primary_only(db: &qrdeskserver::database::Database) -> Result<(), CliError> {
    match qrdeskserver::cluster::store::meta_get(db, "origin").await {
        Ok(Some(o)) if o == "B" => Err(fail(
            "this is the backup server (QRD_ROLE=backup); make this change on the primary server",
        )),
        _ => Ok(()),
    }
}

/// A password source: prompts in real use, a fixed value in tests.
type PasswordFn<'a> = &'a (dyn Fn(Option<&String>) -> Result<String, String> + Sync);

#[tokio::main(flavor = "current_thread")]
async fn user_command(args: &[String]) {
    sodiumoxide::init().ok();
    let db = open_db().await;
    finish(user_run(&db, args, &new_password).await);
}

/// `user ...`: list, add, passwd, enable/disable, delete, admin on/off and
/// device binding of accounts; the password source is injected so tests
/// need no prompt.
async fn user_run(
    db: &qrdeskserver::database::Database,
    args: &[String],
    password: PasswordFn<'_>,
) -> CliResult {
    use qrdeskserver::account;

    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    if matches!(
        sub.as_str(),
        "add" | "passwd" | "disable" | "enable" | "delete" | "admin"
    ) {
        primary_only(db).await?;
    }
    match sub.as_str() {
        "list" => {
            let users = db.list_users().await.map_err(fail)?;
            if users.is_empty() {
                return Ok(Done::say("(no accounts)"));
            }
            let mut out = vec![format!("{:<24} {:<8} {:<7}", "NAME", "STATUS", "ADMIN")];
            for u in users {
                out.push(format!(
                    "{:<24} {:<8} {:<7}",
                    qrdeskserver::qrd::cli_safe(&u.name),
                    if u.status == 1 { "enabled" } else { "disabled" },
                    if u.is_admin { "yes" } else { "no" }
                ));
            }
            Ok(Done::lines(out, ""))
        }
        "add" => {
            let Some(name) = args.get(3) else {
                return Err(usage("Usage: user add [name] [password]"));
            };
            if let Ok(Some(_)) = db.get_user_by_name(name).await {
                return Err(fail(format!("account '{name}' already exists")));
            }
            if account::name_too_long(name) {
                return Err(fail("that name is too long"));
            }
            let pw = password(args.get(4)).map_err(fail)?;
            let hash = account::hash_password(&pw).map_err(fail)?;
            db.insert_user(name, &hash, false).await.map_err(fail)?;
            Ok(Done::say(format!("created account '{name}'")))
        }
        "passwd" => {
            let Some(name) = args.get(3) else {
                return Err(usage("Usage: user passwd [name] [password]"));
            };
            let u = account(db, name).await?;
            let pw = password(args.get(4)).map_err(fail)?;
            let hash = account::hash_password(&pw).map_err(fail)?;
            // set_user_password also drops that user's tokens, so every
            // other signed-in device is logged out -- which is the point
            // of resetting a password you think has leaked.
            db.set_user_password(&u.guid, &hash).await.map_err(fail)?;
            account::on_password_changed(name);
            Ok(Done::notify(format!(
                "password changed for '{name}'; other sessions signed out"
            )))
        }
        "disable" | "enable" => {
            let Some(name) = args.get(3) else {
                return Err(usage("Usage: user disable|enable [name]"));
            };
            let want = if sub == "enable" { 1 } else { 0 };
            let (found, paused) = pausing(db, async {
                let r = db.set_user_status_keep_admin(name, want).await;
                r.map_err(|e| admin_guard(e, name, "disable"))
            })
            .await?;
            if !found {
                return Err(fail(format!("no such account '{name}'")));
            }
            let mut done = Done::notify(format!(
                "'{name}' is now {}",
                if want == 1 {
                    "enabled (it signs in again)"
                } else {
                    "disabled and signed out everywhere"
                }
            ));
            done.lines.extend(paused);
            Ok(done)
        }
        "delete" => {
            let Some(name) = args.get(3) else {
                return Err(usage("Usage: user delete [name]"));
            };
            let u = account(db, name).await?;
            let (n, paused) = pausing(db, async {
                let r = db.delete_user_keep_admin(&u.guid).await;
                r.map_err(|e| admin_guard(e, name, "delete"))
            })
            .await?;
            let mut done = Done::notify(format!(
                "deleted '{name}'; {n} device(s) unbound, its sign-ins revoked"
            ));
            done.lines.extend(paused);
            Ok(done)
        }
        "admin" => {
            let (Some(name), Some(flag)) = (args.get(3), args.get(4)) else {
                return Err(usage("Usage: user admin [name] on|off"));
            };
            let on = match flag.to_lowercase().as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(usage("Usage: user admin [name] on|off")),
            };
            let u = account(db, name).await?;
            let (cleared, paused) = pausing(db, async {
                let r = db.set_user_admin_keep_admin(&u.guid, on).await;
                r.map_err(|e| admin_guard(e, name, "demote"))
            })
            .await?;
            let mut done = Done::say(format!(
                "'{name}' is {} an admin",
                if on { "now" } else { "no longer" }
            ));
            if on && totp_needed(db, &u).await? {
                done.lines.push(format!(
                    "another admin has two-step verification, so '{name}' cannot sign in to the web \
                     console before it is set up: from the web console, or `user totp bind {name}`"
                ));
            }
            if cleared {
                done.lines.push(format!(
                    "its two-step verification, bind code, console and browser sessions were cleared; \
                     `user totp bind {name}` issues a new bind code"
                ));
            }
            done.lines.extend(paused);
            Ok(done)
        }
        // Doc 63 §3.7, doc 70 §7: two-step verification of the browser entrance and the console.
        // Works on a backup server too: secrets are not mirrored, so an admin binds there as well.
        "totp" => {
            use qrdeskserver::totp;
            let (Some(what), Some(name)) = (args.get(3), args.get(4)) else {
                return Err(usage("Usage: user totp bind|status|reset [name]"));
            };
            let u = account(db, name).await?;
            match what.to_lowercase().as_str() {
                "bind" => {
                    let now = qrdeskserver::common::now() as i64;
                    let code = match totp::issue_bind_code(db, &u.guid, now).await {
                        Ok(c) => c,
                        Err(totp::TotpError::AlreadyOn) => {
                            return Err(fail(format!(
                                "two-step verification is already on for '{name}'; \
                                 replace the phone on the web console, where a recovery code will \
                                 do without the old phone, or `user totp reset {name}` first"
                            )))
                        }
                        Err(e) => return Err(fail(e)),
                    };
                    let n = qrdeskserver::qrd::note_bind_code(db, &u, CLI, CLI, true).await;
                    qrdeskserver::admin::oplog_from(db, CLI, "", "totp_cli_bind", name).await;
                    let done = Done::lines(
                        vec![
                            format!("bind code for '{name}': {code}"),
                            "valid for 24 hours, once; it replaces any earlier one and is not shown again"
                                .to_owned(),
                        ],
                        "",
                    );
                    Ok(pushed(db, n, done).await)
                }
                "status" => {
                    let s = totp::status(db, &u.guid).await.map_err(fail)?;
                    let mut done = Done::say(if s.on {
                        format!(
                            "two-step verification is on for '{name}'; {} recovery code(s) left",
                            s.recovery_left
                        )
                    } else {
                        format!("two-step verification is off for '{name}'")
                    });
                    if s.on && u.is_admin {
                        done.lines
                            .push("this account needs a code for the web console too".to_owned());
                        done.lines.push(format!(
                            "make sure that the authenticator still gives codes or that an unused \
                             recovery code is at hand; with neither, `user totp reset {name}` first"
                        ));
                    } else if s.must_rebind {
                        done.lines.push(format!(
                            "its phone was reported lost: it cannot sign in to the web console or \
                             control a computer from a browser until it is set up again: \
                             with a link from the web console or `user totp bind {name}`"
                        ));
                    } else if s.must_bind && !s.elsewhere {
                        done.lines.push(format!(
                            "it cannot sign in to the web console or control a computer from a \
                             browser until it is set up: from the web console by another admin, or \
                             `user totp bind {name}`"
                        ));
                    } else if s.elsewhere {
                        done.lines.push(format!(
                            "it is on at the primary server, so the web console here refuses this \
                             account until it is set up here: `user totp bind {name}`"
                        ));
                    }
                    Ok(done)
                }
                "reset" => {
                    let reset = async { totp::reset(db, &u.guid).await.map_err(fail) };
                    let (reset, paused) = pausing(db, reset).await?;
                    if !reset {
                        let text = format!("two-step verification was not set up for '{name}'");
                        return Ok(Done::notify(text));
                    }
                    let mut done = Done::notify(format!(
                        "two-step verification reset for '{name}'; its console and browser sessions ended. \
                         `user totp bind {name}` issues a new bind code"
                    ));
                    if totp_needed(db, &u).await? {
                        done.lines.push(format!(
                            "'{name}' cannot sign in to the web console with the password alone, \
                             because another admin has two-step verification: bind it first"
                        ));
                    }
                    if let Some(line) = paused {
                        done.lines.push(line);
                        done.lines.push(
                            "another time, change a phone without a reset, which pauses nothing: \
                             sign in to the web console, with a recovery code if the old phone is \
                             gone, and choose \"New phone\" under \"My security\""
                                .to_owned(),
                        );
                    }
                    qrdeskserver::admin::oplog_from(db, CLI, "", "totp_cli_reset", name).await;
                    let n =
                        qrdeskserver::qrd::note_totp_change(db, &u, CLI, CLI, "off", true).await;
                    Ok(pushed(db, n, done).await)
                }
                _ => Err(usage("Usage: user totp bind|status|reset [name]")),
            }
        }
        // LOCAL FORK: a device normally reports its account with the heartbeat
        // after someone signs in on it. These commands let an admin bind it on
        // the server instead; same-account access without a password
        // (PunchHole.same_account) depends on this binding.
        //
        // 设备与账号的绑定平时由客户端登录后随心跳上报，
        // 但那要求每台设备都手工登录一次。这几个命令让管理员在服务端直接指派，
        // 同组免密(PunchHole.same_account)依赖的就是这个绑定关系。
        "devices" => {
            let Some(name) = args.get(3) else {
                return Err(usage("usage: user devices [name]"));
            };
            let u = account(db, name).await?;
            let peers = db.list_peers_of_user(&u.guid, 1000).await.map_err(fail)?;
            if peers.is_empty() {
                return Ok(Done::say(format!("(no devices bound to {name})")));
            }
            let mut out = vec![format!("{:<14} {:<8}", "DEVICE", "STATUS")];
            for p in peers {
                out.push(format!(
                    "{:<14} {:<8}",
                    qrdeskserver::qrd::cli_safe(&p.id),
                    if p.status.unwrap_or(1) == 0 {
                        "disabled"
                    } else {
                        "enabled"
                    }
                ));
            }
            Ok(Done::lines(out, ""))
        }
        "bind" => {
            let (Some(name), Some(id)) = (args.get(3), args.get(4)) else {
                return Err(usage("usage: user bind [name] [device-id]"));
            };
            let u = account(db, name).await?;
            // The device must have registered once, or there is no `peer` row.
            // 设备必须先在服务器注册过(连过一次)，否则 peer 表里没有这一行。
            match db.get_peer(id).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(fail(format!(
                        "device {id} has never registered with this server"
                    )))
                }
                Err(e) => return Err(fail(e)),
            }
            let changed = db.set_peer_user(id, Some(&u.guid)).await.map_err(fail)?;
            let done = Done::notify(format!("bound {id} to {name}"));
            if changed == qrdeskserver::database::Binding::Same {
                return Ok(done);
            }
            let n = qrdeskserver::qrd::note_device_bound(db, id, &u.guid, changed, Some(CLI), CLI)
                .await;
            Ok(pushed(db, n, done).await)
        }
        "unbind" => {
            let Some(id) = args.get(3) else {
                return Err(usage("usage: user unbind [device-id]"));
            };
            db.set_peer_user(id, None).await.map_err(fail)?;
            db.forget_device_owners(id).await.map_err(fail)?;
            Ok(Done::notify(format!("unbound {id}")))
        }
        _ => Err(usage("Unknown user subcommand")),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn token_command(args: &[String]) {
    let db = open_db().await;
    finish(token_run(&db, args).await);
}

/// `token ...`: lists or revokes login and device tokens.
async fn token_run(db: &qrdeskserver::database::Database, args: &[String]) -> CliResult {
    use qrdeskserver::database::TokenSelector;
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    match sub.as_str() {
        "list" => {
            let guid = match args.get(3) {
                Some(name) => Some(account(db, name).await?.guid),
                None => None,
            };
            let rows = db.list_tokens(guid.as_deref()).await.map_err(fail)?;
            if rows.is_empty() {
                return Ok(Done::say("(no sign-ins)"));
            }
            let mut out = vec![format!(
                "{:<9} {:<16} {:<14} {:<4} {:<20} {:<20}",
                "ID", "USER", "DEVICE", "KIND", "ISSUED", "EXPIRES"
            )];
            for t in rows {
                out.push(qrdeskserver::qrd::cli_safe(&format!(
                    "{:<9} {:<16} {:<14} {:<4} {:<20} {:<20}",
                    t.prefix, t.user, t.device_id, t.kind, t.created_at, t.expires_at
                )));
            }
            Ok(Done::lines(out, ""))
        }
        "revoke" => {
            let sel = match (args.get(3).map(|s| s.as_str()), args.get(4)) {
                (Some("--user"), Some(name)) => TokenSelector::User(account(db, name).await?.guid),
                (Some("--device"), Some(id)) => TokenSelector::Device(id.clone()),
                (Some(p), None) if p.len() >= 6 && p.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    TokenSelector::Prefix(p.to_lowercase())
                }
                _ => {
                    return Err(usage(
                        "Usage: token revoke <id-prefix (6+ hex)|--user name|--device id>",
                    ))
                }
            };
            match db.revoke_tokens(sel).await.map_err(fail)? {
                0 => Ok(Done::say("(nothing matched)")),
                n => Ok(Done::notify(format!("revoked {n} token(s)"))),
            }
        }
        _ => Err(usage("Unknown token subcommand")),
    }
}

// ---------------------------------------------------------------- doctor (local)

/// `doctor [local]`: self-checks of this installation for the admin: file
/// ownership, default admin password, database, TLS certificates, HTTPS API
/// and outbound connections.
#[tokio::main(flavor = "current_thread")]
async fn doctor_local(args: &[String]) {
    let flag = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    sodiumoxide::init().ok();
    let dir = data_dir();
    if std::path::Path::new(&dir).is_dir() {
        let _ = std::env::set_current_dir(&dir);
    }
    println!(
        "Data directory: {}",
        std::env::current_dir()
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    );

    // Everything the service writes must belong to it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match uid_of(SERVICE_USER) {
            None => println!("Ownership: no '{SERVICE_USER}' user on this machine (skipped)"),
            Some(uid) => {
                let db = db_url();
                let mut wanted = vec![
                    db.clone(),
                    format!("{db}-wal"),
                    format!("{db}-shm"),
                    "id_ed25519".to_owned(),
                    qrdeskserver::qrd_update::release_dir()
                        .display()
                        .to_string(),
                ];
                if let Ok(rd) = std::fs::read_dir(qrdeskserver::qrd_update::release_dir()) {
                    wanted.extend(rd.flatten().map(|e| e.path().display().to_string()));
                }
                for f in wanted {
                    match std::fs::metadata(&f) {
                        Ok(m) if m.uid() == uid => println!("  OK     {f}"),
                        Ok(m) => println!(
                            "  WRONG  {f} is owned by {} -- fix: sudo chown {SERVICE_USER}:{SERVICE_USER} {f}",
                            user_name_of(m.uid()).unwrap_or_else(|| m.uid().to_string())
                        ),
                        Err(_) => println!("  -      {f} (absent)"),
                    }
                }
            }
        }
    }

    // No default admin credential.
    match qrdeskserver::database::Database::open_cli(&db_url(), false).await {
        Ok(db) => match qrdeskserver::account::default_password_admins(&db).await {
            Ok(v) if v.is_empty() => println!("Default admin password: not in use"),
            Ok(v) => println!(
                "Default admin password: STILL SET for {v:?} -- accepted from loopback only; change it with `user passwd`"
            ),
            Err(e) => println!("Default admin password: check failed: {e}"),
        },
        Err(e) => println!("Database: {e}"),
    }
    if std::path::Path::new(qrdeskserver::account::INITIAL_ADMIN_FILE).exists() {
        println!(
            "Initial admin password file {} still present: sign in and change the password",
            qrdeskserver::account::INITIAL_ADMIN_FILE
        );
    }

    // HTTPS API.
    // Rollout check: certificate (and CA) in place before any legacy 1.8 client.
    // b51: the pair the server uses (console-managed data/tls/live first).
    let (cert_in_use, key_in_use) = qrdeskserver::listener::tls_paths();
    let cert = flag("--cert").unwrap_or_else(|| cert_in_use.display().to_string());
    let key = flag("--key").unwrap_or_else(|| key_in_use.display().to_string());
    // b47: --host takes a domain or an IP address (--domain kept as an alias).
    let host = flag("--host").or_else(|| flag("--domain"));
    let host_is_ip = host
        .as_deref()
        .map(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok()
        })
        .unwrap_or(false);
    let domain = if host_is_ip { None } else { host.clone() };
    let ca = flag("--ca");
    println!("TLS certificate:");
    if host_is_ip {
        println!(
            "  NOTE   {} is an IP address: QRDesk clients verify the key-bound certificate (below), not this one",
            host.as_deref().unwrap_or_default()
        );
    }
    let key_path = std::path::Path::new(&key);
    let checks = qrdeskserver::listener::check_cert(
        std::path::Path::new(&cert),
        // The key is root:qrdesk 0640; skip it rather than fail when unreadable here.
        std::fs::File::open(key_path).is_ok().then_some(key_path),
        domain.as_deref(),
        ca.as_deref().map(std::path::Path::new),
    );
    for (ok, line) in checks {
        println!("  {}  {line}", if ok { "OK   " } else { "WRONG" });
    }
    doctor_pinned();

    // Nothing here should talk to the upstream vendor.
    doctor_outbound();
}

/// b47 (doc 22): the key-bound certificate in the data directory.
fn doctor_pinned() {
    use hbb_common::qrd_tlspin;
    println!("Key-bound TLS certificate (for clients that connect by IP):");
    if !qrdeskserver::tls_pinned::enabled() {
        println!("  OK     off (QRD_TLS_PINNED=N): only the CA certificate is served");
        return;
    }
    let path = std::path::Path::new(qrdeskserver::tls_pinned::CERT_FILE);
    let cert = match qrdeskserver::listener::load_certs(path) {
        Ok(c) => c.into_iter().next().unwrap_or_default(),
        Err(_) => {
            println!(
                "  NOTE   {} not found here (run doctor from the data directory; the server creates it at start)",
                path.display()
            );
            return;
        }
    };
    let pk = std::fs::read_to_string("id_ed25519.pub")
        .ok()
        .and_then(|s| base64::decode(s.trim()).ok());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match pk {
        None => println!("  WRONG  id_ed25519.pub not readable: cannot check the binding"),
        Some(pk) => match qrd_tlspin::verify(&cert, &pk, now) {
            Ok(na) => println!(
                "  OK     bound to this server's key, valid {} more days (renewed automatically)",
                na.saturating_sub(now) / 86400
            ),
            Err(e) => println!("  WRONG  {e} (restart the server to make a new one)"),
        },
    }
    println!(
        "  OK     SHA-256 fingerprint {}",
        qrd_tlspin::fingerprint(&cert)
    );
    println!(
        "         (compare with the browser's certificate details when opening the console by IP)"
    );
}

/// Lists established connections (via `ss`) to the upstream vendor's hosts;
/// a self-hosted server is expected to have none.
fn doctor_outbound() {
    let out = match std::process::Command::new("ss").args(["-tnp"]).output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => {
            println!("Outbound connections: `ss` not available (skipped)");
            return;
        }
    };
    let mut vendor: Vec<IpAddr> = Vec::new();
    for h in ["rustdesk.com", "api.rustdesk.com"] {
        if let Ok(ips) = lookup_host(h) {
            vendor.extend(ips);
        }
    }
    let hits: Vec<&str> = out
        .lines()
        .filter(|l| {
            l.split_whitespace().nth(4).map(|peer| {
                let host = peer.rsplit_once(':').map(|x| x.0).unwrap_or(peer);
                let host = host.trim_start_matches('[').trim_end_matches(']');
                host.parse::<IpAddr>()
                    .map(|ip| vendor.contains(&ip))
                    .unwrap_or(false)
            }) == Some(true)
        })
        .collect();
    if hits.is_empty() {
        println!("Outbound connections to rustdesk.com: none");
    } else {
        println!("Outbound connections to rustdesk.com:");
        for h in hits {
            println!("  {h}");
        }
    }
}

/// API inventory: what each device uses to reach the API. A device on plain
/// HTTP to `<host>:<port-2>` is on the derived address, which a legacy 1.8 client
/// corrects by itself; explicit http elsewhere and IP literals need a look.
#[tokio::main(flavor = "current_thread")]
async fn doctor_devices(args: &[String]) {
    use sqlx::Row;
    use std::ops::DerefMut;
    let plain_port: Option<u16> = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|i| args.get(i + 1))
        .and_then(|p| p.parse::<u16>().ok())
        .map(|p| p.saturating_sub(2));
    let db = open_db().await;
    let rows = match db.conn().await {
        Ok(mut c) => sqlx::query(
            "select device_id, scheme, host, api_at, build from qrd_update_status order by device_id",
        )
        .fetch_all(c.deref_mut())
        .await
        .unwrap_or_default(),
        Err(e) => die(e),
    };
    println!(
        "{:<12} {:<6} {:<40} {:<20} {}",
        "DEVICE", "SCHEME", "HOST", "LAST", "CLASS"
    );
    for r in rows {
        let scheme: String = r
            .try_get::<Option<String>, _>(1)
            .ok()
            .flatten()
            .unwrap_or_default();
        let host: String = r
            .try_get::<Option<String>, _>(2)
            .ok()
            .flatten()
            .unwrap_or_default();
        let at = r
            .try_get::<Option<chrono::NaiveDateTime>, _>(3)
            .ok()
            .flatten()
            .map(|t| t.to_string())
            .unwrap_or_default();
        let name = host
            .rsplit_once(':')
            .filter(|(h, _)| !h.ends_with(']') || h.starts_with('['))
            .map(|x| x.0)
            .unwrap_or(&host);
        let port: Option<u16> = host.rsplit_once(':').and_then(|x| x.1.parse().ok());
        let is_ip = name
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .is_ok();
        let class = if host.is_empty() {
            "no API request seen"
        } else if is_ip {
            "IP form (fix the device's server setting)"
        } else if scheme == "https" {
            "https"
        } else if plain_port.is_some() && port == plain_port {
            "domain + derived address (1.8 switches to https)"
        } else {
            "explicit http"
        };
        println!(
            "{:<12} {:<6} {:<40} {:<20} {}",
            r.try_get::<String, _>(0).unwrap_or_default(),
            scheme,
            host,
            at,
            class
        );
    }
}

#[tokio::main(flavor = "current_thread")]
async fn qrd_command(args: &[String]) {
    let db = open_db().await;
    finish(qrd_run(&db, args).await);
}

/// The release public key: `--pubkey`, else `QRD_RELEASE_PUBKEY`, else `./release.pub`.
fn release_pubkey(flag: Option<String>) -> Result<String, CliError> {
    let pk = flag
        .or_else(|| std::env::var("QRD_RELEASE_PUBKEY").ok())
        .or_else(|| std::fs::read_to_string("release.pub").ok())
        .unwrap_or_default();
    if pk.trim().is_empty() {
        return Err(fail(
            "no release public key (--pubkey, QRD_RELEASE_PUBKEY or ./release.pub)",
        ));
    }
    Ok(pk)
}

/// `audit`, `peer` and `release` commands (release changes are refused on a
/// backup server).
async fn qrd_run(db: &qrdeskserver::database::Database, args: &[String]) -> CliResult {
    use qrdeskserver::{qrd, qrd_update};

    let flag = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let cmd = args.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    if cmd == "release" && !matches!(sub.as_str(), "list" | "status") {
        primary_only(db).await?;
    }
    match (cmd.as_str(), sub.as_str()) {
        ("audit", "list") => {
            let kind = flag("--kind").unwrap_or_else(|| "conn".to_owned());
            let limit = flag("--limit").and_then(|s| s.parse().ok()).unwrap_or(50);
            let device = flag("--device");
            let rows = qrd::list_audit_cli(db, device.as_deref(), &kind, limit)
                .await
                .map_err(fail)?;
            Ok(Done::lines(rows, "(no records)"))
        }
        ("audit", "purge") => {
            let Some(days) = flag("--days")
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|d| *d >= 1)
            else {
                return Err(usage("audit purge needs --days N (N >= 1)"));
            };
            let n = qrd::purge(db, days).await.map_err(fail)?;
            Ok(Done::say(format!(
                "Deleted {n} rows older than {days} days"
            )))
        }
        ("peer", "nics") => {
            let (Some(id), Some(macs)) = (args.get(3), args.get(4)) else {
                return Err(usage(
                    "peer nics needs a device id and a comma-separated MAC list",
                ));
            };
            let macs: Vec<String> = macs
                .split(',')
                .map(|m| m.trim().to_owned())
                .filter(|m| !m.is_empty())
                .collect();
            if let Some(bad) = macs.iter().find(|m| !qrd::usable_mac(m)) {
                return Err(fail(format!(
                    "{bad} is not a usable hardware MAC (empty, malformed or locally administered)"
                )));
            }
            match qrd::set_manual_nics(db, id, &macs).await {
                Ok(true) => Ok(Done::say(format!("Registered {} MAC(s) for {id}. A running server picks this up on the next wake request.", macs.len()))),
                Ok(false) => Err(fail(format!("no device {id}"))),
                Err(e) => Err(fail(e)),
            }
        }
        // Doc 72 §6.6. A running server also has the proofs in memory, and would go on by those.
        // 设计 72 §6.6。运行中的服务在内存里还有一份证明记录，会继续照那份判断。
        ("peer", "proof-reset") => {
            let n = qrdeskserver::regproof::reset(db).await.map_err(fail)?;
            Ok(Done::say(format!(
                "Registration proofs of {n} device(s) cleared: until a device has proved its key \
                 again, it can register a new one. Restart QRDeskServer if it is running, or use \
                 \"Allow all to register again once\" on the console's device page instead."
            )))
        }
        ("release", "add") => {
            let (Some(m), Some(s), Some(f)) = (args.get(3), args.get(4), args.get(5)) else {
                return Err(usage(
                    "release add needs <manifest.json> <manifest.sig> <file>",
                ));
            };
            let pk = release_pubkey(flag("--pubkey"))?;
            let msg = qrd_update::cli_add(db, &pk, m, s, f).await.map_err(fail)?;
            Ok(Done::notify(msg))
        }
        ("release", "reissue") => {
            let (Some(m), Some(s)) = (args.get(3), args.get(4)) else {
                return Err(usage(
                    "release reissue needs <manifest.json> <manifest.sig>",
                ));
            };
            let pk = release_pubkey(flag("--pubkey"))?;
            let msg = qrd_update::cli_reissue(db, &pk, m, s).await.map_err(fail)?;
            Ok(Done::notify(msg))
        }
        ("release", "list") => {
            let (rows, warnings) = qrd_update::cli_list(db).await.map_err(fail)?;
            Ok(Done::lines(rows, "(no releases)").with_warnings(warnings))
        }
        ("release", "withdraw") | ("release", "promote") => {
            let (Some(p), Some(b)) = (args.get(3), args.get(4).and_then(|s| s.parse::<i64>().ok()))
            else {
                return Err(usage("release withdraw|promote needs <platform> <build>"));
            };
            match qrd_update::cli_set(db, &sub, p, b).await {
                Ok(true) => Ok(Done::notify(format!("OK: {sub} {p} build {b}"))),
                Ok(false) => Err(fail(format!("no active release {p} build {b}"))),
                Err(e) => Err(fail(e)),
            }
        }
        ("release", "target") => {
            let (Some(d), Some(c)) = (args.get(3), args.get(4)) else {
                return Err(usage("release target needs <device-id> <stable|test>"));
            };
            if !qrd_update::CHANNELS.contains(&c.as_str()) {
                return Err(usage("channel must be stable or test"));
            }
            qrd_update::cli_target(db, d, c).await.map_err(fail)?;
            Ok(Done::notify(format!("OK: {d} follows {c}")))
        }
        ("release", "status") => {
            let rows = qrd_update::cli_status(db).await.map_err(fail)?;
            // The renewal reminder here too: status is what gets looked at.
            let warnings = qrd_update::renewal_check(db)
                .await
                .map(|due| due.iter().map(qrd_update::renewal_message).collect())
                .unwrap_or_default();
            Ok(Done::lines(rows, "(no device has reported a build yet)").with_warnings(warnings))
        }
        _ => Err(usage("Unknown command")),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn ddns_command(args: &[String]) {
    sodiumoxide::init().ok();
    let db = open_db().await;
    let secret = || rpassword::prompt_password("Provider secret: ").unwrap_or_default();
    finish(ddns_run(&db, args, &secret).await);
}

/// `upgrade look DB [--quick] | copy DB TO | rehearse COPY | settle DB | proof-reset DB | probe PUBKEY_FILE
/// ADDR:PORT...`, and `upgrade api`:
/// see `qrdeskserver::upgrade`.
#[tokio::main(flavor = "current_thread")]
async fn upgrade_command(args: &[String]) {
    use qrdeskserver::upgrade;
    sodiumoxide::init().ok();
    let rest: Vec<&str> = args.iter().skip(2).map(String::as_str).collect();
    let r = match rest[..] {
        ["look", db] => upgrade::look(db, true).await,
        ["look", db, "--quick"] => upgrade::look(db, false).await,
        ["admins", db] => upgrade::admins(db).await,
        ["copy", db, to] => upgrade::copy(db, to).await.map(|_| Vec::new()),
        ["rehearse", copy] => upgrade::rehearse(copy).await,
        ["settle", db] => upgrade::settle(db).await,
        ["proof-reset", db] => upgrade::proof_reset(db).await,
        ["api"] => Ok(vec![upgrade::API.to_owned()]),
        ["probe", key, ..] => match std::fs::read_to_string(key) {
            Ok(k) => upgrade::probe(&k, &args[4..]).await,
            Err(e) => die(format!("{key}: {e}")),
        },
        _ => die("usage: upgrade api|look|admins|copy|rehearse|settle|proof-reset|probe ... (for upgrade.sh)"),
    };
    match r {
        Ok(lines) => lines.iter().for_each(|l| println!("{l}")),
        Err(e) => die(e),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn cluster_command(args: &[String]) {
    let db = open_db().await;
    finish(cluster_run(&db, args).await);
}

/// `cluster status|resync`: the primary/backup mirroring state, or clearing
/// the mirror cursor so the next pull starts over.
async fn cluster_run(db: &qrdeskserver::database::Database, args: &[String]) -> CliResult {
    use qrdeskserver::cluster::{net::CURSOR_KEY, store};
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    match sub.as_str() {
        "status" => {
            let st: serde_json::Value = store::meta_get(db, "status")
                .await
                .map_err(fail)?
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(serde_json::json!({}));
            let role = store::meta_get(db, "origin").await.map_err(fail)?;
            let cursor = store::meta_get(db, CURSOR_KEY).await.map_err(fail)?;
            let (last, rows) = store::log_stats(db).await.map_err(fail)?;
            let ms = |k: &str| ms_time(st[k].as_i64());
            let mut lines = vec![
                format!(
                    "role:         {}",
                    match role.as_deref() {
                        Some("B") => "backup",
                        Some("P") => "primary",
                        _ => "primary (not started since the upgrade)",
                    }
                ),
                format!(
                    "peer:         {}",
                    st["peer"].as_str().unwrap_or("(none: single server)")
                ),
                format!(
                    "state:        {}  (as of {})",
                    st["state"].as_str().unwrap_or("-"),
                    ms("since")
                ),
                format!("last pull ok: {}", ms("last_ok")),
                format!("last change:  {}", ms("last_change")),
                format!("applied:      {}", st["applied"].as_u64().unwrap_or(0)),
                format!("snapshot:     {}", ms("snapshot")),
                format!("conflicts:    {}", st["conflicts"].as_u64().unwrap_or(0)),
                format!("cursor:       {}", cursor.as_deref().unwrap_or("(none)")),
                format!("local log:    {rows} entries, last #{last}"),
            ];
            if let Some(e) = st["last_error"].as_str() {
                if st["state"] != "ok" {
                    lines.push(format!("last error:   {e}"));
                }
            }
            Ok(Done::lines(lines, ""))
        }
        "resync" => {
            store::meta_del(db, &[CURSOR_KEY]).await.map_err(fail)?;
            Ok(Done::say(
                "cursor cleared: a backup takes a full snapshot from the primary at its next pull \
                 (within 25 s); a primary starts reading the backup's log from now on",
            ))
        }
        _ => Err(usage("cluster status|resync")),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn relay_command(args: &[String]) {
    let db = open_db().await;
    finish(relay_run(&db, args).await);
}

/// `relay ...`: lists, adds or re-addresses, enables/disables, removes and
/// probes (`test`) relays; changes are refused on a backup server.
async fn relay_run(db: &qrdeskserver::database::Database, args: &[String]) -> CliResult {
    use qrdeskserver::relays;
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    let name = args.get(3).cloned().unwrap_or_default();
    let target = |all: &[relays::Relay]| -> Result<relays::Relay, CliError> {
        all.iter()
            .find(|r| r.name == name)
            .cloned()
            .ok_or_else(|| fail(format!("no relay called {name}")))
    };
    if matches!(sub.as_str(), "add" | "addr" | "enable" | "disable" | "rm") {
        primary_only(db).await?;
    }
    match sub.as_str() {
        "list" => {
            let all = relays::load(db).await.map_err(fail)?;
            if all.is_empty() {
                return Ok(Done::lines(
                    vec!["(no relays in the table; -r relays are in the service file)".into()],
                    "",
                ));
            }
            let state = relay_states(db).await;
            let mut lines = vec![];
            for r in all {
                let st = state.get(&r.id).cloned().unwrap_or_default();
                lines.push(format!(
                    "{:<16} {:<40} {:<8} tcp {:<10} udp {:<5} checked {}",
                    r.name,
                    r.addr,
                    if r.enabled { "enabled" } else { "disabled" },
                    match (st.0, st.1) {
                        (Some(true), Some(ms)) => format!("{ms} ms"),
                        (Some(false), _) => "down".into(),
                        _ => "-".into(),
                    },
                    match st.2 {
                        Some(true) => "yes",
                        Some(false) => "no",
                        None => "-",
                    },
                    ms_time(st.3),
                ));
            }
            Ok(Done::lines(lines, ""))
        }
        "add" | "addr" => {
            let (Some(n), Some(a)) = (args.get(3), args.get(4)) else {
                return Err(usage("relay add|addr needs <name> <host:port>"));
            };
            let addr = relays::check(n, a).map_err(|e| {
                fail(match e {
                    "bad_relay_name" => "the name must be 1-64 characters".to_owned(),
                    "relay_auto_later" => "auto addresses come with relay registration".to_owned(),
                    _ => format!("{a} is not host:port or [ipv6]:port"),
                })
            })?;
            let all = relays::load(db).await.map_err(fail)?;
            if sub == "add" {
                if all.iter().any(|r| &r.name == n) {
                    return Err(fail(format!("{n} already exists")));
                }
                relays::add(db, n, &addr).await.map_err(fail)?;
                Ok(Done::notify(format!("OK: {n} {addr} added")))
            } else {
                let r = target(&all)?;
                relays::update(db, r.id, &r.name, &addr)
                    .await
                    .map_err(fail)?;
                Ok(Done::notify(format!("OK: {n} -> {addr}")))
            }
        }
        "enable" | "disable" | "rm" => {
            if name.is_empty() {
                return Err(usage("relay enable|disable|rm needs <name>"));
            }
            let r = target(&relays::load(db).await.map_err(fail)?)?;
            match sub.as_str() {
                "rm" => relays::remove(db, r.id).await,
                "enable" => relays::set_enabled(db, r.id, true).await,
                _ => relays::set_enabled(db, r.id, false).await,
            }
            .map_err(fail)?;
            Ok(Done::notify(format!("OK: {} {sub}", r.name)))
        }
        "test" => {
            if name.is_empty() {
                return Err(usage("relay test needs <name|host:port>"));
            }
            let all = relays::load(db).await.map_err(fail)?;
            let addr = match all.iter().find(|r| r.name == name) {
                Some(r) => r.addr.clone(),
                None => relays::normalize_addr(&name)
                    .ok_or_else(|| fail(format!("no relay called {name}, and not host:port")))?,
            };
            let ms = relays::probe_tcp(&addr).await;
            let udp = ms.is_some() && relays::probe_kcp(&addr).await;
            let line = match ms {
                Some(ms) => format!(
                    "{addr}: TCP {ms} ms, KCP (UDP) {}",
                    if udp { "ok" } else { "no answer" }
                ),
                None => format!("{addr}: TCP connect failed"),
            };
            if ms.is_some() {
                Ok(Done::lines(vec![line], ""))
            } else {
                Err(fail(line))
            }
        }
        _ => Err(usage("Unknown command")),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn idsrv_command(args: &[String]) {
    let db = open_db().await;
    finish(idsrv_run(&db, args).await);
}

/// `idsrv list|add|edit|enable|disable|rm` (S6b, doc 17 §3.3).
async fn idsrv_run(db: &qrdeskserver::database::Database, args: &[String]) -> CliResult {
    use qrdeskserver::cluster::idsrv;
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    let name = args.get(3).cloned().unwrap_or_default();
    if sub != "list" {
        primary_only(db).await?;
    }
    let why = |e: &str| {
        fail(match e {
            "bad_name" => "the name must be 1-64 characters".to_owned(),
            "bad_api" => "the API address must be https://host:port".to_owned(),
            _ => "the address must be host:port or [ipv6]:port".to_owned(),
        })
    };
    match sub.as_str() {
        "list" => {
            let all = idsrv::list(db).await.map_err(fail)?;
            if all.is_empty() {
                return Ok(Done::lines(vec!["(no backup ID servers)".into()], ""));
            }
            Ok(Done::lines(
                all.iter()
                    .map(|s| {
                        format!(
                            "{:<16} {:<40} {:<40} {}",
                            qrdeskserver::qrd::cli_safe(&s.name),
                            s.addr,
                            s.api_base(),
                            if s.enabled { "enabled" } else { "disabled" }
                        )
                    })
                    .collect(),
                "",
            ))
        }
        "add" | "edit" => {
            let Some(a) = args.get(4) else {
                return Err(usage(
                    "idsrv add|edit needs <name> <host:port> [https://api]",
                ));
            };
            let api = args.get(5).cloned().unwrap_or_default();
            let (n, addr, api) = idsrv::check(&name, a, &api).map_err(why)?;
            let existing = idsrv::by_name(db, &n).await.map_err(fail)?;
            if sub == "add" {
                if existing.is_some() {
                    return Err(fail(format!("{n} already exists")));
                }
                idsrv::add(db, &n, &addr, &api).await.map_err(fail)?;
                Ok(Done::notify(format!("OK: {n} {addr} added")))
            } else {
                let Some(r) = existing else {
                    return Err(fail(format!("no ID server called {n}")));
                };
                idsrv::update(db, r.id, &n, &addr, &api)
                    .await
                    .map_err(fail)?;
                Ok(Done::notify(format!("OK: {n} -> {addr}")))
            }
        }
        "enable" | "disable" | "rm" => {
            let Some(r) = idsrv::by_name(db, &name).await.map_err(fail)? else {
                return Err(fail(format!("no ID server called {name}")));
            };
            match sub.as_str() {
                "rm" => idsrv::remove(db, r.id).await,
                "enable" => idsrv::set_enabled(db, r.id, true).await,
                _ => idsrv::set_enabled(db, r.id, false).await,
            }
            .map_err(fail)?;
            Ok(Done::notify(format!("OK: {} {sub}", r.name)))
        }
        _ => Err(usage("idsrv list|add|edit|enable|disable|rm")),
    }
}

/// `relay_id -> (probe_ok, probe_ms, udp, probe_at)` from the server's last writes.
async fn relay_states(
    db: &qrdeskserver::database::Database,
) -> std::collections::HashMap<i64, (Option<bool>, Option<i64>, Option<bool>, Option<i64>)> {
    use sqlx::Row;
    use std::ops::DerefMut;
    db.with_conn(|mut c| async move {
        let rows =
            sqlx::query("select relay_id, probe_ok, probe_ms, udp, probe_at from qrd_relay_state")
                .fetch_all(c.deref_mut())
                .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let b = |k: &str| {
                    r.try_get::<Option<i64>, _>(k)
                        .ok()
                        .flatten()
                        .map(|v| v != 0)
                };
                (
                    r.try_get::<i64, _>("relay_id").unwrap_or(0),
                    (
                        b("probe_ok"),
                        r.try_get::<Option<i64>, _>("probe_ms").ok().flatten(),
                        b("udp"),
                        r.try_get::<Option<i64>, _>("probe_at").ok().flatten(),
                    ),
                )
            })
            .collect())
    })
    .await
    .unwrap_or_default()
}

/// Milliseconds since the epoch as local "YYYY-MM-DD HH:MM:SS"; "-" if unset.
fn ms_time(ms: Option<i64>) -> String {
    ms.and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "-".to_owned())
}

/// `ddns ...` and `admin-allow ...`: the DDNS configurations and the console's
/// address allow-list; `secret` supplies a provider secret for `ddns secret`
/// (prompted in real use, fixed in tests).
async fn ddns_run(
    db: &qrdeskserver::database::Database,
    args: &[String],
    secret: &(dyn Fn() -> String + Sync),
) -> CliResult {
    use qrdeskserver::{admin, ddns};
    let cmd = args[1].to_lowercase();
    let sub = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    if cmd == "admin-allow" {
        return match sub.as_str() {
            "list" => {
                let v = admin::allow_list(db).await.map_err(fail)?;
                let mut lines: Vec<String> = v
                    .iter()
                    .map(|(c, n, t)| format!("{c:<40} {}  {n}", ms_time(Some(*t))))
                    .collect();
                lines.push(format!(
                    "(also always: loopback; from the service file: {})",
                    qrdeskserver::switches::admin_web_allow()
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                Ok(Done::lines(lines, ""))
            }
            "add" => {
                let Some(raw) = args.get(3) else {
                    return Err(usage("admin-allow add needs <address|range> [note]"));
                };
                let Some(n) = admin::lan_entry(raw) else {
                    return Err(fail(format!(
                        "{raw} is not inside a LAN range (10/8, 172.16/12, 192.168/16, fc00::/7, fe80::/10); \
                         public addresses go into QRD_ADMIN_WEB_ALLOW in the service file"
                    )));
                };
                let note = args[4.min(args.len())..].join(" ");
                if admin::allow_add(db, &n.to_string(), &note)
                    .await
                    .map_err(fail)?
                {
                    Ok(Done::notify(format!("OK: {n} added")))
                } else {
                    Err(fail(format!("{n} is already listed")))
                }
            }
            "rm" => {
                let Some(raw) = args.get(3) else {
                    return Err(usage("admin-allow rm needs <address|range>"));
                };
                let key = admin::lan_entry(raw)
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| raw.clone());
                if admin::allow_remove(db, &key).await.map_err(fail)? {
                    Ok(Done::notify(format!("OK: {key} removed")))
                } else {
                    Err(fail(format!("{key} is not listed")))
                }
            }
            _ => Err(usage("Unknown command")),
        };
    }
    if sub == "list" {
        let mut lines = vec![];
        for c in ddns::load_all(db).await.map_err(fail)? {
            for f in [4u8, 6] {
                let fam = if f == 6 { &c.v6 } else { &c.v4 };
                if !fam.active() {
                    continue;
                }
                let s = ddns::load_state(db, c.id, f).await.map_err(fail)?;
                lines.push(format!(
                    "{:<16} {:<8} {} IPv{f} {:<40} {} fails={} checked {}  [{}]",
                    c.name,
                    c.provider,
                    if c.enabled { "on " } else { "off" },
                    s.last_ip.as_deref().unwrap_or("-"),
                    match &s.last_result {
                        Some(r) if r.contains("\"ok\":true") => "ok",
                        Some(_) => "FAILED",
                        None => "-",
                    },
                    s.fail_count,
                    ms_time(s.last_check),
                    fam.domains.join(" ")
                ));
            }
            if !c.v4.active() && !c.v6.active() {
                lines.push(format!(
                    "{:<16} {:<8} (no domains: updates nothing)",
                    c.name, c.provider
                ));
            }
        }
        return Ok(Done::lines(lines, "(no DDNS configuration)"));
    }
    if sub == "ifaces" {
        let r = ddns::ifaces_report();
        let mut lines = vec![];
        for i in r["v6"].as_array().cloned().unwrap_or_default() {
            let name = i["iface"].as_str().unwrap_or("");
            let auto = r["auto"][name].as_str().unwrap_or("");
            for a in i["addrs"].as_array().cloned().unwrap_or_default() {
                let ip = a["ip"].as_str().unwrap_or("");
                lines.push(format!(
                    "{name:<10} {ip:<40} /{:<3} {:<10} pref={:<8}{}",
                    a["prefix"],
                    a["kind"].as_str().unwrap_or(""),
                    a["preferred"]
                        .as_i64()
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| "forever".into()),
                    if ip == auto { "  <- auto" } else { "" }
                ));
            }
        }
        for a in r["v4"].as_array().cloned().unwrap_or_default() {
            lines.push(format!(
                "{:<10} {:<40} {}",
                a["iface"].as_str().unwrap_or(""),
                a["ip"].as_str().unwrap_or(""),
                if a["public"].as_bool() == Some(true) {
                    "public"
                } else {
                    "not public"
                }
            ));
        }
        return Ok(Done::lines(lines, "(no addresses)"));
    }
    let Some(name) = args.get(3) else {
        return Err(usage(
            "ddns <list|ifaces|show|secret|test|update-now|enable|disable|rm> <name>",
        ));
    };
    let Some(c) = ddns::by_name(db, name).await.map_err(fail)? else {
        return Err(fail(format!("no DDNS configuration '{name}'")));
    };
    match sub.as_str() {
        "show" => {
            let mut j = c.to_json();
            j["secret"] = serde_json::json!(qrdeskserver::secret::hint_of(db, &c.secret_kind())
                .await
                .map_err(fail)?
                .map(|h| format!("set (…{h})"))
                .unwrap_or_else(|| "NOT SET".into()));
            let mut lines = vec![serde_json::to_string_pretty(&j).unwrap_or_default()];
            for f in [4u8, 6] {
                let s = ddns::load_state(db, c.id, f).await.map_err(fail)?;
                lines.push(format!(
                    "IPv{f}: address {} checked {} updated {} fails {} outbound {} inbound {}\n  result {}",
                    s.last_ip.as_deref().unwrap_or("-"),
                    ms_time(s.last_check),
                    ms_time(s.last_update),
                    s.fail_count,
                    match s.out_ok { Some(true) => "verified", Some(false) => "FAILED", None => "-" },
                    match s.in_ok { Some(true) => "verified", Some(false) => "FAILED", None => "not verified" },
                    s.last_result.as_deref().unwrap_or("-")
                ));
            }
            Ok(Done::lines(lines, ""))
        }
        "secret" => {
            let v = secret();
            if v.is_empty() {
                return Err(fail("empty secret; nothing changed"));
            }
            qrdeskserver::secret::put(db, &c.secret_kind(), &v)
                .await
                .map_err(fail)?;
            Ok(Done::notify(format!(
                "OK: secret of {name} set (…{})",
                qrdeskserver::secret::hint(&v)
            )))
        }
        "test" => {
            let (ok, lines) = ddns::test(db, &c).await;
            if ok {
                Ok(Done::lines(lines, ""))
            } else {
                Err(fail(lines.join("\n")))
            }
        }
        "update-now" => {
            ddns::request_update(db, c.id).await.map_err(fail)?;
            Ok(Done::notify(format!(
                "OK: {name} compares with DNS now (see ddns show / the server log)"
            )))
        }
        "enable" | "disable" => {
            let on = sub == "enable";
            if on && ddns::provider::kind(&c.provider).map_or(true, |k| k.experimental) {
                let (ok, lines) = ddns::test(db, &c).await;
                if !ok {
                    return Err(fail(format!(
                        "experimental provider: the test must pass first\n{}",
                        lines.join("\n")
                    )));
                }
            }
            ddns::set_enabled(db, c.id, on).await.map_err(fail)?;
            Ok(Done::notify(format!("OK: {name} {sub}d")))
        }
        "rm" => {
            ddns::remove(db, c.id).await.map_err(fail)?;
            Ok(Done::notify(format!(
                "OK: {name} removed (with its secret)"
            )))
        }
        _ => Err(usage("Unknown command")),
    }
}

/// `backup [--out DIR] [--keep N] [--recipients FILE] [--tls DIR]`.
#[tokio::main(flavor = "current_thread")]
async fn backup_command(args: &[String]) {
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let data = std::env::current_dir().unwrap_or_else(|_| data_dir().into());
    let tls = opt("--tls").map(std::path::PathBuf::from).or_else(|| {
        let from_env = std::env::var("QRD_TLS_CERT")
            .ok()
            .and_then(|c| std::path::Path::new(&c).parent().map(|p| p.to_path_buf()));
        from_env.or_else(|| data.parent().map(|p| p.join("tls")))
    });
    let keep = match opt("--keep").map(|k| k.parse::<usize>()) {
        None => qrdeskserver::backup::DEFAULT_KEEP,
        Some(Ok(k)) if k >= 1 => k,
        _ => die("--keep needs a number of at least 1".to_owned()),
    };
    let o = qrdeskserver::backup::Opts {
        // Same store the server uses: QRD_RELEASE_DIR, relative to the data dir.
        releases: data.join(qrdeskserver::qrd_update::release_dir()),
        data: data.clone(),
        tls: tls.filter(|p| p.is_dir()),
        out: opt("--out")
            .unwrap_or_else(|| "/home/QRDServer/backup".to_owned())
            .into(),
        recipients: opt("--recipients")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| data.join("backup-recipients.txt")),
        keep,
        age: which("age").unwrap_or_else(|| "/usr/bin/age".into()),
    };
    let db = open_db().await;
    match qrdeskserver::backup::run(&db, &o).await {
        Ok(p) => println!("OK: {}", p.display()),
        Err(e) => die(format!("backup failed: {e}")),
    }
}

fn main() {
    let mut args: Vec<_> = env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--migrate") {
        args.remove(i);
        ALLOW_MIGRATE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if args.len() <= 1 {
        print_help();
    }

    let command = args[1].to_lowercase();
    match command.as_str() {
        "genkeypair" => gen_keypair(),
        "--version" | "-v" | "version" => {
            println!("QRDesk-utils {}", qrdeskserver::common::version_text());
        }
        // Not in the help: for upgrade.sh, which chooses the user and the paths itself.
        "upgrade" => upgrade_command(&args),
        "validatekeypair" => {
            if args.len() <= 3 {
                error_then_help("You must supply both the public and the secret key");
            }
            let res = validate_keypair(args[2].as_str(), args[3].as_str());
            if let Err(e) = res {
                eprintln!("{e}");
                process::exit(0x0001);
            }
            println!("Key pair is VALID");
        }
        "user" => {
            enter_service_context(&mut args);
            user_command(&args);
        }
        "token" => {
            enter_service_context(&mut args);
            token_command(&args);
        }
        "audit" | "peer" | "release" => {
            enter_service_context(&mut args);
            qrd_command(&args);
        }
        "backup" => {
            enter_service_context(&mut args);
            backup_command(&args);
        }
        "ddns" | "admin-allow" => {
            enter_service_context(&mut args);
            ddns_command(&args);
        }
        "relay" => {
            enter_service_context(&mut args);
            relay_command(&args);
        }
        "cluster" => {
            enter_service_context(&mut args);
            cluster_command(&args);
        }
        "idsrv" => {
            enter_service_context(&mut args);
            idsrv_command(&args);
        }
        "doctor" => match args.get(2).map(|s| s.as_str()) {
            // Local checks run as whoever calls them: ownership is what they inspect.
            None | Some("local") => doctor_local(&args),
            Some(a) if a.starts_with("--") => doctor_local(&args),
            Some("devices") => {
                enter_service_context(&mut args);
                doctor_devices(&args);
            }
            Some(addr) => doctor(addr, doctor_base_port(&args)),
        },
        _ => print_help(),
    }
}

#[cfg(test)]
mod tests {
    //! The database commands return `Result`; `finish` turns an `Err` into
    //! "ERROR: ..." on stderr and exit status 1. These check which outcomes
    //! are errors (and so exit non-zero).
    use super::*;
    use qrdeskserver::database::{Database, OpenMode};
    use std::ops::DerefMut;

    async fn db() -> (tempfile::TempDir, Database) {
        sodiumoxide::init().ok();
        let dir = tempfile::tempdir().unwrap();
        let url = dir.path().join("db_v2.sqlite3");
        let db = Database::open(url.to_str().unwrap(), OpenMode::Create)
            .await
            .unwrap();
        (dir, db)
    }

    fn args(s: &str) -> Vec<String> {
        std::iter::once("QRDesk-utils")
            .chain(s.split_whitespace())
            .map(str::to_owned)
            .collect()
    }

    fn is_fail(r: &CliResult) -> bool {
        matches!(r, Err(CliError::Fail(_)))
    }

    fn is_usage(r: &CliResult) -> bool {
        matches!(r, Err(CliError::Usage(_)))
    }

    async fn release_row(db: &Database, build: i64, channel: &str, issued: bool) {
        let at = issued.then(hbb_common::sealed::now_secs);
        release_row_at(db, build, channel, at).await
    }

    async fn release_row_at(db: &Database, build: i64, channel: &str, issued_at: Option<i64>) {
        let mut m = serde_json::json!({"product": "QRDesk", "platform": "macos-arm64", "build": build,
            "version": "1.0.0", "channel": channel, "file": "Q.zip", "size": 1,
            "sha256": "ab".repeat(32), "min_from_build": 1});
        if let Some(t) = issued_at {
            m["issued_at"] = serde_json::json!(t);
        }
        sqlx::query("insert into qrd_release(platform, build, version, channel, file, size, sha256, manifest, sig)
                     values('macos-arm64', ?, '1.0.0', ?, 'Q.zip', 1, ?, ?, 's')")
            .bind(build)
            .bind(channel)
            .bind("ab".repeat(32))
            .bind(m.to_string())
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
    }

    async fn drop_table(db: &Database, t: &str) {
        sqlx::query(&format!("drop table {t}"))
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
    }

    /// `release list` / `release status`: the release devices are offered
    /// is flagged and warned about once its signature is 150+ days old.
    #[hbb_common::tokio::test]
    async fn release_list_flags_releases_due_for_renewal() {
        let (_d, db) = db().await;
        let now = hbb_common::sealed::now_secs();
        let day = 86400;
        release_row_at(&db, 41, "stable", Some(now - 160 * day)).await;
        release_row_at(&db, 40, "stable", Some(now - 170 * day)).await;
        let list = qrd_run(&db, &args("release list")).await.unwrap();
        assert_eq!(list.lines.len(), 2);
        assert!(list.lines[0].contains("build 41") && list.lines[0].ends_with("RENEW (160 d)"));
        // Superseded: not offered, not flagged.
        assert!(!list.lines[1].contains("RENEW"), "{}", list.lines[1]);
        assert_eq!(list.warnings.len(), 1);
        assert!(list.warnings[0].contains("macos-arm64 build 41 (stable)"));
        assert!(list.warnings[0].contains("in 20 days"));
        let status = qrd_run(&db, &args("release status")).await.unwrap();
        assert_eq!(status.warnings, list.warnings);
        // A fresh build: nothing to warn about.
        release_row_at(&db, 42, "stable", Some(now - day)).await;
        let list = qrd_run(&db, &args("release list")).await.unwrap();
        assert!(list.warnings.is_empty());
        assert!(list.lines.iter().all(|l| !l.contains("RENEW")));
    }

    #[hbb_common::tokio::test]
    async fn release_commands_fail_with_an_error() {
        let (_d, db) = db().await;
        release_row(&db, 40, "test", true).await;
        release_row(&db, 34, "test", false).await;
        // b35+ test-signed: promote is refused (this used to exit 0).
        let r = qrd_run(&db, &args("release promote macos-arm64 40")).await;
        match &r {
            Err(CliError::Fail(m)) => assert!(m.contains("release reissue"), "{m}"),
            other => panic!("{other:?}"),
        }
        // No such release, bad arguments.
        assert!(is_fail(
            &qrd_run(&db, &args("release promote macos-arm64 41")).await
        ));
        assert!(is_usage(
            &qrd_run(&db, &args("release promote macos-arm64 x")).await
        ));
        assert!(is_usage(&qrd_run(&db, &args("release target 123")).await));
        assert!(is_usage(
            &qrd_run(&db, &args("release target 123 beta")).await
        ));
        assert!(is_usage(&qrd_run(&db, &args("release frobnicate")).await));
        // Successful output unchanged.
        assert_eq!(
            qrd_run(&db, &args("release promote macos-arm64 34")).await,
            Ok(Done::notify("OK: promote macos-arm64 build 34"))
        );
        assert_eq!(
            qrd_run(&db, &args("release target 123456789 test")).await,
            Ok(Done::notify("OK: 123456789 follows test"))
        );
        assert_eq!(
            qrd_run(&db, &args("release status")).await,
            Ok(Done::say("(no device has reported a build yet)"))
        );
        let list = qrd_run(&db, &args("release list")).await.unwrap();
        assert_eq!(list.lines.len(), 2);
        assert!(!list.notify);
        // Withdrawn b35+: "no active release".
        assert!(qrd_run(&db, &args("release withdraw macos-arm64 40"))
            .await
            .is_ok());
        match qrd_run(&db, &args("release promote macos-arm64 40")).await {
            Err(CliError::Fail(m)) => assert!(m.contains("no active release"), "{m}"),
            other => panic!("{other:?}"),
        }
        // Reissue / add without readable files fail.
        assert!(is_fail(
            &qrd_run(
                &db,
                &args("release reissue /nonexistent/m.json /nonexistent/m.sig --pubkey AAAA")
            )
            .await
        ));
        // Database errors fail too (they used to print and exit 0).
        drop_table(&db, "qrd_update_status").await;
        assert!(is_fail(&qrd_run(&db, &args("release status")).await));
        drop_table(&db, "qrd_release_target").await;
        assert!(is_fail(
            &qrd_run(&db, &args("release target 123456789 test")).await
        ));
        drop_table(&db, "qrd_release").await;
        assert!(is_fail(&qrd_run(&db, &args("release list")).await));
        assert!(is_fail(
            &qrd_run(&db, &args("release promote macos-arm64 34")).await
        ));
        assert!(is_fail(
            &qrd_run(&db, &args("release withdraw macos-arm64 34")).await
        ));
    }

    /// Doc 63 §3.7: issuing a bind code, showing the state, resetting.
    #[hbb_common::tokio::test]
    async fn user_totp_commands() {
        use qrdeskserver::totp;
        let (_d, db) = db().await;
        let pw = |_: Option<&String>| Ok("long enough password".to_owned());
        let guid = db.insert_user("carl", "h", false).await.unwrap();
        let run = |s: &'static str| {
            let db = db.clone();
            async move { user_run(&db, &args(s), &pw).await }
        };
        assert!(is_usage(&run("user totp bind").await));
        assert!(is_usage(&run("user totp frob carl").await));
        assert!(is_fail(&run("user totp bind nobody").await));
        let out = run("user totp bind carl").await.unwrap();
        let code = out.lines[0].rsplit(' ').next().unwrap().to_owned();
        assert_eq!(code.len(), 19, "{out:?}");
        use sqlx::Row;
        let n = |sql: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(sql)
                    .fetch_one(db.conn().await.unwrap().deref_mut())
                    .await
                    .unwrap()
                    .get::<i64, _>(0)
            }
        };
        assert_eq!(n("select count(*) from qrd_totp_bind").await, 1);
        // On record and reported; the unreachable channel is a warning.
        let told =
            "select count(*) from audit_alarm where typ = 2024 and info like '%QRDesk-utils%'";
        assert_eq!(n(told).await, 1);
        sqlx::query("update user set notify = ?")
            .bind(r#"{"channels":[{"kind":"bark","url":"http://127.0.0.1:1/x"}]}"#)
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        db.insert_peer("dev-a", b"u", b"k", "{}").await.unwrap();
        let bound = "select count(*) from audit_alarm where typ = 2008 and device_id = 'dev-a'";
        assert_eq!(run("user bind carl dev-a").await.unwrap().warnings.len(), 1);
        assert_eq!(n(bound).await, 1);
        assert!(run("user bind carl dev-a")
            .await
            .unwrap()
            .warnings
            .is_empty());
        assert_eq!(n(bound).await, 1);
        run("user unbind dev-a").await.unwrap();
        run("user bind carl dev-a").await.unwrap();
        assert_eq!(
            n("select count(*) from audit_alarm where info like '%\"again\":false%'").await,
            2
        );
        assert!(!totp::status(&db, &guid).await.unwrap().on);
        sqlx::query(
            "insert into qrd_totp(user_guid, secret, state, created_at) values(?, x'00', 'on', 1)",
        )
        .bind(&guid)
        .execute(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
        match run("user totp bind carl").await {
            Err(CliError::Fail(m)) => assert!(m.contains("user totp reset carl"), "{m}"),
            other => panic!("{other:?}"),
        }
        let out = run("user totp status carl").await.unwrap();
        assert!(
            out.lines[0].contains("is on") && out.lines.len() == 1,
            "{out:?}"
        );
        // Made an admin here: cleared like on the console, and said so.
        let out = run("user admin carl on").await.unwrap();
        assert!(out.lines[1].contains("cleared"), "{out:?}");
        assert_eq!(n("select count(*) from qrd_totp").await, 0);
        assert_eq!(run("user admin carl on").await.unwrap().lines.len(), 1);
        run("user totp bind carl").await.unwrap();
        assert!(run("user totp reset carl").await.unwrap().notify);
        assert_eq!(n("select count(*) from qrd_totp").await, 0);
        assert_eq!(n("select count(*) from qrd_totp_bind").await, 0);
        // An admin with it needs a code for the console too.
        sqlx::query(
            "insert into qrd_totp(user_guid, secret, state, created_at) values(?, x'00', 'on', 1)",
        )
        .bind(&guid)
        .execute(db.conn().await.unwrap().deref_mut())
        .await
        .unwrap();
        let out = run("user totp status carl").await.unwrap();
        assert!(out.lines[1].contains("web console"), "{out:?}");
        assert!(out.lines[2].contains("user totp reset carl"), "{out:?}");
        // The only one: what nobody can turn on for others is not asked of anybody, and it says so.
        let on = "insert or replace into qrd_totp(user_guid, secret, state, created_at)
                  select guid, x'00', 'on', 1 from user where name = ?";
        let bind = |name: &'static str| {
            let db = db.clone();
            async move {
                let q = sqlx::query(on).bind(name);
                q.execute(db.conn().await.unwrap().deref_mut())
                    .await
                    .unwrap();
            }
        };
        let paused = |d: &Done| d.lines.iter().any(|l| l.contains("are paused"));
        let out = run("user totp reset carl").await.unwrap();
        assert!(paused(&out), "{out:?}");
        assert!(out.lines.last().unwrap().contains("New phone"), "{out:?}");
        db.insert_user("dora", "h", true).await.unwrap();
        bind("carl").await;
        bind("dora").await;
        assert!(!paused(&run("user totp reset dora").await.unwrap()));
        bind("dora").await;
        for (first, last) in [
            ("user disable carl", "user totp reset dora"),
            ("user totp reset carl", "user admin dora off"),
            ("user totp reset carl", "user disable dora"),
            ("user totp reset carl", "user delete dora"),
        ] {
            assert!(!paused(&run(first).await.unwrap()), "{first}");
            let out = run(last).await.unwrap();
            assert!(paused(&out), "{last}: {out:?}");
            run("user enable carl").await.unwrap();
            if last != "user delete dora" {
                run("user enable dora").await.unwrap();
                run("user admin dora on").await.unwrap();
                bind("dora").await;
            }
            bind("carl").await;
        }
        run("user totp reset carl").await.unwrap();
        // On a backup server: bound there by itself, as the console asks once the primary has it.
        sqlx::query("insert into qrd_totp_mark(user_guid, enabled_at) values(?, 1)")
            .bind(&guid)
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        sqlx::query("insert or replace into qrd_cluster_meta(k, v) values('origin', 'B')")
            .execute(db.conn().await.unwrap().deref_mut())
            .await
            .unwrap();
        assert!(is_fail(&run("user passwd carl").await));
        let out = run("user totp status carl").await.unwrap();
        assert!(out.lines[1].contains("user totp bind carl"), "{out:?}");
        run("user totp bind carl").await.unwrap();
        // The mark is the primary's.
        run("user totp reset carl").await.unwrap();
        assert_eq!(n("select count(*) from qrd_totp_mark").await, 1);
    }

    #[hbb_common::tokio::test]
    async fn audit_and_peer_commands_fail_with_an_error() {
        let (_d, db) = db().await;
        assert_eq!(
            qrd_run(&db, &args("audit list")).await,
            Ok(Done::say("(no records)"))
        );
        assert!(is_usage(&qrd_run(&db, &args("audit purge")).await));
        assert!(is_usage(&qrd_run(&db, &args("audit purge --days 0")).await));
        assert!(qrd_run(&db, &args("audit purge --days 30")).await.is_ok());
        assert!(is_usage(&qrd_run(&db, &args("peer nics 123")).await));
        db.with_conn(|mut c| async move {
            sqlx::query("insert into qrd_device_proof(device_id, pk, proven_at, last_at) values('1', x'01', 1, 1)")
                .execute(std::ops::DerefMut::deref_mut(&mut c))
                .await?;
            Ok(())
        })
        .await
        .unwrap();
        let said = |n| format!("Registration proofs of {n} device(s) cleared");
        for n in [1, 0] {
            match qrd_run(&db, &args("peer proof-reset")).await {
                Ok(d) => assert!(d.lines[0].starts_with(&said(n)), "{:?}", d.lines),
                Err(_) => panic!("proof-reset"),
            }
        }
        assert!(is_fail(&qrd_run(&db, &args("peer nics 123 zz:zz")).await));
        assert!(is_fail(
            &qrd_run(&db, &args("peer nics 123456789 00:11:22:33:44:55")).await
        ));
        drop_table(&db, "audit_conn").await;
        assert!(is_fail(&qrd_run(&db, &args("audit list")).await));
        assert!(is_fail(&qrd_run(&db, &args("audit purge --days 30")).await));
    }

    #[hbb_common::tokio::test]
    async fn user_and_token_commands_fail_with_an_error() {
        let (_d, db) = db().await;
        let pw = |_: Option<&String>| -> Result<String, String> { Ok("long enough pw 1".into()) };
        let short = |_: Option<&String>| -> Result<String, String> { Err("too short".into()) };
        assert!(user_run(&db, &args("user add carl"), &pw).await.is_ok());
        assert!(is_fail(&user_run(&db, &args("user add carl"), &pw).await));
        assert!(is_fail(
            &user_run(&db, &args("user add dora"), &short).await
        ));
        assert!(is_usage(&user_run(&db, &args("user add"), &pw).await));
        for c in [
            "user passwd nobody",
            "user disable nobody",
            "user delete nobody",
            "user admin nobody on",
            "user devices nobody",
            "user bind nobody 123456789",
            "user bind carl 123456789",
        ] {
            assert!(is_fail(&user_run(&db, &args(c), &pw).await), "{c}");
        }
        assert!(is_usage(
            &user_run(&db, &args("user admin carl maybe"), &pw).await
        ));
        // The last enabled admin stays, however it would go.
        db.insert_user("root1", "x", true).await.unwrap();
        for c in [
            "user disable root1",
            "user delete root1",
            "user admin root1 off",
        ] {
            match user_run(&db, &args(c), &pw).await {
                Err(CliError::Fail(m)) => assert!(m.contains("last enabled admin"), "{c}: {m}"),
                other => panic!("{c}: {other:?}"),
            }
        }
        assert_eq!(
            user_run(&db, &args("user admin carl on"), &pw).await,
            Ok(Done::say("'carl' is now an admin"))
        );
        assert_eq!(
            user_run(&db, &args("user disable root1"), &pw).await,
            Ok(Done::notify(
                "'root1' is now disabled and signed out everywhere"
            ))
        );
        // Tokens.
        assert!(is_fail(&token_run(&db, &args("token list nobody")).await));
        assert!(is_usage(&token_run(&db, &args("token revoke xy")).await));
        assert_eq!(
            token_run(&db, &args("token revoke --device 123456789")).await,
            Ok(Done::say("(nothing matched)"))
        );
        drop_table(&db, "user_token").await;
        assert!(is_fail(&token_run(&db, &args("token list")).await));
    }

    #[test]
    fn doctor_ports_follow_base_port() {
        let ports = |p| -> Vec<u16> { doctor_ports(p).unwrap().iter().map(|x| x.0).collect() };
        assert_eq!(
            ports(21116),
            vec![21114, 21115, 21116, 21117, 21118, 21119, 21120]
        );
        assert_eq!(
            ports(41116),
            vec![41114, 41115, 41116, 41117, 41118, 41119, 41120]
        );
        assert!(doctor_ports(1025).is_none());
        assert!(doctor_ports(65532).is_none());
        assert_eq!(ports(1026)[0], 1024);
        assert_eq!(ports(65531)[6], 65535);
        assert_eq!(doctor_base_port(&args("doctor rd.example.com")), 21116);
        assert_eq!(
            doctor_base_port(&args("doctor rd.example.com --port 41116")),
            41116
        );
    }

    #[tokio::test]
    async fn cluster_commands() {
        let (_d, db) = db().await;
        let db = &db;
        let r = |s: &'static str| async move { cluster_run(db, &args(s)).await };
        let out = r("cluster status").await.unwrap();
        assert!(
            out.lines.iter().any(|l| l.contains("single server")),
            "{:?}",
            out.lines
        );
        qrdeskserver::cluster::store::meta_set(db, qrdeskserver::cluster::net::CURSOR_KEY, "abc:5")
            .await
            .unwrap();
        assert!(r("cluster status")
            .await
            .unwrap()
            .lines
            .iter()
            .any(|l| l.contains("abc:5")));
        r("cluster resync").await.unwrap();
        assert!(r("cluster status")
            .await
            .unwrap()
            .lines
            .iter()
            .any(|l| l.contains("cursor:       (none)")));
        assert!(is_usage(&r("cluster nope").await));
    }

    #[tokio::test]
    async fn relay_commands() {
        let (_dir, db) = db().await;
        let db = &db;
        let r = |a: &'static str| async move { relay_run(db, &args(a)).await };
        assert!(matches!(r("relay list").await, Ok(d) if d.lines[0].contains("no relays")));
        assert!(is_usage(&r("relay add x").await));
        assert!(is_fail(&r("relay add x rd.example.com").await));
        assert!(matches!(r("relay add st [2409::1]:41117").await, Ok(d) if d.notify));
        assert!(is_fail(&r("relay add st b.example.com:41117").await));
        assert!(r("relay addr st b.example.com:41117").await.is_ok());
        assert!(r("relay disable st").await.is_ok());
        let l = r("relay list").await.unwrap();
        assert!(
            l.lines[0].contains("b.example.com:41117") && l.lines[0].contains("disabled"),
            "{:?}",
            l.lines
        );
        assert!(is_fail(&r("relay test 127.0.0.1:9").await));
        assert!(is_fail(&r("relay rm nope").await));
        assert!(r("relay rm st").await.is_ok());
    }

    #[tokio::test]
    async fn ddns_and_whitelist_commands() {
        let (_dir, db) = db().await;
        let sec = || String::new();
        assert!(is_fail(
            &ddns_run(&db, &args("admin-allow add 8.8.8.8"), &sec).await
        ));
        assert!(is_usage(
            &ddns_run(&db, &args("admin-allow add"), &sec).await
        ));
        let r = ddns_run(&db, &args("admin-allow add 192.168.5.9/24 lab desk"), &sec).await;
        assert!(matches!(&r, Ok(d) if d.notify && d.lines[0].contains("192.168.5.0/24")));
        assert!(is_fail(
            &ddns_run(&db, &args("admin-allow add 192.168.5.0/24"), &sec).await
        ));
        let l = qrdeskserver::admin::allow_list(&db).await.unwrap();
        assert_eq!(
            (l[0].0.as_str(), l[0].1.as_str()),
            ("192.168.5.0/24", "lab desk")
        );
        assert!(ddns_run(&db, &args("admin-allow rm 192.168.5.1/24"), &sec)
            .await
            .is_ok());
        assert!(is_fail(
            &ddns_run(&db, &args("admin-allow rm 192.168.5.0/24"), &sec).await
        ));

        assert!(
            matches!(ddns_run(&db, &args("ddns list"), &sec).await, Ok(d) if d.lines[0].contains("no DDNS"))
        );
        assert!(is_fail(&ddns_run(&db, &args("ddns show nope"), &sec).await));
        let c = qrdeskserver::ddns::Config::from_json(
            &serde_json::json!({"name": "252", "provider": "aliyun",
            "v6": {"domains": ["rd.example.com"]}}),
        );
        qrdeskserver::ddns::save(&db, &c).await.unwrap();
        assert!(
            matches!(ddns_run(&db, &args("ddns list"), &sec).await, Ok(d) if d.lines[0].contains("rd.example.com"))
        );
        assert!(
            matches!(ddns_run(&db, &args("ddns show 252"), &sec).await, Ok(d) if d.lines[0].contains("NOT SET"))
        );
        // An empty secret changes nothing; test without a secret fails.
        assert!(is_fail(
            &ddns_run(&db, &args("ddns secret 252"), &sec).await
        ));
        assert!(is_fail(&ddns_run(&db, &args("ddns test 252"), &sec).await));
        assert!(ddns_run(&db, &args("ddns disable 252"), &sec).await.is_ok());
        assert!(
            !qrdeskserver::ddns::by_name(&db, "252")
                .await
                .unwrap()
                .unwrap()
                .enabled
        );
        assert!(ddns_run(&db, &args("ddns update-now 252"), &sec)
            .await
            .is_ok());
        assert!(ddns_run(&db, &args("ddns ifaces"), &sec).await.is_ok());
        assert!(ddns_run(&db, &args("ddns rm 252"), &sec).await.is_ok());
        assert!(is_fail(&ddns_run(&db, &args("ddns rm 252"), &sec).await));
    }
}
