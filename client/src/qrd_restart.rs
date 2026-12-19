//! legacy 1.6.0: remote restart of a FileVault Mac that comes back online by
//! itself.
//!
//! A FileVault Mac restarted the normal way stops at the pre-boot unlock screen,
//! where nothing of ours runs. `fdesetup authrestart` skips that
//! screen once, but even as root it wants the password of a FileVault-enabled user.
//! So the controller types it at restart time and it travels inside the encrypted
//! session; here it is used once and never stored, logged or put on a command line.
//!
//! 1.8 (FileVault restart hardening): arm with `-delayminutes 1`, so fdesetup restarts by itself within a
//! minute even if our own `shutdown -r now` (1.5 s later, after answering the
//! controller) fails; the Mac is never left armed indefinitely. Failures are
//! rate-limited in the root process and the controller only sees one generic error.

use hbb_common::{log, ResultType};
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

lazy_static::lazy_static! {
    static ref FV: Mutex<Option<((bool, bool), Instant)>> = Default::default();
    /// Doc 54: pre-boot SSH unlock (enabled, host public keys), refreshed with `FV`.
    static ref FVSSH: Mutex<Option<(bool, Vec<String>)>> = Default::default();
    static ref LOCKOUT: Mutex<Lockout> = Default::default();
}

/// Auth-restart lockout: this many failures within the window lock auth-restart out.
pub const LOCKOUT_FAILURES: usize = 5;
/// Window in which `LOCKOUT_FAILURES` failures trigger the lockout.
pub const LOCKOUT_WINDOW: Duration = Duration::from_secs(10 * 60);
/// How long auth-restart stays locked out.
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(20 * 60);
/// How long fdesetup gets to answer. No answer is a failure: we never restart
/// without a positive result. Must stay well below the `--server`'s IPC wait.
pub const ARM_WAIT: Duration = Duration::from_secs(15);
/// The user `--server` waits this long for the root service's answer.
pub const SERVICE_WAIT: Duration = Duration::from_secs(30);

/// Reasons the root side reports to the user `--server` (alarm 1004 `info`).
pub const REASON_AUTH_FAILED: &str = "auth_failed";
/// Refused because of the lockout.
pub const REASON_LOCKED: &str = "locked";
/// Auth-restart could not be armed here (not root, or FileVault refused).
pub const REASON_UNAVAILABLE: &str = "unavailable";
/// The only error the controller is told.
pub const ERR_GENERIC: &str = "auth_failed_or_unavailable";

#[derive(Default)]
struct Lockout {
    fails: Vec<Instant>,
    until: Option<Instant>,
}

impl Lockout {
    /// Whether a lockout is running at `now`; an expired one is cleared along
    /// with the failures that led to it.
    fn locked(&mut self, now: Instant) -> bool {
        match self.until {
            Some(u) if now < u => true,
            Some(_) => {
                self.until = None;
                self.fails.clear();
                false
            }
            None => false,
        }
    }

    /// Answers whether this failure started a lockout.
    fn fail(&mut self, now: Instant) -> bool {
        self.fails
            .retain(|t| now.saturating_duration_since(*t) < LOCKOUT_WINDOW);
        self.fails.push(now);
        if self.fails.len() >= LOCKOUT_FAILURES {
            self.fails.clear();
            self.until = Some(now + LOCKOUT_DURATION);
            return true;
        }
        false
    }

    fn succeed(&mut self) {
        self.fails.clear();
    }
}

/// 1.8 (non-blocking login path): the cached value without shelling out; `None` until the
/// background refresher has run once. The login path uses this.
pub fn filevault_cached() -> Option<(bool, bool)> {
    start_filevault_refresher();
    FV.lock().unwrap().map(|(v, _)| v)
}

/// Doc 54: (pre-boot SSH unlock enabled, its host public keys as `"<alg> <base64>"`),
/// `None` until the refresher has run once.
pub fn fvssh_cached() -> Option<(bool, Vec<String>)> {
    start_filevault_refresher();
    FVSSH.lock().unwrap().clone()
}

/// Where macOS keeps the pre-boot copy of sshd's state (doc 54 §9.2):
/// `/System/Volumes/Preboot/<UUID>/var/db/sshd/` holds `sshd-fvunlock.plist`
/// (`Enabled`) and `ssh_host_*_key.pub` (the private keys are only there
/// encrypted). All of it is world-readable; we never touch the private keys.
const PREBOOT: &str = "/System/Volumes/Preboot";

fn read_fvssh() -> (bool, Vec<String>) {
    read_fvssh_in(std::path::Path::new(PREBOOT), |plist| {
        Command::new("/usr/bin/plutil")
            .args(["-extract", "Enabled", "raw", "-o", "-"])
            .arg(plist)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false)
    })
}

/// `read_fvssh` with the Preboot root and the plist check as parameters (tests).
fn read_fvssh_in(
    root: &std::path::Path,
    enabled: impl Fn(&std::path::Path) -> bool,
) -> (bool, Vec<String>) {
    let mut on = false;
    let mut keys: Vec<String> = vec![];
    let Ok(dirs) = std::fs::read_dir(root) else {
        return (false, keys);
    };
    for d in dirs.flatten() {
        let sshd = d.path().join("var/db/sshd");
        let plist = sshd.join("sshd-fvunlock.plist");
        if !plist.is_file() || !enabled(&plist) {
            continue;
        }
        on = true;
        let Ok(files) = std::fs::read_dir(&sshd) else {
            continue;
        };
        let mut names: Vec<_> = files
            .flatten()
            .map(|f| f.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("ssh_host_") && n.ends_with("_key.pub"))
            .collect();
        names.sort();
        for n in names {
            if let Ok(line) = std::fs::read_to_string(sshd.join(&n)) {
                // "<alg> <base64> [comment]" -> "<alg> <base64>"
                let k: Vec<&str> = line.split_whitespace().take(2).collect();
                if k.len() == 2 && k[1].len() < 4096 {
                    let k = k.join(" ");
                    if !keys.contains(&k) {
                        keys.push(k);
                    }
                }
            }
        }
    }
    (on && !keys.is_empty(), keys)
}

/// Refreshes the FileVault state now and every ten minutes, off any login path.
/// Started from `--server` at launch; idempotent.
pub fn start_filevault_refresher() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("filevault-refresh".to_owned())
            .spawn(|| loop {
                *FV.lock().unwrap() = None; // force a fresh read
                let v = filevault();
                log::debug!("qrd_restart: FileVault {:?}", v);
                let ssh = if v.0 { read_fvssh() } else { (false, vec![]) };
                log::debug!(
                    "qrd_restart: pre-boot SSH unlock {} ({} keys)",
                    ssh.0,
                    ssh.1.len()
                );
                *FVSSH.lock().unwrap() = Some(ssh);
                std::thread::sleep(Duration::from_secs(600));
            });
    });
}

/// (FileVault on, authrestart supported). Both work without root (verified).
/// Cached for ten minutes: it shells out, and this runs on every login.
pub fn filevault() -> (bool, bool) {
    if let Some((v, at)) = *FV.lock().unwrap() {
        if at.elapsed() < Duration::from_secs(600) {
            return v;
        }
    }
    let on = Command::new("/usr/bin/fdesetup")
        .arg("isactive")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let auth = on
        && Command::new("/usr/bin/fdesetup")
            .arg("supportsauthrestart")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false);
    let v = (on, auth);
    *FV.lock().unwrap() = Some((v, Instant::now()));
    v
}

/// XML-escapes `s` onto `out` in one pass. QRDesk b33: the old chain of
/// `replace` calls left several unwiped copies of the FileVault password on
/// the heap; this writes straight into the caller's (zeroized) buffer, which
/// must already have room (`xml_escaped_len`) so it never reallocates.
fn xml_escape_into(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

/// Upper bound of `xml_escape_into`'s output (an escape is at most 6 bytes).
fn xml_escaped_len(s: &str) -> usize {
    s.len() * 6
}

#[cfg(test)]
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(xml_escaped_len(s));
    xml_escape_into(&mut out, s);
    out
}

/// Overwrite a secret's bytes before it is dropped.
fn wipe(s: &mut String) {
    zeroize::Zeroize::zeroize(s);
}

#[derive(Debug, PartialEq)]
enum ArmError {
    /// fdesetup rejected the credentials (counts towards the lockout).
    Auth(String),
    /// Could not run fdesetup or it gave no answer in time (does not count).
    Unavailable(String),
}

/// How long to wait for fdesetup's output once it has exited with an error.
const DRAIN_WAIT: Duration = Duration::from_millis(500);

/// Reads a pipe to EOF in a thread; the result arrives on the channel. A
/// grandchild holding the pipe open only delays the thread, never the caller.
fn drain<R: std::io::Read + Send + 'static>(r: Option<R>) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = r {
            let _ = r.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

/// Root only. Arms a one-time unlock and a restart one minute out; validates the
/// credentials. Only fdesetup exiting successfully within `ARM_WAIT` is success.
fn arm(username: &str, password: &str) -> Result<(), ArmError> {
    const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
<plist version=\"1.0\"><dict><key>Username</key><string>";
    const MID: &str = "</string><key>Password</key><string>";
    const TAIL: &str = "</string></dict></plist>";
    // One allocation, sized up front, so no partial copy of the password is
    // left behind by a reallocation; wiped on every path below.
    let mut plist = String::with_capacity(
        HEAD.len() + MID.len() + TAIL.len() + xml_escaped_len(username) + xml_escaped_len(password),
    );
    plist.push_str(HEAD);
    xml_escape_into(&mut plist, username);
    plist.push_str(MID);
    xml_escape_into(&mut plist, password);
    plist.push_str(TAIL);
    let mut child = Command::new("/usr/bin/fdesetup")
        .args(["authrestart", "-inputplist", "-delayminutes", "1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            wipe(&mut plist);
            ArmError::Unavailable(format!("fdesetup: {e}"))
        })?;
    let write = child
        .stdin
        .take()
        .map(|mut i| i.write_all(plist.as_bytes()))
        .unwrap_or(Ok(()));
    wipe(&mut plist);
    if let Err(e) = write {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ArmError::Unavailable(format!("fdesetup stdin: {e}")));
    }
    // fdesetup -delayminutes spawns `shutdown -r +1`, which inherits these
    // pipes and holds them open until the Mac goes down. Reading them to EOF
    // (wait_with_output) therefore blocked for a minute after fdesetup had
    // already succeeded, the user --server gave up after SERVICE_WAIT and the
    // controller saw an error while the Mac restarted anyway (mac-3,
    // 2026-12-06 12:27). Read them in threads and only wait briefly.
    let out_rx = drain(child.stdout.take());
    let err_rx = drain(child.stderr.take());
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() < ARM_WAIT => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ArmError::Unavailable(format!(
                    "fdesetup gave no answer within {ARM_WAIT:?}"
                )));
            }
            Err(e) => return Err(ArmError::Unavailable(format!("fdesetup: {e}"))),
        }
    }
    let status = child
        .wait()
        .map_err(|e| ArmError::Unavailable(format!("fdesetup: {e}")))?;
    if status.success() {
        return Ok(());
    }
    let stderr = err_rx.recv_timeout(DRAIN_WAIT).unwrap_or_default();
    let stdout = out_rx.recv_timeout(DRAIN_WAIT).unwrap_or_default();
    // e.g. "Error: Authentication failed.". Never echo stdin back.
    let msg = String::from_utf8_lossy(&stderr)
        .lines()
        .chain(String::from_utf8_lossy(&stdout).lines())
        .map(|l| l.trim().to_owned())
        .find(|l| !l.is_empty())
        .unwrap_or_else(|| format!("fdesetup exit {:?}", status.code()));
    Err(ArmError::Auth(msg))
}

/// Root only: arm, then restart a moment later so the caller can answer first.
/// The error is a reason code (`REASON_*`); details stay in this machine's log.
pub fn run_as_root(mut username: String, mut password: String) -> Result<(), String> {
    if !crate::platform::is_root() {
        wipe(&mut password);
        wipe(&mut username);
        return Err(REASON_UNAVAILABLE.to_owned());
    }
    if LOCKOUT.lock().unwrap().locked(Instant::now()) {
        wipe(&mut password);
        wipe(&mut username);
        log::warn!("qrd_restart: refused, locked out after repeated failures");
        return Err(REASON_LOCKED.to_owned());
    }
    let r = arm(&username, &password);
    wipe(&mut password);
    match r {
        Ok(()) => {
            LOCKOUT.lock().unwrap().succeed();
            log::info!("qrd_restart: one-time FileVault unlock armed for {username}, restarting");
            wipe(&mut username);
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(1500));
                match Command::new("/sbin/shutdown").args(["-r", "now"]).status() {
                    Ok(s) if s.success() => {}
                    other => log::error!("qrd_restart: shutdown -r failed: {other:?}"),
                }
            });
            Ok(())
        }
        Err(ArmError::Unavailable(e)) => {
            log::warn!("qrd_restart: not armed, not restarting: {e}");
            wipe(&mut username);
            Err(REASON_UNAVAILABLE.to_owned())
        }
        Err(ArmError::Auth(e)) => {
            let locked = LOCKOUT.lock().unwrap().fail(Instant::now());
            log::warn!("qrd_restart: arming failed for {username}: {e}");
            wipe(&mut username);
            if locked {
                log::warn!(
                    "qrd_restart: {LOCKOUT_FAILURES} failures within {LOCKOUT_WINDOW:?}, locked for {LOCKOUT_DURATION:?}"
                );
            }
            Err(REASON_AUTH_FAILED.to_owned())
        }
    }
}

/// From the connection: do it here when root (login window), otherwise hand it to
/// the root service over the protected `_service` channel.
pub async fn request(username: String, password: String) -> ResultType<Result<(), String>> {
    if crate::platform::is_root() {
        return Ok(tokio_blocking(move || run_as_root(username, password)).await);
    }
    let mut conn = crate::ipc::connect_service(3000).await?;
    let data = crate::ipc::Data::QrdAuthRestart {
        username: crate::ipc::Secret(username),
        password: crate::ipc::Secret(password),
    };
    let sent = conn.send_secret(&data).await;
    drop(data);
    sent?;
    // fdesetup can take a few seconds to verify the password.
    match conn.next_timeout(SERVICE_WAIT.as_millis() as u64).await? {
        Some(crate::ipc::Data::QrdAuthRestartResult { ok: true, .. }) => Ok(Ok(())),
        Some(crate::ipc::Data::QrdAuthRestartResult { error, .. }) => Ok(Err(error)),
        Some(other) => Ok(Err(format!(
            "unexpected answer from service: {:?}",
            std::mem::discriminant(&other)
        ))),
        None => Ok(Err("no answer from service".to_owned())),
    }
}

/// Runs `f` on the blocking pool; a panic or cancellation becomes an error.
async fn tokio_blocking<F: FnOnce() -> Result<(), String> + Send + 'static>(
    f: F,
) -> Result<(), String> {
    hbb_common::tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preboot_ssh_keys_are_read_without_the_private_parts() {
        let root = std::env::temp_dir().join(format!("qrd-preboot-{}", std::process::id()));
        let sshd = root.join("2ED92251-0000/var/db/sshd");
        std::fs::create_dir_all(&sshd).unwrap();
        std::fs::write(sshd.join("sshd-fvunlock.plist"), "x").unwrap();
        std::fs::write(
            sshd.join("ssh_host_ed25519_key.pub"),
            "ssh-ed25519 AAAAC3Nz host\n",
        )
        .unwrap();
        std::fs::write(sshd.join("ssh_host_rsa_key.pub"), "ssh-rsa AAAAB3Nz\n").unwrap();
        std::fs::write(sshd.join("ssh_host_ed25519_key.enc"), "secret").unwrap();
        std::fs::create_dir_all(root.join("Cryptexes")).unwrap();
        let (on, keys) = read_fvssh_in(&root, |_| true);
        assert!(on);
        assert_eq!(keys, vec!["ssh-ed25519 AAAAC3Nz", "ssh-rsa AAAAB3Nz"]);
        // Not enabled: nothing is reported.
        assert_eq!(read_fvssh_in(&root, |_| false), (false, vec![]));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(read_fvssh_in(&root, |_| true), (false, vec![]));
    }

    #[test]
    fn lockout_after_five_failures_for_twenty_minutes() {
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for i in 0..LOCKOUT_FAILURES - 1 {
            assert!(!l.locked(t0));
            assert!(!l.fail(t0 + Duration::from_secs(i as u64 * 60)));
        }
        let t = t0 + Duration::from_secs(5 * 60);
        assert!(l.fail(t));
        assert!(l.locked(t + LOCKOUT_DURATION - Duration::from_secs(1)));
        assert!(!l.locked(t + LOCKOUT_DURATION));
        // The slate is clean after the lockout ends.
        assert!(!l.fail(t + LOCKOUT_DURATION));
    }

    #[test]
    fn lockout_window_slides_and_success_resets() {
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for i in 0..LOCKOUT_FAILURES - 1 {
            l.fail(t0 + Duration::from_secs(i as u64));
        }
        // The earlier failures have aged out of the 10-minute window.
        assert!(!l.fail(t0 + LOCKOUT_WINDOW + Duration::from_secs(10)));
        assert!(!l.locked(t0 + LOCKOUT_WINDOW + Duration::from_secs(10)));
        let mut l = Lockout::default();
        for i in 0..LOCKOUT_FAILURES - 1 {
            l.fail(t0 + Duration::from_secs(i as u64));
        }
        l.succeed();
        assert!(!l.fail(t0 + Duration::from_secs(30)));
    }

    #[test]
    fn timeouts_nest() {
        // Root answers before the --server gives up, which answers before the
        // controller's dialog (50 s) stops waiting.
        assert!(ARM_WAIT + Duration::from_secs(5) < SERVICE_WAIT);
        assert!(SERVICE_WAIT + Duration::from_secs(10) < Duration::from_secs(50));
    }

    /// A grandchild that keeps the pipe open (fdesetup's delayed `shutdown`)
    /// must not hold up the answer once the child itself has exited.
    #[test]
    fn exit_is_seen_while_a_grandchild_holds_the_pipe() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 20 & echo armed; exit 3"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = drain(child.stdout.take());
        let _err = drain(child.stderr.take());
        let t = Instant::now();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(3));
        // the output is not complete (sleep holds the pipe): we give up quickly
        assert!(out.recv_timeout(DRAIN_WAIT).is_err());
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    #[test]
    fn escaping_and_wipe() {
        assert_eq!(xml_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        let mut s = "secret".to_owned();
        wipe(&mut s);
        assert!(s.is_empty());
    }
}
