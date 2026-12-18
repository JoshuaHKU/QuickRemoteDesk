//! Which program asks, for the question to the user (doc 38 B.9). A hint only: another
//! program of this user could pretend to be it.

use hbb_common::sysinfo::{Pid, System};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Program {
    pub pid: u32,
    pub path: String,
    /// What "remember" stands for; `None` when this program cannot be remembered.
    pub key: Option<String>,
}

/// These run whatever script they are given, so remembering one would let any script in.
const INTERPRETERS: &[&str] = &[
    "node",
    "nodejs",
    "deno",
    "bun",
    "npx",
    "uv",
    "uvx",
    "ruby",
    "perl",
    "php",
    "java",
    "javaw",
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "env",
    "cmd",
    "powershell",
    "pwsh",
    "osascript",
    "wscript",
    "cscript",
    "conhost",
    "rundll32",
    "busybox",
    "tmux",
    "screen",
    "ssh",
    "sshd",
    "systemd",
    "init",
    "launchd",
    "explorer",
    "sudo",
    // Launchers: they start whatever command line they are given (doc 46 MCP-01).
    "xargs",
    "find",
    "nice",
    "ionice",
    "nohup",
    "setsid",
    "timeout",
    "stdbuf",
    "flock",
    "watch",
    "script",
    "taskset",
    "chrt",
    "arch",
    "caffeinate",
    "strace",
    "ltrace",
    "gdb",
    "lldb",
    "chroot",
    "unshare",
    "nsenter",
    "su",
    "doas",
    "pkexec",
    "runas",
    "systemd-run",
    "docker",
    "podman",
    "wsl",
    "git",
    "make",
    "gmake",
    "cargo",
    "npm",
    "pnpm",
    "yarn",
    "bunx",
    "pipx",
    "py",
    "tsx",
    "ts-node",
    "mshta",
    "forfiles",
    "wmic",
    "msbuild",
];

/// The file is a script host: remembering it would let in every script it runs.
fn is_interpreter(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    // python3.12, ruby3.2, node20 ...
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    base.starts_with("python") || INTERPRETERS.contains(&base) || INTERPRETERS.contains(&name)
}

fn exe_of(pid: u32) -> Option<(PathBuf, Option<u32>)> {
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    if !sys.refresh_process(pid) {
        return None;
    }
    let p = sys.process(pid)?;
    Some((p.exe().to_owned(), p.parent().map(|p| p.as_u32())))
}

/// The program that started process `pid`.
pub fn parent_of(pid: u32) -> Option<Program> {
    let parent = exe_of(pid)?.1?;
    let (path, _) = exe_of(parent)?;
    let key = if path.as_os_str().is_empty() || is_interpreter(&path) {
        None
    } else {
        trust_key(&path)
    };
    Some(Program {
        pid: parent,
        path: path.to_string_lossy().into_owned(),
        key,
    })
}

#[cfg(target_os = "macos")]
fn trust_key(path: &Path) -> Option<String> {
    let run = |args: &[&str]| {
        std::process::Command::new("/usr/bin/codesign")
            .args(args)
            .arg(path)
            .output()
            .ok()
            .filter(|o| o.status.success())
    };
    run(&["--verify", "--strict"])?;
    let info = run(&["-dv"])?;
    let info = String::from_utf8_lossy(&info.stderr).into_owned();
    let field = |name: &str| info.lines().find_map(|l| l.strip_prefix(name));
    // An ad-hoc signature says nothing about who made it.
    let team = field("TeamIdentifier=").filter(|t| *t != "not set")?;
    Some(format!(
        "{team}|{}|{}",
        field("Identifier=")?,
        path.display()
    ))
}

#[cfg(windows)]
fn trust_key(path: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    // The path travels in the environment, so that nothing in it is read as a command.
    let root = std::env::var("SystemRoot").unwrap_or("C:\\Windows".to_owned());
    let out = std::process::Command::new(format!(
        "{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    ))
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$s = Get-AuthenticodeSignature -LiteralPath $env:QRD_MCP_PATH; if ($s.Status -eq 'Valid') { $s.SignerCertificate.Thumbprint }",
    ])
    .env("QRD_MCP_PATH", path)
    .creation_flags(winapi::um::winbase::CREATE_NO_WINDOW)
    .output()
    .ok()?;
    let signer = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!signer.is_empty()).then(|| format!("{signer}|{}", path.display()))
}

/// A program that only root can have put there.
#[cfg(target_os = "linux")]
fn trust_key(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let path = std::fs::canonicalize(path).ok()?;
    path.ancestors()
        .all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
        .then(|| path.display().to_string())
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn trust_key(_: &Path) -> Option<String> {
    None
}

/// Linux: the package was upgraded while this process ran; the other side, started from the
/// new file, would not recognise it (doc 38 B.8).
pub fn self_replaced() -> bool {
    #[cfg(target_os = "linux")]
    return replaced(std::process::id());
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(target_os = "linux")]
pub fn replaced(pid: u32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qrd_mcp_interpreters_are_not_remembered() {
        for p in [
            "/usr/bin/python3.12",
            "/usr/bin/node",
            "/opt/node-20",
            "/bin/bash",
            "/usr/bin/Python",
            "pwsh.exe",
            "/usr/bin/xargs",
            "/usr/bin/find",
            "/usr/bin/nohup",
            "/usr/bin/timeout",
            "/usr/bin/setsid",
            "/usr/bin/stdbuf",
            "/usr/bin/sudo",
            "/usr/bin/pkexec",
            "/usr/bin/systemd-run",
            "/usr/local/bin/docker",
            "/usr/bin/git",
            "/usr/bin/make",
            "/home/u/.cargo/bin/cargo",
            "/usr/local/bin/npm",
            "/usr/local/bin/npx",
            "WSL.EXE",
            "MSHTA.exe",
            "forfiles.exe",
            "WMIC.exe",
            "MSBuild.exe",
        ] {
            assert!(is_interpreter(Path::new(p)), "{p}");
        }
        for p in [
            "/Applications/Claude.app/Contents/MacOS/Claude",
            "/usr/bin/codium",
            "/usr/bin/finder-helper",
            "/usr/bin/gitk-viewer",
        ] {
            assert!(!is_interpreter(Path::new(p)), "{p}");
        }
    }

    #[test]
    fn qrd_mcp_parent_is_found() {
        // Whatever runs the tests.
        let p = parent_of(std::process::id()).unwrap();
        assert!(p.pid > 0 && !p.path.is_empty(), "{p:?}");
    }
}
