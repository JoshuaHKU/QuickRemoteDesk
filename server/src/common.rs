//! Shared by the ID server, the relay and the command line: reading settings
//! (arguments, environment, configuration file), the server key pair and small
//! helpers.
//!
//! ID 服务器、中继和命令行共用：读取设置（参数、环境变量、配置文件）、服务器密钥对，
//! 以及一些小工具。

use clap::App;
use hbb_common::{
    anyhow::{Context, Result},
    log, ResultType,
};
use ini::Ini;
use sodiumoxide::crypto::sign;
use std::{
    io::prelude::*,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Instant, SystemTime},
};

/// Parses a bind-address option: empty (after trimming) means "all
/// addresses" (`None`); anything else must be a valid IP address.
pub fn parse_bind_address(value: &str) -> Result<Option<IpAddr>> {
    let value = value.trim();
    if value.is_empty() {
        Ok(None)
    } else {
        value
            .parse()
            .with_context(|| format!("Invalid bind address: {value}"))
            .map(Some)
    }
}

/// A TCP listener on `port`, on `bind_addr` if given, else on every address.
pub async fn listen_tcp(
    bind_addr: Option<IpAddr>,
    port: u16,
) -> ResultType<hbb_common::tokio::net::TcpListener> {
    if let Some(bind_addr) = bind_addr {
        hbb_common::tcp::new_listener(SocketAddr::new(bind_addr, port), true).await
    } else {
        hbb_common::tcp::listen_any(port).await
    }
}

/// Where the runtime console needs its own listener: `127.0.0.1:port` when
/// `bind_addr` is a specific address other than 127.0.0.1, else `None` (the
/// main listener already accepts loopback connections).
pub fn console_addr(bind_addr: Option<IpAddr>, port: u16) -> Option<SocketAddr> {
    let bind_addr = bind_addr?;
    if bind_addr.is_unspecified() || bind_addr == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return None;
    }
    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

/// The runtime console (check_cmd) is reached via 127.0.0.1, so when the bind
/// address does not already accept connections to 127.0.0.1 (it is neither the
/// any-address nor 127.0.0.1 itself), the console gets a dedicated listener
/// there; it is never bound to the external bind address.
pub async fn listen_console(
    bind_addr: Option<IpAddr>,
    port: u16,
) -> ResultType<Option<hbb_common::tokio::net::TcpListener>> {
    match console_addr(bind_addr, port) {
        Some(addr) => {
            let listener = hbb_common::tcp::new_listener(addr, true).await?;
            log::info!("Listening on tcp {} for the console", addr);
            Ok(Some(listener))
        }
        None => Ok(None),
    }
}

/// Accepts on `listener`, or never completes when there is none (so it can sit
/// in a `select!` arm unconditionally).
pub async fn accept_or_pending(
    listener: Option<&hbb_common::tokio::net::TcpListener>,
) -> std::io::Result<(hbb_common::tokio::net::TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// An instant one hour in the past (or now, if the clock cannot go back that
/// far): a timestamp that already counts as expired.
#[allow(dead_code)]
pub(crate) fn get_expired_time() -> Instant {
    let now = Instant::now();
    now.checked_sub(std::time::Duration::from_secs(3600))
        .unwrap_or(now)
}

/// Resolves `host` (`host:port`, or a bare host with port 0) to its first
/// address; a failure is logged with `name` as the label and returned.
#[allow(dead_code)]
pub(crate) fn test_if_valid_server(host: &str, name: &str) -> ResultType<SocketAddr> {
    use std::net::ToSocketAddrs;
    let res = if host.contains(':') {
        host.to_socket_addrs()?.next().context("")
    } else {
        format!("{}:{}", host, 0)
            .to_socket_addrs()?
            .next()
            .context("")
    };
    if res.is_err() {
        log::error!("Invalid {} {}: {:?}", name, host, res);
    }
    res
}

/// The comma-separated entries of `s` that resolve, logged under `tag`.
#[allow(dead_code)]
pub(crate) fn get_servers(s: &str, tag: &str) -> Vec<String> {
    let servers: Vec<String> = s
        .split(',')
        .filter(|x| !x.is_empty() && test_if_valid_server(x, tag).is_ok())
        .map(|x| x.to_owned())
        .collect();
    log::info!("{}={:?}", tag, servers);
    servers
}

#[allow(dead_code)]
#[inline]
fn arg_name(name: &str) -> String {
    name.to_uppercase().replace('_', "-")
}

#[allow(dead_code)]
/// The upstream rustdesk-server release this fork is based on.
pub const UPSTREAM_VERSION: &str = "1.1.17";

/// Sets option `name` for this process (as the environment variable
/// `NAME-WITH-DASHES`), where `get_arg*` will find it.
#[inline]
pub fn set_arg(name: &str, value: &str) {
    std::env::set_var(arg_name(name), value);
}

/// Hooks around option loading, installed by QRDeskServer's `main` (the
/// relay compiles this file on its own and has none): see `svcconfig`.
#[allow(dead_code)]
pub struct ArgHooks {
    /// Before anything is loaded: the environment as the service file left it.
    pub before: fn(),
    /// A name from `.env`: whether to set it.
    pub env_file: fn(&str) -> bool,
    /// A name from `--config` or the command line.
    pub service: fn(&str),
    /// After everything else.
    pub after: fn(),
}

#[allow(dead_code)]
pub static ARG_HOOKS: std::sync::OnceLock<ArgHooks> = std::sync::OnceLock::new();

/// Parses the command line (`args` in clap usage syntax) and loads options
/// into the environment: `.env` in the working directory first, then the file
/// given by `--config`, then the command-line values, each overriding the last.
///
/// b51 (doc 33 §9.4): `.env` no longer overrides what the service file put
/// in the environment (it used to: `.env` sets the dashed name, which
/// `get_arg_opt` finds first). The console's settings (`svcconfig`) are
/// applied last, for names the service file and command line leave unset.
#[allow(dead_code)]
pub fn init_args(args: &str, name: &str, about: &str) {
    // LOCAL FORK (legacy 1.6.0): our version tracks QRDesk; say which upstream
    // rustdesk-server it is built on.
    let version: &'static str = Box::leak(
        format!(
            "{} (rustdesk-server {})",
            crate::version::VERSION,
            UPSTREAM_VERSION
        )
        .into_boxed_str(),
    );
    let matches = App::new(name)
        .version(version)
        .author("QuickRemoteDesk Ltd")
        .about(about)
        .args_from_usage(args)
        .get_matches();
    let hooks = ARG_HOOKS.get();
    if let Some(h) = hooks {
        (h.before)();
    }
    if let Ok(v) = Ini::load_from_file(".env") {
        if let Some(section) = v.section(None::<String>) {
            section.iter().for_each(|(k, v)| {
                if hooks.map_or(true, |h| (h.env_file)(k)) {
                    set_arg(k, v)
                }
            });
        }
    }
    if let Some(config) = matches.value_of("config") {
        if let Ok(v) = Ini::load_from_file(config) {
            if let Some(section) = v.section(None::<String>) {
                section.iter().for_each(|(k, v)| {
                    if let Some(h) = hooks {
                        (h.service)(k);
                    }
                    set_arg(k, v)
                });
            }
        }
    }
    for (k, v) in matches.args {
        if let Some(v) = v.vals.first() {
            if let Some(h) = hooks {
                (h.service)(k);
            }
            set_arg(k, &v.to_string_lossy());
        }
    }
    if let Some(h) = hooks {
        (h.after)();
    }
}

/// Option `name` from the environment, matched case-insensitively and with `_`
/// or `-`; `None` if unset.
#[allow(dead_code)]
pub fn get_arg_opt(name: &str) -> Option<String> {
    let dashed = arg_name(name);
    let underscored = dashed.replace('-', "_");
    let lower_dashed = dashed.to_lowercase();
    let lower_underscored = underscored.to_lowercase();
    for alias in [&dashed, &underscored, &lower_dashed, &lower_underscored] {
        if let Ok(value) = std::env::var(alias) {
            return Some(value);
        }
    }
    let mut aliases = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.into_string().ok()?;
            if arg_name(&key) == dashed {
                Some((key, value.into_string().ok()?))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    aliases.sort_by(|a, b| a.0.cmp(&b.0));
    aliases.into_iter().next().map(|(_, value)| value)
}

/// Option `name`, or `""` if unset.
#[allow(dead_code)]
#[inline]
pub fn get_arg(name: &str) -> String {
    get_arg_or(name, "".to_owned())
}

/// Option `name`, or `default` if unset.
#[allow(dead_code)]
#[inline]
pub fn get_arg_or(name: &str, default: String) -> String {
    get_arg_opt(name).unwrap_or(default)
}

/// Seconds since the Unix epoch (0 if the clock is before it).
#[allow(dead_code)]
#[inline]
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|x| x.as_secs())
        .unwrap_or_default()
}

/// The server's signing key from `id_ed25519` in the working directory, with
/// its base64 public key. If the file is missing (after waiting `wait` ms for
/// another process to create it), a new pair is generated and written to
/// `id_ed25519` / `id_ed25519.pub`. A malformed key file exits the process;
/// if nothing can be read or written, returns `("", None)`.
pub fn gen_sk(wait: u64) -> (String, Option<sign::SecretKey>) {
    let sk_file = "id_ed25519";
    if wait > 0 && !std::path::Path::new(sk_file).exists() {
        std::thread::sleep(std::time::Duration::from_millis(wait));
    }
    if let Ok(mut file) = std::fs::File::open(sk_file) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            let contents = contents.trim();
            let sk = base64::decode(contents).unwrap_or_default();
            if sk.len() == sign::SECRETKEYBYTES {
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                let pk = base64::encode(&tmp[sign::SECRETKEYBYTES / 2..]);
                log::info!("Private key comes from {}", sk_file);
                return (pk, Some(sign::SecretKey(tmp)));
            } else {
                // don't use log here, since it is async
                println!("Fatal error: malformed private key in {sk_file}.");
                std::process::exit(1);
            }
        }
    } else {
        let gen_func = || {
            let (tmp, sk) = sign::gen_keypair();
            (base64::encode(tmp), sk)
        };
        let (mut pk, mut sk) = gen_func();
        for _ in 0..300 {
            if !pk.contains('/') && !pk.contains(':') {
                break;
            }
            (pk, sk) = gen_func();
        }
        let pub_file = format!("{sk_file}.pub");
        if let Ok(mut f) = std::fs::File::create(&pub_file) {
            f.write_all(pk.as_bytes()).ok();
            match write_secret_new(
                std::path::Path::new(sk_file),
                base64::encode(&sk).as_bytes(),
            ) {
                Ok(()) => {
                    log::info!("Private/public key written to {}/{}", sk_file, pub_file);
                    log::debug!("Public key: {}", pk);
                    return (pk, Some(sk));
                }
                Err(e) => log::error!("cannot write {sk_file}: {e}"),
            }
        }
    }
    ("".to_owned(), None)
}

/// Doc 46 S-B02: writes a new secret file: created by this call (never an
/// existing file, nor through a symlink planted there), mode 0600 from the
/// start on Unix (not chmod'ed afterwards, so it is never readable by others
/// even for a moment, whatever the umask), and synced before it counts as
/// written. A failed write removes the partial file.
pub(crate) fn write_secret_new(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    let r = f.write_all(data).and_then(|_| f.sync_all());
    if r.is_err() {
        drop(f);
        std::fs::remove_file(path).ok();
    }
    r
}

/// Completes when the process receives SIGTERM, SIGINT or SIGQUIT.
#[cfg(unix)]
pub async fn listen_signal() -> Result<()> {
    use hbb_common::tokio;
    use hbb_common::tokio::signal::unix::{signal, SignalKind};

    tokio::spawn(async {
        let mut s = signal(SignalKind::terminate())?;
        let terminate = s.recv();
        let mut s = signal(SignalKind::interrupt())?;
        let interrupt = s.recv();
        let mut s = signal(SignalKind::quit())?;
        let quit = s.recv();

        tokio::select! {
            _ = terminate => {
                log::info!("signal terminate");
            }
            _ = interrupt => {
                log::info!("signal interrupt");
            }
            _ = quit => {
                log::info!("signal quit");
            }
        }
        Ok(())
    })
    .await?
}

/// Never completes (no Unix signals on this platform).
#[cfg(not(unix))]
pub async fn listen_signal() -> Result<()> {
    let () = std::future::pending().await;
    unreachable!();
}

/// LOCAL FORK (legacy 1.8.0): the running service's PID, in its working directory.
/// `QRDesk-utils` reads it to send SIGUSR1 after changing accounts.
#[allow(dead_code)]
pub const PID_FILE: &str = "QRDeskServer.pid";

// LOCAL FORK (legacy 1.8.0): upstream's daily `check_software_update` is gone. It
// posted a host fingerprint to the upstream vendor's version API and compared
// against upstream's version numbers, which mean nothing for this fork.

/// `TRUSTED_PROXIES`: comma/space separated IPs or CIDRs (as for QRDeskServer).
pub fn trusted_proxies() -> Vec<ipnetwork::IpNetwork> {
    crate::common::get_arg("TRUSTED_PROXIES")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|x| !x.is_empty())
        .filter_map(|x| x.parse().ok())
        .collect()
}

/// The client address of a WebSocket connection (relay leg or signalling) from `peer`: `X-Real-IP`,
/// else the rightmost `X-Forwarded-For` entry -- but only when `peer` is in
/// `trusted`; otherwise, and when the headers hold no address, `peer` itself.
pub fn ws_client_ip(
    peer: IpAddr,
    real_ip: Option<&str>,
    xff: Option<&str>,
    trusted: &[ipnetwork::IpNetwork],
) -> IpAddr {
    let canon = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(peer),
        v4 => v4,
    };
    if !trusted.iter().any(|n| n.contains(canon)) {
        return peer;
    }
    real_ip
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .or_else(|| {
            xff.and_then(|v| {
                v.split(',')
                    .filter_map(|x| x.trim().parse::<IpAddr>().ok())
                    .next_back()
            })
        })
        .unwrap_or(peer)
}

/// Doc 29 (29b C1): whether loopback connections to the signalling (41115)
/// and relay (41117) ports are taken as runtime console commands
/// (`QRD_RUNTIME_CONSOLE`, default `N`). When off they are served like any
/// other connection; the admin console and QRDesk-utils cover what the
/// runtime console was used for.
pub fn runtime_console_enabled() -> bool {
    matches!(
        get_arg_or("QRD_RUNTIME_CONSOLE", "N".to_owned())
            .trim()
            .to_ascii_uppercase()
            .as_str(),
        "Y" | "YES" | "1" | "TRUE" | "ON"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Doc 46 S-B02: the secret file is new, 0600 from the start, and an
    /// existing file (or a link planted in its place) is never written.
    #[test]
    fn secret_file_is_created_private_and_never_reused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("id_ed25519");
        write_secret_new(&p, b"secret").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Already there: refused, contents untouched.
        assert!(write_secret_new(&p, b"other").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"secret");
        #[cfg(unix)]
        {
            let target = dir.path().join("target");
            std::fs::write(&target, b"keep").unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(write_secret_new(&link, b"x").is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        }
    }

    #[test]
    fn argument_names_ignore_case_and_separator() {
        let aliases = [
            "RUSTDESK-CONFIG-ALIAS-TEST",
            "RUSTDESK_CONFIG_ALIAS_TEST",
            "rustdesk-config-alias-test",
            "rustdesk_config_alias_test",
            "RustDesk_Config-Alias_Test",
        ];
        for alias in aliases {
            std::env::remove_var(alias);
        }
        for alias in aliases {
            std::env::set_var(alias, alias);
            assert_eq!(get_arg("RUSTDESK_CONFIG_ALIAS_TEST"), alias);
            std::env::remove_var(alias);
        }
        set_arg("rustdesk_config_alias_test", "normalized");
        assert_eq!(
            std::env::var("RUSTDESK-CONFIG-ALIAS-TEST").unwrap(),
            "normalized"
        );
        std::env::set_var("RUSTDESK_CONFIG_ALIAS_TEST", "inherited");
        set_arg("rustdesk-config-alias-test", "higher-priority");
        assert_eq!(get_arg("rustdesk_config_alias_test"), "higher-priority");
        std::env::remove_var("RUSTDESK-CONFIG-ALIAS-TEST");
        std::env::remove_var("RUSTDESK_CONFIG_ALIAS_TEST");
    }

    #[test]
    fn parses_bind_address() {
        assert_eq!(parse_bind_address("").unwrap(), None);
        assert_eq!(
            parse_bind_address("127.0.0.1").unwrap(),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            parse_bind_address("::1").unwrap(),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert!(parse_bind_address("not-an-ip").is_err());
    }

    #[hbb_common::tokio::test]
    async fn tcp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let listener = listen_tcp(Some(bind_addr), 0).await.unwrap();
        assert_eq!(listener.local_addr().unwrap().ip(), bind_addr);
    }

    #[test]
    fn console_addr_only_when_bind_does_not_cover_ipv4_localhost() {
        for bind_addr in [
            None,
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ] {
            assert_eq!(console_addr(bind_addr, 21117), None);
        }
        for bind_addr in [
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            Some("2001:db8::1".parse().unwrap()),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            assert_eq!(
                console_addr(bind_addr, 21117),
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21117))
            );
        }
    }

    #[hbb_common::tokio::test]
    async fn console_listener_binds_ipv4_localhost() {
        let listener = listen_console(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            listener.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(listen_console(None, 0).await.unwrap().is_none());
        assert!(listen_console(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
            .await
            .unwrap()
            .is_none());
    }
}
