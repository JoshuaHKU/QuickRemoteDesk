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
    io::{prelude::*, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::{Duration, Instant, SystemTime},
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

/// How soon a port that could not be opened is tried again.
pub const PORT_RETRY: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 5000 });

/// While it stays shut the log says so again this often.
#[allow(dead_code)]
const PORT_REMIND: Duration = Duration::from_secs(1800);

/// Opens a port, trying again until it works: another program may have it for a while when this
/// one starts. The log gets a line when that begins, one every [`PORT_REMIND`] and one when it is
/// over. Meant to be dropped at any time, a stop of the service included; it holds nothing while
/// it waits.
///
/// 打开端口，打不开就隔一会儿再试，直到成功：启动时端口可能被别的程序暂时占用。日志在第一次失败和
/// 最后成功时各写一行，一直打不开时每 [`PORT_REMIND`] 再写一行。随时可以丢弃（停止服务时就是这样），
/// 等待期间不占用任何资源。
#[allow(dead_code)]
pub async fn open_port<T, E, F>(what: &str, open: impl FnMut() -> F) -> T
where
    E: std::fmt::Display,
    F: std::future::Future<Output = std::result::Result<T, E>>,
{
    open_port_with(open, PORT_REMIND, |waited| match waited {
        Ok(d) => log::info!("{what} is open now, after {} s", d.as_secs()),
        Err(e) => log::error!(
            "{what} cannot be opened, trying again every {} s: {e}",
            PORT_RETRY.as_secs()
        ),
    })
    .await
}

/// [`open_port`], telling `say` of the first failure, of another every `remind`, and after them
/// of the success.
async fn open_port_with<T, E, F>(
    mut open: impl FnMut() -> F,
    remind: Duration,
    mut say: impl FnMut(std::result::Result<Duration, E>),
) -> T
where
    F: std::future::Future<Output = std::result::Result<T, E>>,
{
    let mut since = None;
    let mut said = Instant::now();
    loop {
        match open().await {
            Ok(x) => {
                if let Some(t) = since {
                    say(Ok(Instant::now().duration_since(t)));
                }
                return x;
            }
            Err(e) if since.is_none() || said.elapsed() >= remind => {
                said = Instant::now();
                since.get_or_insert(said);
                say(Err(e));
            }
            Err(_) => {}
        }
        hbb_common::tokio::time::sleep(PORT_RETRY).await;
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
    now.checked_sub(Duration::from_secs(3600)).unwrap_or(now)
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

/// Version and build time, for `--version` of the relay and the tools. All three programs are
/// built together, so `upgrade.sh` sees from the time whether they belong together.
pub fn version_text() -> String {
    format!(
        "{} (built {})",
        crate::version::VERSION,
        crate::version::BUILD_DATE
    )
}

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
            "{} (built {}, rustdesk-server {})",
            crate::version::VERSION,
            crate::version::BUILD_DATE,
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
/// its base64 public key. If there is none, a new pair is made, after up to
/// `wait` ms in which another process may do so: see [`sk_at`].
///
/// Ends the process if there is no key to be had, so that nobody goes on
/// with an empty public key: the relay would take that for "no key check".
///
/// 工作目录里 `id_ed25519` 的签名密钥和它的 base64 公钥；没有就新建（先等最多 `wait`
/// 毫秒，让另一个进程建），见 [`sk_at`]。拿不到密钥就结束进程，绝不带着空公钥继续：
/// 中继会把空公钥当成“不核对”。
pub fn gen_sk(wait: u64) -> (String, Option<sign::SecretKey>) {
    match sk_at(Path::new("id_ed25519"), wait) {
        Ok((pk, sk)) => (pk, Some(sk)),
        Err(e) => {
            // don't use log here, since it is async
            println!("Fatal error: {e}.");
            std::process::exit(1);
        }
    }
}

/// How often to look for the key that another process makes.
const KEY_POLL: Duration = Duration::from_millis(200);

/// Reads the private key `file`, or makes a new pair if neither it nor its
/// `.pub` is there.
///
/// Files that exist are never written, replaced or given other permissions.
/// The private key comes first, and only one process can put it there; the
/// others read that one. `.pub` always follows from the private key that is
/// in place, so the two are a pair whoever writes it. A power cut between the
/// two leaves only the private key, and the next start adds `.pub`.
///
/// The relay waits, as the server must be the one to make the key: a server
/// that finds a key but no database takes that for a lost database and does
/// not start (`peer::db_open_mode`). Nothing is waited for if a file is there.
///
/// 读取私钥 `file`；它和 `.pub` 都不在时才新建一对。已有的文件绝不写入、替换或改权限。
/// 先放私钥，只有一个进程能放成，其余的读它放的那把；`.pub` 总是由已经就位的私钥算出，
/// 所以不论谁写，两个文件都是一对。两步之间断电只留下私钥，下次启动补上 `.pub`。
///
/// 中继要等，因为密钥应由服务端来建：服务端看到有密钥而没有数据库，会当作数据库丢失而拒绝
/// 启动（`peer::db_open_mode`）。只要有一个文件在就不等。
fn sk_at(file: &Path, wait: u64) -> Result<(String, sign::SecretKey), String> {
    let name = file.display();
    let mut pub_file = file.as_os_str().to_owned();
    pub_file.push(".pub");
    let pub_file = Path::new(&pub_file);

    let none = || is_missing(file) && is_missing(pub_file);
    if wait > 0 && none() {
        log::info!(
            "there is no {name} yet: waiting up to {} s for QRDeskServer to make it",
            wait.div_ceil(1000)
        );
        let (start, wait) = (Instant::now(), Duration::from_millis(wait));
        while none() {
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                log::info!("still no {name}: making it here");
                break;
            }
            std::thread::sleep(left.min(KEY_POLL));
        }
    }

    let mut made = false;
    let mut found = read_sk(file)?;
    if found.is_none() && !is_missing(pub_file) {
        // Whoever makes a pair puts the private key first: it is there by now, or it is lost.
        // 新建时私钥在先，所以现在要么已经有了，要么就是丢了。
        found = read_sk(file)?;
        if found.is_none() {
            return Err(format!(
                "there is {} but no private key {name}. Nothing was changed. Put the private key \
                 back from a backup; or, for a new key, which every client must then be given, \
                 move {0} away",
                pub_file.display()
            ));
        }
    }
    let sk = match found {
        Some(sk) => sk,
        None => {
            let data = base64::encode(new_sk());
            made = publish_new(file, data.as_bytes(), 0o600, |a, b| {
                std::fs::hard_link(a, b)
            })
            .map_err(|e| format!("cannot create the private key {name}: {e}"))?;
            // What is there now, whoever made it.
            // 不论谁建的，以现在文件里的为准。
            read_sk(file)?.ok_or_else(|| format!("cannot read the private key {name}"))?
        }
    };
    let pk = base64::encode(&sk.0[sign::SECRETKEYBYTES / 2..]);
    if made {
        log::info!("Private key written to {name}");
    } else {
        log::info!("Private key comes from {name}");
    }

    if is_missing(pub_file) {
        // Only for people and tools to read: the key works without it.
        // 只供人和工具查看，缺了它密钥照样能用。
        match publish_new(pub_file, pk.as_bytes(), 0o644, |a, b| {
            std::fs::hard_link(a, b)
        }) {
            Ok(true) => log::info!("Public key written to {}", pub_file.display()),
            Ok(false) => {}
            Err(e) => log::warn!("cannot write {}: {e}", pub_file.display()),
        }
    } else if std::fs::read_to_string(pub_file).is_ok_and(|p| p.trim() != pk) {
        log::warn!(
            "{} does not belong to {name}, and was left as it is. The key in use is {pk}",
            pub_file.display()
        );
    }
    Ok((pk, sk))
}

/// `None` only if there is no such file. Whatever else is wrong is an error:
/// a key that cannot be read must not be taken for one that is not there.
///
/// 只有文件不存在才是 `None`；其他情况都是错误：读不出的密钥不能当成没有。
fn read_sk(file: &Path) -> Result<Option<sign::SecretKey>, String> {
    let name = file.display();
    let b = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read the private key {name}: {e}")),
    };
    std::str::from_utf8(&b)
        .ok()
        .and_then(|s| base64::decode(s.trim()).ok())
        .and_then(|k| sign::SecretKey::from_slice(&k))
        .map(Some)
        .ok_or_else(|| format!("malformed private key in {name}"))
}

/// A link that leads nowhere is not missing: something was put there.
/// 指向不存在的符号链接不算没有。
fn is_missing(p: &Path) -> bool {
    matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == ErrorKind::NotFound)
}

/// A new key whose public half has no `/` or `:`, if that can be had.
fn new_sk() -> sign::SecretKey {
    let (mut pk, mut sk) = sign::gen_keypair();
    for _ in 0..300 {
        let text = base64::encode(pk);
        if !text.contains('/') && !text.contains(':') {
            break;
        }
        (pk, sk) = sign::gen_keypair();
    }
    sk
}

/// Puts a file with `data` at `p`; `false` if something is there already,
/// which stays as it is.
///
/// It is written under another name (`<name>.new-<16 hex digits>`) and then
/// linked, so nobody ever reads half of it, and after a power cut it is whole
/// or not there. That name may be left behind then, for
/// `secret::remove_left`; it can be the key itself, so it is never written to.
/// Where hard links do not exist (FAT, some network shares) the file is
/// created in place: still by one process only, but another may read it too
/// early, call it malformed and end; the service manager starts it again.
///
/// 在 `p` 放一个内容为 `data` 的文件；已经有东西就不动它，返回 `false`。先写到另一个名字再做
/// 硬链接，别人不会读到一半，断电后要么完整要么没有。那个名字可能因断电留下，由
/// `secret::remove_left` 去掉；它可能就是密钥本身，绝不写入。文件系统不支持硬链接时直接创建：
/// 仍只有一个进程能建成，但别的进程可能读得太早，认为内容损坏而退出，再由服务管理器重新启动。
fn publish_new(
    p: &Path,
    data: &[u8],
    mode: u32,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    let mut name = p.file_name().ok_or(ErrorKind::InvalidInput)?.to_owned();
    let unique = sodiumoxide::randombytes::randombytes(8);
    name.push(format!(".new-{}", sodiumoxide::hex::encode(unique)));
    let tmp = p.with_file_name(name);
    let linked = write_new(&tmp, data, mode).map(|_| link(&tmp, p));
    std::fs::remove_file(&tmp).ok();
    let done = match linked? {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => write_new(p, data, mode),
        r => r,
    };
    let first = match done {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e),
    };
    // The name too should survive a power cut. Not every file system can do this.
    // 名字也要落盘；不是每种文件系统都支持。
    #[cfg(unix)]
    {
        let dir = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        std::fs::File::open(dir).and_then(|d| d.sync_all()).ok();
    }
    Ok(first)
}

/// Doc 46 S-B02: writes a new secret file: created by this call (never an
/// existing file, nor through a symlink planted there), mode 0600 from the
/// start on Unix (not chmod'ed afterwards, so it is never readable by others
/// even for a moment, whatever the umask), and synced before it counts as
/// written. A failed write removes the partial file.
// Not used by the relay, which has this file too.
#[allow(dead_code)]
pub(crate) fn write_secret_new(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    write_new(path, data, 0o600)
}

/// [`write_secret_new`] with another `mode`, less the umask.
fn write_new(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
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

/// Held for as long as the service runs in this working directory.
#[allow(dead_code)]
pub const LOCK_FILE: &str = "QRDeskServer.lock";

/// Whether this is the only server in `dir`: false if another one holds the lock. The kernel
/// lets go of it with the process, however that ends. Two servers would write to one database,
/// and as a taken port is tried again, the second would get the first one's ports whenever that
/// is restarted.
///
/// Only a lock held by somebody else counts. When the file cannot be opened or locked for
/// another reason (a file of root's, a file system without locks) the service runs without,
/// and the log says so.
///
/// 本进程是不是 `dir` 里唯一的服务端；锁被别的进程持有时返回 false。无论进程怎样结束，内核都会释放锁。
/// 两个服务端会写同一个数据库；端口被占时又会重试，第一个一重启，端口就会被第二个抢走。
///
/// 只有“被别人持有”才算。因其他原因打不开或锁不上（文件属于 root、文件系统不支持锁）时照常运行，
/// 并写进日志。
#[cfg(unix)]
#[allow(dead_code)]
pub fn only_server_in(dir: &std::path::Path) -> bool {
    match lock_in(dir) {
        Ok(Some(f)) => {
            // Open, and so locked, until the process ends.
            std::mem::forget(f);
            true
        }
        Ok(None) => false,
        Err(why) => {
            log::warn!("No protection against a second server in this directory: {why}");
            true
        }
    }
}

/// The locked file, `None` if another process has the lock, or why there can be no lock.
#[cfg(unix)]
fn lock_in(dir: &std::path::Path) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
    let p = dir.canonicalize().unwrap_or(dir.into()).join(LOCK_FILE);
    let shown = p.display();
    // Opening a named pipe would wait for a reader without `O_NONBLOCK`, for ever and before
    // anything is served.
    // 没有 `O_NONBLOCK` 时，打开命名管道会一直等读的一方，服务端就卡在启动处。
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!(
                "{shown} cannot be opened: {e}. If it is root's (the server was once run by \
                 root), give it to the owner of the directory and restart: \
                 sudo chown --reference='{}' '{shown}'",
                p.parent().unwrap_or(dir).display()
            ),
            _ => format!("{shown} cannot be opened: {e}"),
        })?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err(format!("{shown} is not a regular file"));
    }
    // SAFETY: the descriptor is open; `flock` touches no memory.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(f));
    }
    match std::io::Error::last_os_error() {
        e if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        e => Err(format!("{shown} cannot be locked: {e}")),
    }
}

/// No lock on this platform.
#[cfg(not(unix))]
#[allow(dead_code)]
pub fn only_server_in(_dir: &std::path::Path) -> bool {
    true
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

/// The address a trusted proxy wrote into a header: alone, or with a port (`192.0.2.1:80`,
/// `[2001:db8::1]:80`; brackets without a port too).
///
/// 受信代理写在头里的地址：可以只有地址，也可以带端口；IPv6 带方括号而没有端口也认。
pub fn proxy_addr(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()
        .or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

/// The last entry of the last `X-Forwarded-For`: the one the proxy itself added. Entries before
/// it come from the client, so when this one cannot be read there is no address at all. Cut off
/// as bytes: what the client wrote need not be text, and must not hide the proxy's entry.
///
/// 最后一个 `X-Forwarded-For` 的最后一项，由代理自己写入。前面的都来自客户端，所以这一项读不出来就当
/// 没有地址，不能退而用前一项。先按字节切开：客户端写的部分不一定是文本，不能因此连代理写的也读不出。
pub fn last_forwarded(xff: Option<&[u8]>) -> Option<IpAddr> {
    let last = xff?.rsplit(|b| *b == b',').next()?;
    proxy_addr(std::str::from_utf8(last).ok()?)
}

/// The client address of a WebSocket connection (relay leg or signalling) from `peer`: `X-Real-IP`,
/// else the rightmost `X-Forwarded-For` entry -- but only when `peer` is in
/// `trusted`; otherwise, and when the headers hold no address, `peer` itself.
pub fn ws_client_ip(
    peer: IpAddr,
    real_ip: Option<&[u8]>,
    xff: Option<&[u8]>,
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
        .and_then(|v| proxy_addr(std::str::from_utf8(v).ok()?))
        .or_else(|| last_forwarded(xff))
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
    use std::cell::{Cell, RefCell};
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[cfg(unix)]
    #[test]
    fn one_server_in_a_directory() {
        let d = tempfile::tempdir().unwrap();
        assert!(only_server_in(d.path()));
        // A lock belongs to the opened file, not to the process.
        assert!(!only_server_in(d.path()));
        // Not held by anybody: no reason not to run.
        let link = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(d.path().join(LOCK_FILE), link.path().join(LOCK_FILE)).unwrap();
        assert!(only_server_in(link.path()));
        assert!(only_server_in(&d.path().join("none")));
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_file_of_another_kind_or_owner() {
        use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(LOCK_FILE);
        let name = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid C string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(lock_in(d.path()).is_err(), "nobody reads the pipe");
        // With a reader it does open.
        let _reader = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&p)
            .unwrap();
        let e = lock_in(d.path()).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");

        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, "").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        // SAFETY: takes nothing and cannot fail. Root may open any file.
        if unsafe { libc::geteuid() } != 0 {
            let e = lock_in(d.path()).unwrap_err();
            assert!(e.contains("sudo chown --reference="), "{e}");
        }
    }

    /// The log gets two lines however often it is tried, the port is taken once it is free, and
    /// dropping it ends it at once.
    #[tokio::test]
    async fn a_taken_port_is_tried_until_it_is_free() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = taken.local_addr().unwrap();
        let (tries, said) = (Cell::new(0), RefCell::new(Vec::new()));
        let mut opening = Box::pin(open_port_with(
            || {
                tries.set(tries.get() + 1);
                tokio::net::TcpListener::bind(at)
            },
            PORT_REMIND,
            |r| said.borrow_mut().push(r.map_err(|e| e.kind())),
        ));
        while tries.get() < 4 {
            let r = tokio::time::timeout(PORT_RETRY / 4, &mut opening).await;
            assert!(r.is_err());
        }
        assert_eq!(*said.borrow(), [Err(std::io::ErrorKind::AddrInUse)]);
        drop(taken);
        let l = tokio::time::timeout(Duration::from_secs(30), opening)
            .await
            .unwrap();
        assert_eq!(l.local_addr().unwrap(), at);
        assert!(matches!(said.borrow()[..], [Err(_), Ok(_)]));

        // One that is free at once is worth no line.
        said.borrow_mut().clear();
        let any = || tokio::net::TcpListener::bind("127.0.0.1:0");
        open_port_with(any, PORT_REMIND, |r| {
            said.borrow_mut().push(r.map_err(|e| e.kind()))
        })
        .await;
        assert!(said.borrow().is_empty());

        // Once more now and then, while it stays so.
        let fails = Cell::new(0);
        let shut = open_port_with(
            || tokio::net::TcpListener::bind(at),
            PORT_RETRY * 2,
            |_| fails.set(fails.get() + 1),
        );
        tokio::select! {
            _ = shut => panic!("opened twice"),
            _ = async { while fails.get() < 3 { tokio::time::sleep(PORT_RETRY / 4).await } } => {}
        }

        let stop = tokio::time::sleep(PORT_RETRY / 2);
        tokio::select! {
            _ = open_port("test", || tokio::net::TcpListener::bind(at)) => panic!("opened twice"),
            _ = stop => {}
        }
    }

    /// Everything about the files in `d` that must not change: name, contents, inode, mode,
    /// owner, group and time.
    #[cfg(unix)]
    #[allow(clippy::type_complexity)]
    fn state(d: &Path) -> Vec<(String, Option<Vec<u8>>, u64, u32, u32, u32, (i64, i64))> {
        use std::os::unix::fs::MetadataExt;
        let mut v: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let m = std::fs::symlink_metadata(e.path()).unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).ok(),
                    m.ino(),
                    m.mode(),
                    m.uid(),
                    m.gid(),
                    (m.mtime(), m.mtime_nsec()),
                )
            })
            .collect();
        v.sort();
        v
    }

    #[cfg(unix)]
    fn text(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    /// Doc 86 F6: many at once in an empty directory. All have the same key, the files are
    /// that pair, and nothing else is left.
    #[cfg(unix)]
    #[test]
    fn who_makes_the_first_key_makes_it_for_all() {
        use std::os::unix::fs::PermissionsExt;
        sodiumoxide::init().unwrap();
        for round in 0..200 {
            let d = tempfile::tempdir().unwrap();
            let file = d.path().join("id_ed25519");
            let go = std::sync::Barrier::new(8);
            let keys: Vec<_> = std::thread::scope(|s| {
                let all: Vec<_> = (0..8)
                    .map(|_| {
                        s.spawn(|| {
                            go.wait();
                            let (pk, sk) = sk_at(&file, 0).unwrap();
                            // Both are complete for whoever is done.
                            assert_eq!(text(&file), base64::encode(&sk));
                            assert_eq!(text(&d.path().join("id_ed25519.pub")), pk);
                            assert_eq!(pk, base64::encode(sk.public_key()));
                            pk
                        })
                    })
                    .collect();
                all.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(keys.iter().all(|k| *k == keys[0]), "round {round}");
            let files = state(d.path());
            assert_eq!(files.len(), 2, "round {round}: {files:?}");
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// Doc 86 F6: what is there stays as it is, in every respect, and nothing is added but a
    /// missing `.pub`.
    #[cfg(unix)]
    #[test]
    fn key_files_that_exist_are_never_touched() {
        use std::os::unix::fs::PermissionsExt;
        sodiumoxide::init().unwrap();
        let sk = new_sk();
        let (sk_text, pk) = (base64::encode(&sk), base64::encode(sk.public_key()));
        let other = base64::encode(new_sk().public_key());
        // The private key, its `.pub`, and what the error says (none: the key is used).
        type Case<'a> = (Option<Vec<u8>>, Option<&'a str>, Option<&'a str>);
        let bad = Some("malformed private key");
        let cases: Vec<Case> = vec![
            (Some(sk_text.clone().into()), Some(&pk), None),
            (Some(format!("{sk_text}\n").into()), Some(&pk), None),
            (Some(sk_text.clone().into()), Some(&other), None),
            (Some(sk_text.clone().into()), Some(""), None),
            (Some(vec![]), Some(&pk), bad),
            (Some(vec![]), None, bad),
            (Some(vec![0; 88]), Some(&pk), bad),
            (Some(vec![0xff; 88]), Some(&pk), bad),
            (Some(sk_text[..40].into()), Some(&pk), bad),
            (Some(sk_text[..40].into()), None, bad),
            (Some(pk.clone().into()), Some(&pk), bad),
            (None, Some(&pk), Some("no private key")),
            (None, Some(""), Some("no private key")),
        ];
        for (n, (private, public, error)) in cases.into_iter().enumerate() {
            let d = tempfile::tempdir().unwrap();
            let file = d.path().join("id_ed25519");
            let long_ago = SystemTime::now() - Duration::from_secs(1_000_000);
            let put = |p: &Path, b: &[u8], mode| {
                std::fs::write(p, b).unwrap();
                let f = std::fs::File::options().write(true).open(p).unwrap();
                f.set_modified(long_ago).unwrap();
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            // Modes that this program would not choose.
            if let Some(b) = &private {
                put(&file, b, 0o640);
            }
            if let Some(b) = public {
                put(&d.path().join("id_ed25519.pub"), b.as_bytes(), 0o604);
            }
            let before = state(d.path());
            for _ in 0..2 {
                match (sk_at(&file, 1), error) {
                    (Ok((k, s)), None) => assert!(k == pk && s == sk, "case {n}"),
                    (Err(e), Some(want)) => assert!(e.contains(want), "case {n}: {e}"),
                    (r, _) => panic!("case {n}: {:?}", r.map(|r| r.0)),
                }
                assert_eq!(state(d.path()), before, "case {n}");
            }
        }

        // Only the private key: it is used, and `.pub` is added.
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("id_ed25519");
        std::fs::write(&file, &sk_text).unwrap();
        let before = state(d.path());
        assert_eq!(sk_at(&file, 0).unwrap().0, pk);
        assert_eq!(text(&d.path().join("id_ed25519.pub")), pk);
        assert_eq!(state(d.path())[0], before[0]);
        assert_eq!(state(d.path()).len(), 2);
    }

    /// The key of another is taken as soon as it is there; with none, one is made in the end; and
    /// nobody waits if any file is there.
    #[test]
    fn a_missing_key_is_waited_for() {
        sodiumoxide::init().unwrap();
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("id_ed25519");
        let long = 60_000;
        std::thread::scope(|s| {
            let waits = s.spawn(|| sk_at(&file, long).unwrap().0);
            std::thread::sleep(Duration::from_millis(500));
            assert!(!waits.is_finished() && !file.exists());
            let (pk, _) = sk_at(&file, 0).unwrap();
            let t0 = Instant::now();
            assert_eq!(waits.join().unwrap(), pk);
            assert!(t0.elapsed() < Duration::from_secs(20));
        });
        let t0 = Instant::now();
        sk_at(&file, long).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(sk_at(&file, long).is_err());
        assert!(t0.elapsed() < Duration::from_secs(20));

        std::fs::remove_file(d.path().join("id_ed25519.pub")).unwrap();
        let t0 = Instant::now();
        sk_at(&file, 500).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(500));
    }

    /// Doc 86 F6: a private key that is there but cannot be opened, a directory or a link to
    /// nowhere in its place, and a directory in which nothing can be made.
    #[cfg(unix)]
    #[test]
    fn a_key_that_cannot_be_opened_is_not_replaced() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        sodiumoxide::init().unwrap();
        let mode =
            |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        // Permissions do not stop root.
        let root = unsafe { hbb_common::libc::geteuid() } == 0;
        for with_pub in [true, false] {
            for case in ["mode", "directory", "link", "read-only"] {
                if root && ["mode", "read-only"].contains(&case) {
                    continue;
                }
                let d = tempfile::tempdir().unwrap();
                let file = d.path().join("id_ed25519");
                if with_pub {
                    std::fs::write(d.path().join("id_ed25519.pub"), "public").unwrap();
                }
                match case {
                    "mode" => {
                        std::fs::write(&file, base64::encode(new_sk())).unwrap();
                        mode(&file, 0);
                    }
                    "directory" => std::fs::create_dir(&file).unwrap(),
                    "link" => symlink(d.path().join("nowhere"), &file).unwrap(),
                    _ => mode(d.path(), 0o500),
                }
                let before = state(d.path());
                let e = sk_at(&file, 0).map(|r| r.0).unwrap_err();
                assert_eq!(state(d.path()), before, "{case} {with_pub}: {e}");
                mode(d.path(), 0o700);
            }
        }
    }

    /// Without hard links the file is still made by one only, and never replaced.
    #[cfg(unix)]
    #[test]
    fn without_hard_links_one_still_makes_the_file() {
        sodiumoxide::init().unwrap();
        let no = |_: &Path, _: &Path| Err(ErrorKind::PermissionDenied.into());
        for _ in 0..100 {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("id_ed25519");
            let go = std::sync::Barrier::new(8);
            let made: Vec<u8> = std::thread::scope(|s| {
                let all: Vec<_> = (0..8u8)
                    .map(|n| {
                        let (go, p) = (&go, &p);
                        s.spawn(move || {
                            go.wait();
                            publish_new(p, &[n; 88], 0o600, no).unwrap().then_some(n)
                        })
                    })
                    .collect();
                all.into_iter().filter_map(|t| t.join().unwrap()).collect()
            });
            assert_eq!(made.len(), 1);
            assert_eq!(std::fs::read(&p).unwrap(), [made[0]; 88]);
            assert_eq!(state(d.path()).len(), 1);
        }
    }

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
