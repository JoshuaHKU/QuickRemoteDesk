//! Starts the Windows Remote Desktop program for one RDP session.
//!
//! `mstsc` takes no password: it looks one up in the Windows credential
//! manager, by the host name alone, without the port. All sessions live in one
//! process and may run at the same time, so each gets a loopback address of its
//! own. A saved login is stored for that address only, and no other session's
//! `mstsc` can pick it up, however late it looks. If the lookup fails, the user
//! is asked; a login never reaches another device.
//!
//! 为一个 RDP 会话启动 Windows 远程桌面程序。`mstsc` 不接受密码参数，而是只按主机名（不含
//! 端口）去 Windows 凭据管理器里找。所有会话在同一个进程里，可以同时运行，所以每个会话各用一个
//! 回环地址：保存的账号密码只存在这个地址名下，别的会话的 `mstsc` 无论多晚去读都拿不到。
//! 找不到时只会询问用户，不会把账号密码交给另一台设备。

use hbb_common::log;
use std::{
    collections::BTreeSet,
    io::ErrorKind,
    net::{Ipv4Addr, UdpSocket},
    sync::Mutex,
};

/// Shown when no address is left.
pub const NO_ADDRESS: &str = "qrd_rdp_no_address";

/// Addresses in use by this process, by index.
static IN_USE: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

/// The login saved for a device. No `Debug`, so that it cannot be logged.
///
/// 某台设备保存的登录信息。不实现 `Debug`，以免写进日志。
pub struct Login {
    pub username: String,
    pub password: String,
}

impl Login {
    pub fn is_empty(&self) -> bool {
        self.username.is_empty() && self.password.is_empty()
    }
}

/// Held as long as the session listens; dropping it removes the login from the
/// credential manager.
///
/// 会话监听期间一直持有；释放时把登录信息从凭据管理器里删掉。
pub struct RdpHost {
    index: u16,
    /// Keeps other QRDesk processes off the address, see `claim`.
    _claim: Option<UdpSocket>,
    launched: bool,
}

#[cfg(test)]
thread_local! {
    /// Instead of starting the program, the tests note where it connects and whether it was given a login.
    pub static LAUNCHED: std::cell::RefCell<Vec<(std::net::SocketAddr, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl RdpHost {
    /// The lowest address free on this computer, so that what a crash left behind is overwritten
    /// or deleted by the next session.
    ///
    /// `None` when all are taken: two sessions on one address would share a login.
    ///
    /// 取本机上最小的空闲地址，这样程序崩溃留下的凭据会被下一个会话覆盖或删除。全部被占用时返回
    /// `None`：两个会话用同一个地址，就会共用一份登录信息。
    pub fn new() -> Option<Self> {
        let mut used = IN_USE.lock().unwrap();
        let (index, claim) = pick(&used, |i| {
            // Only Windows has these addresses without configuration, and only
            // there is anything stored.
            // 只有 Windows 不用配置就有这些地址，也只有它会存凭据。
            if cfg!(windows) {
                claim(address(i), CLAIM_PORT)
            } else {
                Claim::Unknown
            }
        })?;
        used.insert(index);
        Some(Self {
            index,
            _claim: claim,
            launched: false,
        })
    }

    pub fn addr(&self) -> Ipv4Addr {
        if cfg!(windows) {
            address(self.index)
        } else {
            // Elsewhere only this one exists without configuration.
            Ipv4Addr::LOCALHOST
        }
    }

    /// `login` is read from the session at every start, never kept elsewhere. Only once the device's
    /// key has been checked: the program reads the login when it likes, and nothing takes it back.
    ///
    /// `login` 每次启动时从本会话读取，不存放在别处。必须先核对过设备公钥：程序随时可能读走登录信息，读走
    /// 就收不回来了。
    pub fn launch(&mut self, port: u16, login: Login) {
        #[cfg(test)]
        LAUNCHED.with(|l| {
            let at = (self.addr(), port).into();
            l.borrow_mut().push((at, !login.is_empty()))
        });
        #[cfg(not(test))]
        {
            self.launched = true;
            let host = self.addr().to_string();
            for args in store_args(&host, &login) {
                cmdkey(&args);
            }
            std::process::Command::new("mstsc")
                .arg(format!("/v:{host}:{port}"))
                .spawn()
                .ok();
        }
    }
}

impl Drop for RdpHost {
    fn drop(&mut self) {
        if self.launched {
            for args in delete_args(&self.addr().to_string()) {
                cmdkey(&args);
            }
        }
        // Only now may another session have the address.
        IN_USE.lock().unwrap().remove(&self.index);
    }
}

/// Nothing is ever sent to this port; it only marks an address as taken.
///
/// 这个端口从不收发数据，只用来标记地址已被占用。
const CLAIM_PORT: u16 = 21181;

/// What [`claim`] found out about an address.
enum Claim {
    Mine(UdpSocket),
    Taken,
    /// It cannot be told, e.g. the port is reserved by the system.
    Unknown,
}

/// The installed program and a portable one may run side by side, with one
/// credential manager. A bound socket is visible to both, and the system
/// releases it even after a crash.
///
/// 已安装版和便携版可能同时运行，共用一个凭据管理器。绑定的端口两边都看得到，程序崩溃时系统也会
/// 释放它。
fn claim(addr: Ipv4Addr, port: u16) -> Claim {
    match UdpSocket::bind((addr, port)) {
        Ok(s) => Claim::Mine(s),
        Err(e) if e.kind() == ErrorKind::AddrInUse => Claim::Taken,
        Err(e) => {
            log::warn!("cannot claim {addr}: {e}");
            Claim::Unknown
        }
    }
}

/// The lowest index that neither this process nor another one uses. When that
/// cannot be told, this process's own list has to do. `None`: all are taken.
///
/// 本进程和别的进程都没用的最小编号；无法判断别的进程时，只看本进程的记录。全部被占用时为 `None`。
fn pick(used: &BTreeSet<u16>, claim: impl Fn(u16) -> Claim) -> Option<(u16, Option<UdpSocket>)> {
    for i in (1..=u16::MAX).filter(|i| !used.contains(i)) {
        match claim(i) {
            Claim::Mine(s) => return Some((i, Some(s))),
            Claim::Taken => {}
            Claim::Unknown => return Some((i, None)),
        }
    }
    None
}

/// An unusual part of 127.0.0.0/8, all of which Windows accepts, so that logins
/// the user saved for other tunnels are never touched.
///
/// 127.0.0.0/8 里不常用的一段（Windows 整段可用），不会碰到用户为其他隧道保存的凭据。
fn address(index: u16) -> Ipv4Addr {
    let [hi, lo] = index.to_be_bytes();
    Ipv4Addr::new(127, 81, hi, lo)
}

/// The names a login is stored under. `mstsc` saves its own under the second;
/// which one it reads may depend on its version, so both are used.
///
/// 存登录信息用的名字。`mstsc` 自己保存时用第二个；它读哪一个可能因版本而异，所以两个都用。
fn names(host: &str) -> [String; 2] {
    [host.to_owned(), format!("TERMSRV/{host}")]
}

/// For `cmdkey`, one call each: remove the login from both names.
fn delete_args(host: &str) -> Vec<Vec<String>> {
    names(host)
        .iter()
        .map(|name| vec![format!("/delete:{name}")])
        .collect()
}

/// The old login goes first, also when there is no new one.
fn store_args(host: &str, login: &Login) -> Vec<Vec<String>> {
    // Up to b75 every session used this name and left its login there.
    let mut all = vec![vec!["/delete:localhost".to_owned()]];
    all.extend(delete_args(host));
    if !login.is_empty() {
        for name in names(host) {
            let mut args = vec![format!("/generic:{name}")];
            if !login.username.is_empty() {
                args.push(format!("/user:{}", login.username));
            }
            if !login.password.is_empty() {
                args.push(format!("/pass:{}", login.password));
            }
            all.push(args);
        }
    }
    all
}

/// Never logs its arguments: they may hold a password.
///
/// 绝不记录参数：里面可能有密码。
fn cmdkey(args: &[String]) {
    let mut cmd = std::process::Command::new("cmdkey");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(username: &str, password: &str) -> Login {
        Login {
            username: username.to_owned(),
            password: password.to_owned(),
        }
    }

    #[test]
    fn qrd_rdp_sessions_do_not_share_a_login() {
        let (a, b) = (RdpHost::new().unwrap(), RdpHost::new().unwrap());
        assert_ne!(a.index, b.index);
        let (ha, hb) = (address(a.index).to_string(), address(b.index).to_string());
        assert_ne!(ha, hb);
        let for_a = store_args(&ha, &login("user-a", "secret-a")).concat();
        let for_b = store_args(&hb, &login("user-b", "secret-b")).concat();
        assert!(for_a.contains(&format!("/generic:{ha}")));
        assert!(for_a.contains(&"/pass:secret-a".to_owned()));
        // Starting B neither replaces nor removes what A stored.
        assert!(!for_b.iter().any(|x| x.ends_with(&ha)));
        assert!(!for_b.iter().any(|x| x.contains("-a")));
    }

    /// Whatever is stored is deleted again.
    #[test]
    fn qrd_rdp_both_names_are_stored_and_deleted() {
        let host = "127.81.0.9";
        let stored = store_args(host, &login("user", "secret"));
        for name in [host.to_owned(), format!("TERMSRV/{host}")] {
            assert!(stored.iter().any(|a| *a
                == [
                    format!("/generic:{name}"),
                    "/user:user".to_owned(),
                    "/pass:secret".to_owned()
                ]));
            assert!(delete_args(host).contains(&vec![format!("/delete:{name}")]));
        }
        assert_eq!(delete_args(host).len(), 2);
    }

    /// Another process holds the claim: its address is skipped, and free again
    /// when that process ends.
    #[test]
    fn qrd_rdp_other_process_keeps_its_address() {
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = other.local_addr().unwrap().port();
        assert!(matches!(claim(Ipv4Addr::LOCALHOST, port), Claim::Taken));
        let try_claim = |i| match i {
            2 => claim(Ipv4Addr::LOCALHOST, port),
            _ => claim(Ipv4Addr::LOCALHOST, 0),
        };
        let used = BTreeSet::from([1]);
        let (index, socket) = pick(&used, try_claim).unwrap();
        assert_eq!((index, socket.is_some()), (3, true));
        drop(other);
        // Not at once: a process that another test is just starting holds a copy
        // of the socket until its `exec`.
        // 不要求立刻：别的测试正在启动的子进程，在 `exec` 之前持有这个套接字的副本。
        let freed = (0..100).any(|_| {
            let free = pick(&used, try_claim).unwrap().0 == 2;
            if !free {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            free
        });
        assert!(freed, "the address is still taken");
        // No way to tell: this process's own list still counts.
        assert_eq!(pick(&used, |_| Claim::Unknown).unwrap().0, 2);
    }

    /// No address left: refused, never shared.
    #[test]
    fn qrd_rdp_never_shares_an_address() {
        assert!(pick(&BTreeSet::new(), |_| Claim::Taken).is_none());
        let mut used: BTreeSet<u16> = (1..=u16::MAX).collect();
        assert!(pick(&used, |_| Claim::Unknown).is_none());
        used.remove(&u16::MAX);
        assert_eq!(pick(&used, |_| Claim::Unknown).unwrap().0, u16::MAX);
    }

    #[test]
    fn qrd_rdp_without_a_login_only_deletes() {
        let all = store_args("127.81.0.9", &login("", "")).concat();
        assert!(all.iter().all(|x| x.starts_with("/delete:")));
        assert!(all.contains(&"/delete:127.81.0.9".to_owned()));
        assert!(all.contains(&"/delete:TERMSRV/127.81.0.9".to_owned()));
    }

    #[test]
    fn qrd_rdp_address_is_loopback() {
        for i in [1, 255, 256, u16::MAX] {
            assert!(address(i).is_loopback());
        }
        assert_eq!(address(258).to_string(), "127.81.1.2");
    }
}
