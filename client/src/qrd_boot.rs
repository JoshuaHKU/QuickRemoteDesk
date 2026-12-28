//! Which boot of the computer this is (doc 70 §2.3), for whoever has to tell "restarted since"
//! from "only this process was restarted".
//!
//! The value stays on this computer: it is neither sent nor logged. When it cannot be read the
//! answer is "not known" and nothing is put in its place: a guess from the clock or the uptime
//! would make somebody act on a restart that never happened.
//!
//! 本次开机的标识（文档 70 §2.3），用来分清“电脑重启过”和“只是本进程重启过”。
//!
//! 原值只在本机用，不发出去，也不写日志。读不到就回答“不知道”，不用别的东西顶替：拿时钟或开机时长
//! 去猜，会让调用者按一次并没有发生的重启行事。

use hbb_common::uuid::Uuid;
use std::{sync::Mutex, time::Duration};

/// What two boot values say about each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMatch {
    Same,
    Restarted,
    /// One of them is not known: neither the same nor different.
    Unknown,
}

/// Compares two values of `boot_id`. A missing one never counts as the same or as different.
///
/// 比较两个 `boot_id`。缺一个就是“不知道”，不能当成相同，也不能当成不同。
pub fn compare(a: Option<&str>, b: Option<&str>) -> BootMatch {
    match (a, b) {
        (Some(a), Some(b)) if a == b => BootMatch::Same,
        (Some(_), Some(_)) => BootMatch::Restarted,
        _ => BootMatch::Unknown,
    }
}

/// This boot of the computer; None = not known. Never guessed.
///
/// All processes of one boot get the same value, and another one after a restart. Only a known
/// value is kept: on Windows it appears once the `--server` of the service has written it.
///
/// 本次开机的标识；None 表示不知道，绝不猜。
///
/// On Windows only that `--server` writes, and it calls this before it accepts connections; for
/// everybody else None may mean "not yet", so ask again rather than keep a None. A program that
/// runs without the service never gets a value there.
///
/// 同一次开机内所有进程得到同一个值，重启后不同。只缓存已知的值：Windows 上要等服务的
/// `--server` 写好才有。
///
/// Windows 上只有这个 `--server` 会写，而且早于接受连接；对其他进程，None 可能只是“还没写好”，要再问，
/// 不要把 None 记下来。没有服务的便携运行在 Windows 上始终得不到值。
pub fn boot_id() -> Option<String> {
    static KNOWN: Mutex<Option<String>> = Mutex::new(None);
    cached(&KNOWN, || normalize(&read()?))
}

fn cached(known: &Mutex<Option<String>>, read: impl FnOnce() -> Option<String>) -> Option<String> {
    let mut known = known.lock().unwrap();
    if known.is_none() {
        *known = read();
    }
    known.clone()
}

/// Windows: the process that created the key gets a second to write the value. None: it has not,
/// and the caller does.
///
/// Windows：给建键的进程一秒钟写值。返回 None 表示它没有写，由调用者补写。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn wait_for_value(
    mut read: impl FnMut() -> Option<String>,
    mut sleep: impl FnMut(Duration),
) -> Option<String> {
    for _ in 0..10 {
        let value = read();
        if value.is_some() {
            return value;
        }
        sleep(Duration::from_millis(100));
    }
    read()
}

/// All three systems give a UUID. Anything else is a failed read.
fn normalize(raw: &str) -> Option<String> {
    let id = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    let id = id.to_lowercase();
    match Uuid::parse_str(&id) {
        Ok(u) if !u.is_nil() => Some(id),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn read() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()
}

#[cfg(target_os = "macos")]
fn read() -> Option<String> {
    use hbb_common::libc;
    let mut buf = [0u8; 128];
    let mut len = buf.len();
    // SAFETY: the name is NUL-terminated; `len` is the size of `buf`, and the kernel writes at
    // most that much and puts the length written there. Nothing is set (last two arguments).
    // SAFETY：名字以 NUL 结尾；`len` 是 `buf` 的大小，内核最多写这么多，并写回实际长度。最后两个
    // 参数为空，不修改任何设置。
    let r = unsafe {
        libc::sysctlbyname(
            b"kern.bootsessionuuid\0".as_ptr() as *const _,
            buf.as_mut_ptr() as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 {
        return None;
    }
    String::from_utf8(buf.get(..len)?.to_vec()).ok()
}

#[cfg(windows)]
fn read() -> Option<String> {
    crate::platform::windows::qrd_boot_value(
        crate::is_server() && crate::platform::is_root(),
        || Uuid::new_v4().to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
    const B: &str = "9b2c9a52-6f2e-4b57-8f0e-52a6c5f0a1de";

    #[test]
    fn a_missing_value_is_waited_for_and_then_filled_in() {
        let mut slept = Duration::ZERO;
        assert_eq!(wait_for_value(|| None, |d| slept += d), None);
        assert_eq!(slept, Duration::from_secs(1));
        let mut reads = 0;
        let late = || {
            reads += 1;
            (reads == 3).then(|| A.to_owned())
        };
        assert_eq!(wait_for_value(late, |_| {}).as_deref(), Some(A));
        assert_eq!(reads, 3);
    }

    #[test]
    fn three_answers() {
        assert_eq!(compare(Some(A), Some(A)), BootMatch::Same);
        assert_eq!(compare(Some(A), Some(B)), BootMatch::Restarted);
        assert_eq!(compare(Some(A), None), BootMatch::Unknown);
        assert_eq!(compare(None, Some(A)), BootMatch::Unknown);
        assert_eq!(compare(None, None), BootMatch::Unknown);
    }

    #[test]
    fn only_a_real_value_counts() {
        let upper = format!(" {}\n", A.to_uppercase());
        assert_eq!(normalize(&upper).as_deref(), Some(A));
        assert_eq!(normalize(&format!("{A}\0")).as_deref(), Some(A));
        for bad in [
            "",
            " \n",
            "0",
            "unknown",
            "00000000-0000-0000-0000-000000000000",
            &A[1..],
        ] {
            assert_eq!(normalize(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_failed_read_is_tried_again() {
        let known = Mutex::new(None);
        assert_eq!(cached(&known, || None), None);
        assert_eq!(cached(&known, || Some(A.to_owned())).as_deref(), Some(A));
        assert_eq!(
            cached(&known, || panic!("known by now")).as_deref(),
            Some(A)
        );
    }

    /// Another process sees what this one sees.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_same_for_every_process() {
        #[cfg(target_os = "macos")]
        let mut cmd = std::process::Command::new("/usr/sbin/sysctl");
        #[cfg(target_os = "macos")]
        cmd.args(["-n", "kern.bootsessionuuid"]);
        #[cfg(target_os = "linux")]
        let mut cmd = std::process::Command::new("cat");
        #[cfg(target_os = "linux")]
        cmd.arg("/proc/sys/kernel/random/boot_id");
        let out = cmd.output().unwrap().stdout;
        let theirs = normalize(&String::from_utf8_lossy(&out));
        assert!(theirs.is_some());
        assert_eq!(boot_id(), theirs);
    }
}
