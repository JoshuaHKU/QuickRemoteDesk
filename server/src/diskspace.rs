//! Free space of the disk that holds the database (doc 63 item 26). SQLite,
//! the logs and the certificate renewal all fail when it is full.
//!
//! 数据库所在磁盘的剩余空间（设计 63 第 26 项）。磁盘满了，数据库、日志和证书续期都会失败。

use crate::qrd::{self, QrdState};
use hbb_common::{log, tokio};
use serde_json::json;
use std::path::Path;
use std::time::{Duration, Instant};

const GIB: u64 = 1024 * 1024 * 1024;
const CHECK_EVERY: Duration = Duration::from_secs(3600);
/// While it stays low the alarm is repeated this often.
const REPEAT: Duration = Duration::from_secs(24 * 3600);

/// Bytes a normal user may still write, and the size of the file system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    pub free: u64,
    pub total: u64,
}

impl Space {
    /// Under a tenth, or under 1 GiB.
    pub fn low(self) -> bool {
        self.free < GIB || self.free < self.total / 10
    }

    /// Clearly more than [`low`](Self::low) asks for: an eighth, and 1.5 GiB. In between nothing
    /// changes, so a disk at the limit does not raise the alarm again and again.
    pub fn recovered(self) -> bool {
        self.free >= GIB + GIB / 2 && self.free >= self.total / 8
    }

    pub fn text(self) -> String {
        let gb = |n: u64| n as f64 / GIB as f64;
        let pct = self.free.saturating_mul(100) / self.total.max(1);
        format!("{:.1} / {:.1} GiB ({pct}%)", gb(self.free), gb(self.total))
    }
}

#[cfg(test)]
lazy_static::lazy_static! {
    /// Tests: what the disk is said to have.
    pub static ref TEST_SPACE: std::sync::Mutex<Option<Space>> = Default::default();
}

/// The space of the file system `dir` is on.
pub fn read(dir: &Path) -> Option<Space> {
    #[cfg(test)]
    if let Some(s) = *TEST_SPACE.lock().unwrap() {
        return Some(s);
    }
    statvfs(dir)
}

#[cfg(unix)]
// The field types differ between systems.
#[allow(clippy::unnecessary_cast)]
fn statvfs(dir: &Path) -> Option<Space> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut s = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c` is a NUL-terminated path and `s` has room for one `statvfs`,
    // both alive for the call.
    if unsafe { libc::statvfs(c.as_ptr(), s.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the call returned 0, so it filled the structure in.
    let s = unsafe { s.assume_init() };
    let unit = s.f_frsize as u64;
    Some(Space {
        free: (s.f_bavail as u64).saturating_mul(unit),
        total: (s.f_blocks as u64).saturating_mul(unit),
    })
}

#[cfg(not(unix))]
fn statvfs(_: &Path) -> Option<Space> {
    None
}

/// One look: alarm 2026 when the disk is low and `last` is not recent. It is pushed
/// even if it cannot be recorded, which a full disk may well prevent.
///
/// 查一次：磁盘不足且近期没告警过，就发 2026 告警。磁盘满时很可能写不进数据库，所以写库失败也照样
/// 推送。
pub(crate) async fn look(state: &QrdState, last: &mut Option<Instant>) {
    let Ok(Some(s)) = tokio::task::spawn_blocking(|| read(Path::new("."))).await else {
        return;
    };
    if !s.low() {
        if s.recovered() {
            *last = None;
        }
        return;
    }
    if last.is_some_and(|t| t.elapsed() < REPEAT) {
        return;
    }
    *last = Some(Instant::now());
    log::error!(
        "the disk of the data directory is nearly full: {}",
        s.text()
    );
    let info = json!({"free": s.free, "total": s.total});
    qrd::insert_server_alarm(state, qrd::ALARM_DISK_LOW, &info).await;
    qrd::push_alarm(
        state,
        qrd::ALARM_DISK_LOW,
        None,
        info,
        format!("【QRDesk】服务器磁盘空间不足：剩余 {}", s.text()),
        String::new(),
    )
    .await;
}

/// Looks every hour, first two minutes after the start; at the age of the backups too.
pub(crate) fn spawn(state: QrdState) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(120)).await;
        let (mut last, mut backups) = (None, None);
        loop {
            look(&state, &mut last).await;
            crate::backupwatch::look(&state, &mut backups).await;
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_by_share_or_by_size() {
        let s = |free, total| Space { free, total }.low();
        assert!(!s(20 * GIB, 100 * GIB));
        assert!(s(9 * GIB, 100 * GIB), "under a tenth");
        assert!(s(GIB - 1, 5 * GIB), "under 1 GiB");
        assert!(!s(GIB, 5 * GIB));
    }

    #[test]
    fn recovered_only_well_above_the_limit() {
        let s = |free, total| Space { free, total };
        for (free, low, recovered) in [(9, true, false), (11, false, false), (13, false, true)] {
            let x = s(free * GIB, 100 * GIB);
            assert_eq!((x.low(), x.recovered()), (low, recovered), "{free}");
        }
        assert!(!s(GIB + 1, 5 * GIB).recovered());
    }

    #[test]
    fn reads_a_real_disk() {
        let s = statvfs(Path::new(".")).unwrap();
        assert!(s.total > 0 && s.free <= s.total);
        assert_eq!(statvfs(Path::new("/no/such/dir")), None);
    }
}
