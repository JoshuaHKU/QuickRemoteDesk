//! Says so when the daily backup stops. It runs in a process of its own (`qrdesk-backup.timer`),
//! so what the server can see is how old the newest file is.
//!
//! 每日备份停掉时告警。备份由单独的进程（`qrdesk-backup.timer`）执行，服务器能看到的只有最新备份文件的
//! 时间。

use crate::database::Database;
use crate::qrd::{self, QrdState};
use hbb_common::{log, tokio, ResultType};
use serde_json::{json, Value};
use std::ops::DerefMut;
use std::path::Path;
use std::sync::{Mutex, TryLockError};
use std::time::Duration;

const DAY: i64 = 86400;
/// Listing the directory may take this long: on a network disk that is gone it may hang.
const LOOK_FOR: Duration = Duration::from_secs(30);
/// Years a clock that works can show: 2025 to 2099.
const CLOCK: std::ops::Range<i64> = 1_735_689_600..4_070_908_800;
/// Held while the directory is listed, so a listing that hangs is not joined by one more
/// blocked thread every hour.
static LISTING: Mutex<()> = Mutex::new(());
/// The row of `qrd_config` (not mirrored to the other server) that holds [`Watch`]; the `@`
/// keeps it apart from the settings.
pub(crate) const ROW: &str = "@backup_watch";

/// What has to survive a restart, in unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Watch {
    /// The newest backup seen; before there is any, the first look that found backups set up.
    since: i64,
    /// The last alarm; 0 when all is well.
    told: i64,
}

async fn load(db: &Database) -> ResultType<Watch> {
    let raw: Option<String> = db
        .with_conn(|mut c| async move {
            Ok(
                sqlx::query_scalar("select value from qrd_config where key = ?")
                    .bind(ROW)
                    .fetch_optional(c.deref_mut())
                    .await?,
            )
        })
        .await?;
    let v: Value = raw
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Ok(Watch {
        since: v["since"].as_i64().unwrap_or(0),
        told: v["told"].as_i64().unwrap_or(0),
    })
}

async fn save(db: &Database, w: Watch) -> ResultType<()> {
    let v = json!({"since": w.since, "told": w.told}).to_string();
    db.with_conn(|mut c| async move {
        sqlx::query(
            "insert into qrd_config(key, value, by_user) values(?, ?, 'server')
             on conflict(key) do update set prev = value, value = excluded.value,
               by_user = excluded.by_user, at = current_timestamp",
        )
        .bind(ROW)
        .bind(&v)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// Whether somebody set backups up: the recipients file is there and not empty. One with a
/// mistake in it counts, because every backup fails on it.
///
/// 是否有人配置过备份：收件人文件存在且不空。写错了也算，因为那样每次备份都会失败。
fn set_up(recipients: &Path) -> bool {
    match std::fs::read_to_string(recipients) {
        Ok(s) => s
            .lines()
            .map(str::trim)
            .any(|l| !l.is_empty() && !l.starts_with('#')),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// One look with the paths the service uses.
pub(crate) async fn look(state: &QrdState, watch: &mut Option<Watch>) {
    let dir = crate::admin::backup_dir();
    let recipients = crate::backup::service_opts(dir.clone()).recipients;
    let now = chrono::Utc::now().timestamp();
    look_at(state, watch, &recipients, &dir, now).await
}

/// The time of the newest backup, `None` when there is none, or why nothing can be seen.
type Seen = Result<Option<i64>, String>;

/// Reads the directory; `None` when backups are not set up.
///
/// 读取备份目录；没有配置备份时返回 `None`。
fn list(recipients: &Path, dir: &Path, now: i64) -> Option<Seen> {
    let _one = match LISTING.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return Some(Err("still no answer".to_owned())),
    };
    let now = std::time::UNIX_EPOCH + Duration::from_secs(now.max(0) as u64);
    set_up(recipients).then(|| {
        let newest = crate::admin::newest_backup(dir, now).map_err(|e| e.to_string())?;
        Ok(newest
            .and_then(|(_, at, _)| at.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64))
    })
}

/// One look: alarm 2027 when backups are set up and the newest is as old as
/// `QRD_BACKUP_MAX_AGE_HOURS` says, again every day while that lasts. If no backup can be seen
/// (none made yet, or the directory cannot be read any more) the time runs from what was last
/// known, so a first backup has as long; the alarm says which of the two it is. With a clock
/// that is plainly wrong nothing is judged. `watch` is read from the database once, and kept
/// here in case it cannot be written.
///
/// 查一次：已配置备份而最新备份达到 `QRD_BACKUP_MAX_AGE_HOURS` 的时长，就发 2027 告警，持续期间每天
/// 重复。看不到任何备份时（还没做过，或目录已读不到），从上次已知的时间算起，首次备份也有同样长的
/// 时间；告警会说明是哪一种。系统时间明显不对时不作判断。状态只在启动后从数据库读一次；写不进数据库
/// 时，以内存里的为准。
pub(crate) async fn look_at(
    state: &QrdState,
    watch: &mut Option<Watch>,
    recipients: &Path,
    dir: &Path,
    now: i64,
) {
    let Some(max) = crate::switches::backup_max_age() else {
        return;
    };
    if !CLOCK.contains(&now) {
        return log::warn!("backup check: skipped, this server's clock is wrong");
    }
    let old = match *watch {
        Some(w) => w,
        // Unknown is not "never told": wait for the next look.
        None => match load(&state.db).await {
            Ok(w) => w,
            Err(e) => return log::warn!("backup check: {e}"),
        },
    };
    let (recipients, dir) = (recipients.to_owned(), dir.to_owned());
    let listing = tokio::task::spawn_blocking(move || list(&recipients, &dir, now));
    let seen = match tokio::time::timeout(LOOK_FOR, listing).await {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return,
        Err(_) => Some(Err(format!("no answer within {} s", LOOK_FOR.as_secs()))),
    };
    let mut new = Watch::default();
    let mut alarm = None;
    if let Some(seen) = seen {
        let unreadable = seen.as_ref().err().cloned();
        let at = seen.ok().flatten();
        new.since = match at {
            Some(at) => at,
            None if old.since > 0 => old.since.min(now),
            None => now,
        };
        let age = now - new.since;
        if age >= max as i64 {
            new.told = old.told;
            // A time ahead of now is from before the clock was set back.
            if !(0..DAY).contains(&(now - old.told)) {
                new.told = now;
                alarm = Some((age, at.is_some(), unreadable));
            }
        }
    }
    *watch = Some(new);
    if new != old {
        if let Err(e) = save(&state.db, new).await {
            log::warn!("backup check: {e}");
        }
    }
    let Some((age, found, unreadable)) = alarm else {
        return;
    };
    let (days, hours) = (age / DAY, age / 3600);
    let what = match &unreadable {
        Some(e) => {
            log::error!(
                "the backup directory cannot be read ({e}); no backup seen for {hours} hours"
            );
            format!("备份目录读不到（{e}），已有 {hours} 小时没有看到备份")
        }
        None => {
            log::error!("no new backup for {hours} hours (journalctl -u qrdesk-backup.service)");
            if found {
                format!("最新备份已是 {hours} 小时前")
            } else {
                format!("备份目录里 {hours} 小时没有看到备份")
            }
        }
    };
    let info = json!({"days": days, "hours": hours, "found": found, "unreadable": unreadable});
    // A full disk stops both the backup and the database: tell the admins even if this cannot
    // be recorded.
    qrd::insert_server_alarm(state, qrd::ALARM_BACKUP_STOPPED, &info).await;
    qrd::push_alarm(
        state,
        qrd::ALARM_BACKUP_STOPPED,
        None,
        info,
        format!("【QRDesk】服务器自动备份已停止：{what}"),
        String::new(),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_or_unreadable() {
        let dir = std::env::temp_dir().join(format!("qrd-bw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let r = dir.join("r.txt");
        let now = chrono::Utc::now().timestamp();
        assert_eq!(list(&r, &dir, now), None, "not set up");
        std::fs::write(&r, "age1x\n").unwrap();
        assert_eq!(list(&r, &dir, now), Some(Ok(None)));
        // Not there (a disk that is not mounted), and there but no directory.
        assert!(matches!(list(&r, &dir.join("missing"), now), Some(Err(_))));
        assert!(matches!(list(&r, &r, now), Some(Err(_))));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn set_up_or_not() {
        let dir = std::env::temp_dir().join(format!("qrd-bw-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("r.txt");
        assert!(!set_up(&f), "no file");
        for (text, want) in [
            ("", false),
            ("# age1x\n\n", false),
            ("age1x\n", true),
            ("a mistake\n", true),
        ] {
            std::fs::write(&f, text).unwrap();
            assert_eq!(set_up(&f), want, "{text:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
