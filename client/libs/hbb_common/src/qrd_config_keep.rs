//! A configuration file that is there but cannot be read is kept.
//!
//! Such a file (damaged, no permission, a disk error) used to be treated like one that does not
//! exist: the program went on with defaults, made a new ID and a new key pair, and wrote them over
//! the file. The identity of the device was gone for good, with nothing but one line in the log. It
//! still starts with a new identity, since a host that does not come up at all would be worse, but the
//! old file is kept beside it first and can be put back.
//!
//! Done when something is about to be written over it, not when it is read: whoever only reads does
//! not touch it. At every moment there is a file at its place, the old one or the complete new one,
//! whatever fails or if the power goes. If the old one cannot be kept, nothing is written.
//!
//! Several processes may come to this at once, and as different users (root, the desktop user): one
//! at a time, by a lock that ends with its process (see [`lock`]), and a kept file is never written
//! over. A file that can be read does not come here at all.
//!
//! 配置文件存在但读不出来时，把它保留下来。
//!
//! 以前读不出来的文件（损坏、没有权限、磁盘错误）与“文件不存在”同样处理：用默认值继续运行，生成新的 ID
//! 和密钥对，再写回去覆盖原文件。设备身份就此丢失，日志里只有一行。现在仍会以新身份启动（被控端完全起不来
//! 更糟），但会先把原文件另存一份，可以手工放回去。
//!
//! 另存发生在即将覆盖它的时候，而不是读取的时候：只读的进程不会动它。无论哪一步失败或断电，原位置始终有
//! 一份文件：旧的，或完整的新的。旧文件留不下来时，什么都不写。
//!
//! 可能有几个进程同时走到这里，用户还可能不同（root、桌面用户）：用随进程结束而释放的锁逐个处理（见
//! [`lock`]），也从不覆盖已经保留的文件。能读出来的配置完全不走这里。

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// What a file looked like when it could not be read; None where even that is not known.
type Seen = Option<(u64, SystemTime)>;

lazy_static::lazy_static! {
    static ref UNREAD: Mutex<HashMap<PathBuf, Seen>> = Default::default();
    /// When the [`lock`] of a file was last waited for in vain.
    static ref IN_VAIN: Mutex<HashMap<PathBuf, Instant>> = Default::default();
}

fn look(file: &Path) -> Seen {
    let m = fs::metadata(file).ok()?;
    Some((m.len(), m.modified().ok()?))
}

/// The content, or None if there is no such file. An error means that there is one: it is remembered
/// for [`store`].
///
/// 返回文件内容；文件不存在时返回 None。返回错误表示文件存在但读不出来，会记下来供 [`store`] 使用。
pub fn load<T: serde::Serialize + serde::de::DeserializeOwned + Default>(
    file: &Path,
) -> Result<Option<T>, confy::ConfyError> {
    let mut tries = 3;
    loop {
        let err = match confy::load_path(file) {
            Ok(config) => return Ok(Some(config)),
            Err(e) => e,
        };
        let io = match &err {
            confy::ConfyError::GeneralLoadError(e)
            | confy::ConfyError::ReadConfigurationFileError(e) => Some(e.kind()),
            _ => None,
        };
        use std::io::ErrorKind::*;
        // Another program may hold it for a moment (Windows, a virus scanner). Neither damage nor a
        // missing permission passes by itself; Windows reports the former case as the latter.
        let passing = match io {
            Some(NotFound) => return Ok(None),
            None | Some(InvalidData) => false,
            Some(PermissionDenied) => cfg!(windows),
            Some(_) => true,
        };
        tries -= 1;
        if passing && tries > 0 {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        // Another process may have replaced it since it was read: what is remembered must be a file
        // that cannot be read.
        let seen = look(file);
        if let Ok(config) = confy::load_path(file) {
            return Ok(Some(config));
        }
        UNREAD.lock().unwrap().insert(file.to_owned(), seen);
        return Err(err);
    }
}

/// How many kept files there are of one; they hold keys, so not more than needed.
const KEEP: usize = 3;

/// What happens in [`store`], in this order; tests let each of them fail.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    /// The new content is written, beside the file.
    Write,
    /// ... and on the disk.
    Sync,
    /// The old file has a second name.
    Link,
    /// Where it can have none: a copy of it.
    Copy,
    /// The new file takes the place of the old one.
    Replace,
}

#[cfg(not(test))]
fn step(_: Step) -> io::Result<()> {
    Ok(())
}

/// Writes `cfg` to `file` if [`load`] failed for it and nobody has replaced it since, and keeps the
/// old one as `<file>.unreadable-<time>`. Returns false if there is no such reason; then it is to be
/// written as always. After an error the old file is where it was, and must not be written over.
///
/// The new file is complete and on the disk before anything else changes. The old one is given a
/// second name (or copied), then the new one replaces it in one step: `rename` does that on Unix; on
/// Windows it replaces as well (`MOVEFILE_REPLACE_EXISTING` or its successor), NTFS logs it as one
/// change, and a file that is read-only or held by another program stays as it is.
///
/// 如果 [`load`] 读 `file` 失败过、而且之后没有别的进程换掉它，就把 `cfg` 写进去，并把旧文件保留为
/// `<file>.unreadable-<时间>`。没有这种情况时返回 false，由调用方照常写入。返回错误时旧文件还在原处，
/// 不能再覆盖它。
///
/// 新文件先完整写好并落盘，其他都不动；再给旧文件加一个名字（或复制一份）；最后用一步替换。Unix 的
/// `rename` 就是这样；Windows 上它同样会替换已有文件，NTFS 把它作为一次改动记日志，只读的或被别的程序
/// 占用的文件保持原样。
pub fn store<T: serde::Serialize>(file: &Path, cfg: &T) -> crate::ResultType<bool> {
    store_within(file, cfg, WAIT)
}

/// `most`: how long to wait for the lock.
fn store_within<T: serde::Serialize>(
    file: &Path,
    cfg: &T,
    most: Duration,
) -> crate::ResultType<bool> {
    // Neither of the two maps stays locked while this waits or writes: other files must not be held up.
    if !UNREAD.lock().unwrap().contains_key(file) {
        return Ok(false);
    }
    let last = IN_VAIN.lock().unwrap().get(file).copied();
    let in_vain = last.is_some_and(|t| t.elapsed() < NO_WAIT);
    let wait = if in_vain { Duration::ZERO } else { most };
    // Also keeps out the other threads of this process.
    let _lock = lock(file, wait).map_err(|e| {
        if !in_vain {
            IN_VAIN
                .lock()
                .unwrap()
                .insert(file.to_owned(), Instant::now());
        }
        log::error!(
            "Config '{}' could not be read, and is not written now: no lock on '{}': {e}",
            file.display(),
            with(file, LOCK).display()
        );
        e
    })?;
    IN_VAIN.lock().unwrap().remove(file);
    // Another thread may just have done it.
    let Some(seen) = UNREAD.lock().unwrap().get(file).copied() else {
        return Ok(false);
    };
    // Only now is it known what is there.
    // `symlink_metadata`: also a link that leads nowhere is something.
    if fs::symlink_metadata(file).is_err() || (seen.is_some() && seen != look(file)) {
        UNREAD.lock().unwrap().remove(file);
        return Ok(false);
    }
    remove_unfinished(file);
    let new = with(file, &format!("{NEW}{}", std::process::id()));
    let done = write_new(&new, cfg).and_then(|()| Ok(replace(file, &new)?));
    let aside = match done {
        Ok(aside) => aside,
        Err(e) => {
            fs::remove_file(&new).ok();
            log::error!(
                "Config '{}' could not be read, and is not written because it cannot be kept: {e}",
                file.display()
            );
            return Err(e);
        }
    };
    UNREAD.lock().unwrap().remove(file);
    log::error!(
        "Config '{}' could not be read; it was kept as '{}' and a new one was written. A device \
         identity (ID, key pair) in it can be restored by putting it back while QRDesk is stopped.",
        file.display(),
        aside.display()
    );
    prune(file, &aside);
    Ok(true)
}

fn with(file: &Path, more: &str) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(more);
    name.into()
}

const MARK: &str = ".unreadable-";
const NEW: &str = ".new-";
const LOCK: &str = ".lock";

/// How long [`lock`] waits. The other one needs a few writes to the disk; the caller may be a window.
const WAIT: Duration = Duration::from_secs(1);

/// After that was in vain, for this long there is one try and no waiting: the lock may never come (a
/// folder that cannot be written), and the callers hold locks of their own meanwhile.
const NO_WAIT: Duration = Duration::from_secs(60);

/// Lets one process, and one thread of it, at a time handle the unreadable `file`, until the result is dropped.
///
/// The system ends the lock with the process, however that ends; that `<file>.lock` exists means
/// nothing. It is empty and never deleted: another one could then lock a new file of the same name.
///
/// root and the desktop user may both come here, and the file belongs to whoever was first. So
/// everybody may read it, which is enough for the lock. Whoever cannot get it in time writes nothing
/// and tries again at the next change, so a program that holds it for ever only prevents that. Links
/// are not followed, and permissions are set only on a file that this call has made: in a folder of a
/// user, root must not touch what the user points it to.
///
/// 同一时间只让一个进程（及其中一个线程）处理读不出来的 `file`，返回值释放时解锁。
///
/// 无论进程怎样结束，系统都会释放锁；`<file>.lock` 存在本身不代表有人持锁。它是空文件，从不删除：删了以后
/// 别的进程会去锁另一个同名的新文件。
///
/// root 和桌面用户都可能走到这里，锁文件归先到的一方所有。所以它对所有人可读，而加锁只需要能读。限时内
/// 拿不到锁就什么都不写，下次改动时再试；有程序一直占着锁，后果也仅此而已。不跟随链接，并且只给本次新建的
/// 文件设权限：在用户的文件夹里，root 不能去动用户指给它的东西。
fn lock(file: &Path, wait: Duration) -> io::Result<fs::File> {
    use io::ErrorKind::*;
    let path = with(file, LOCK);
    let end = Instant::now() + wait;
    loop {
        let e = match open_lock(&path).and_then(try_lock) {
            Ok(f) => return Ok(f),
            Err(e) => e,
        };
        // 32, 33: Windows, somebody else has it open or locked. No permission: it is being made.
        let passing = matches!(
            e.kind(),
            WouldBlock | Interrupted | PermissionDenied | AlreadyExists | NotFound
        ) || (cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33)));
        if !passing || Instant::now() >= end {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn open_lock(path: &Path) -> io::Result<fs::File> {
    let options = |write: bool| {
        let mut o = fs::OpenOptions::new();
        o.read(true).write(write);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Not to wait for the other end of a pipe.
            o.mode(0o644)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            // Shared with nobody while it is open: this is the lock.
            o.share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        o
    };
    // For writing if possible: network file systems want that for a lock.
    let f = match options(true).open(path) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => options(false).open(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let f = options(true).create_new(true).open(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Whatever the umask says.
                f.set_permissions(fs::Permissions::from_mode(0o644)).ok();
            }
            f
        }
        other => other?,
    };
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a file"));
    }
    Ok(f)
}

#[cfg(unix)]
fn try_lock(f: fs::File) -> io::Result<fs::File> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor belongs to `f`, which is open until after the call.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// It is locked by being open.
#[cfg(not(unix))]
fn try_lock(f: fs::File) -> io::Result<fs::File> {
    Ok(f)
}

/// Deletes new files of `file` that never got to its place because the power went: there are keys in
/// them. Only with the lock, when nobody is writing one.
///
/// 删除因断电而没有换上去的新文件，里面有密钥。只在持锁时做，这时没有别人在写。
fn remove_unfinished(file: &Path) {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let ours = e.file_name().to_str().is_some_and(|n| unfinished(name, n));
        if ours && e.file_type().is_ok_and(|t| t.is_file()) {
            fs::remove_file(e.path()).ok();
        }
    }
}

/// Whether `other` is what [`write_new`] writes for `name`: `<name>.new-<pid>`, or before that, by
/// confy, `<name>.<pid>_ThreadId(<n>)_<time>`.
fn unfinished(name: &str, other: &str) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let Some(rest) = other.strip_prefix(name) else {
        return false;
    };
    if let Some(pid) = rest.strip_prefix(NEW) {
        return number(pid);
    }
    let parts = rest
        .strip_prefix('.')
        .and_then(|r| r.split_once("_ThreadId("))
        .and_then(|(pid, r)| Some((pid, r.split_once(")_")?)));
    parts.is_some_and(|(pid, (thread, time))| number(pid) && number(thread) && number(time))
}

fn write_new<T: serde::Serialize>(new: &Path, cfg: &T) -> crate::ResultType<()> {
    step(Step::Write)?;
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        confy::store_path_perms(new, cfg, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    confy::store_path(new, cfg)?;
    step(Step::Sync)?;
    // For writing: Windows does not flush otherwise.
    fs::OpenOptions::new().write(true).open(new)?.sync_all()?;
    Ok(())
}

/// Returns the name of the kept file.
fn replace(file: &Path, new: &Path) -> io::Result<PathBuf> {
    let (aside, made) = keep(file)?;
    sync_dir(file);
    let done = step(Step::Replace).and_then(|()| fs::rename(new, file));
    if done.is_err() && made {
        // The old one is still in its place.
        fs::remove_file(&aside).ok();
    }
    sync_dir(file);
    done.map(|()| aside)
}

/// Gives `file` a second name, or makes a copy; never in the place of another file. If neither can be
/// done, it belongs to somebody else, and stays as it is. Also returns whether this was done now: an
/// earlier try may have left one, when the power went or because Windows did not let it be deleted.
///
/// 给 `file` 加第二个名字，或复制一份；绝不占用已有文件的名字。两样都做不到，说明它属于别人，保持原样。
/// 另外返回是不是这一次做的：上一次断电，或 Windows 不让删除时，可能已经留下一份。
fn keep(file: &Path) -> io::Result<(PathBuf, bool)> {
    let mut kept = all_kept(file);
    if let Some(i) = kept.iter().position(|(_, p)| same(file, p)) {
        return Ok((kept.swap_remove(i).1, false));
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Later than every other one of the same second, so that the oldest can be told.
    let last = kept.iter().filter(|k| k.0 .0 == secs).map(|k| k.0 .1).max();
    let first = last.map_or(0, |n| n.saturating_add(1));
    Ok((keep_as(file, secs, first)?, true))
}

/// [`keep`] under the first free name from number `first` of that second.
fn keep_as(file: &Path, secs: u64, first: u64) -> io::Result<PathBuf> {
    let mut err = io::ErrorKind::AlreadyExists.into();
    for n in first..first.saturating_add(20) {
        let number = if n > 0 {
            format!("-{n}")
        } else {
            String::new()
        };
        let aside = with(file, &format!("{MARK}{secs}{number}"));
        // Both fail if there is something of that name. A second name has the permissions of the
        // file, being the same one.
        let done = step(Step::Link).and_then(|()| fs::hard_link(file, &aside));
        let done = done.or_else(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => Err(e),
            _ => copy(file, &aside),
        });
        match done {
            Ok(()) => return Ok(aside),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => err = e,
            Err(e) => return Err(e),
        }
    }
    Err(err)
}

/// Whether both names are of one file.
#[cfg(unix)]
fn same(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p| fs::symlink_metadata(p).ok().map(|m| (m.dev(), m.ino()));
    id(a).is_some() && id(a) == id(b)
}

/// The same time to 100 ns and the same size, and no difference if both can be read. The standard
/// library does not tell the number of the file.
#[cfg(not(unix))]
fn same(a: &Path, b: &Path) -> bool {
    let differ = || matches!((fs::read(a), fs::read(b)), (Ok(a), Ok(b)) if a != b);
    look(a).is_some() && look(a) == look(b) && !differ()
}

/// A copy that nobody may read who could not read `file`.
///
/// 复制一份；读不了 `file` 的人也读不了副本。
fn copy(file: &Path, to: &Path) -> io::Result<()> {
    step(Step::Copy)?;
    let mut from = fs::File::open(file)?;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        // The owner only, and what the owner may.
        o.mode(from.metadata()?.mode() & 0o600);
    }
    let mut out = o.open(to)?;
    let done = io::copy(&mut from, &mut out).and_then(|_| out.sync_all());
    if done.is_err() {
        drop(out);
        fs::remove_file(to).ok();
    }
    done
}

/// Puts the names on the disk, in order. Windows has no such call; NTFS keeps their order.
fn sync_dir(file: &Path) {
    #[cfg(unix)]
    if let Some(d) = file.parent().and_then(|d| fs::File::open(d).ok()) {
        d.sync_all().ok();
    }
    #[cfg(not(unix))]
    let _ = file;
}

/// The time and number in the name of a kept file of `name`; None for any other.
fn kept_as(name: &str, other: &str) -> Option<(u64, u64)> {
    let rest = other.strip_prefix(name)?.strip_prefix(MARK)?;
    let (secs, n) = rest.split_once('-').unwrap_or((rest, "0"));
    let number = |s: &str| {
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| s.parse().ok()).flatten()
    };
    Some((number(secs)?, number(n)?))
}

/// All kept files of `file`, by time and number.
fn all_kept(file: &Path) -> Vec<((u64, u64), PathBuf)> {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let mut kept: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some((kept_as(name, e.file_name().to_str()?)?, e.path())))
        .collect();
    kept.sort();
    kept
}

/// Deletes the oldest kept files of `file` beyond [`KEEP`], never `last`.
fn prune(file: &Path, last: &Path) {
    let mut kept = all_kept(file);
    kept.retain(|(_, p)| p != last && fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()));
    let extra = (kept.len() + 1).saturating_sub(KEEP);
    for (_, old) in kept.drain(..extra) {
        if let Err(e) = fs::remove_file(&old) {
            log::warn!("cannot delete '{}': {e}", old.display());
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The steps that fail, and whether everything ends there as if the power went.
    static BAD: std::cell::RefCell<(Vec<Step>, bool)> = Default::default();
}

#[cfg(test)]
fn step(s: Step) -> io::Result<()> {
    BAD.with(|b| match &*b.borrow() {
        (bad, gone) if bad.contains(&s) => {
            assert!(!gone, "the power is gone");
            Err(io::Error::other(format!("{s:?}")))
        }
        _ => Ok(()),
    })
}

#[cfg(test)]
mod tests {
    use super::{kept_as, unfinished, Step, BAD};
    use crate::config::{load_path, store_path};
    use serde_derive::{Deserialize, Serialize};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Conf {
        id: String,
    }

    fn conf(id: &str) -> Conf {
        Conf { id: id.to_owned() }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("qrd-keep-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn lock_of(f: &Path) -> PathBuf {
        super::with(f, super::LOCK)
    }

    /// The files beside `a.toml`, without the lock.
    fn kept(d: &PathBuf) -> Vec<PathBuf> {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.file_name().unwrap() != "a.toml" && *p != lock_of(&d.join("a.toml")))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn qrd_config_damaged_is_kept() {
        let d = dir("damaged");
        let f = d.join("a.toml");
        for (n, &bad) in [&b"id = 'mine"[..], &[0; 40], b"id = '\xff\xfe'"]
            .iter()
            .enumerate()
        {
            std::fs::write(&f, bad).unwrap();
            assert_eq!(load_path::<Conf>(f.clone()), Conf::default());
            // Reading alone changes nothing.
            assert_eq!(std::fs::read(&f).unwrap(), bad);
            assert_eq!(kept(&d).len(), n);
            store_path(f.clone(), conf("new")).unwrap();
            assert_eq!(load_path::<Conf>(f.clone()), conf("new"));
            assert!(kept(&d).iter().any(|p| std::fs::read(p).unwrap() == bad));
            // Once only.
            store_path(f.clone(), conf("newer")).unwrap();
            assert_eq!(kept(&d).len(), n + 1);
        }
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn qrd_config_missing_leaves_nothing_behind() {
        let d = dir("missing");
        let f = d.join("a.toml");
        assert_eq!(load_path::<Conf>(f.clone()), Conf::default());
        store_path(f.clone(), conf("new")).unwrap();
        store_path(f.clone(), conf("newer")).unwrap();
        assert_eq!(load_path::<Conf>(f.clone()), conf("newer"));
        assert!(kept(&d).is_empty());
        assert!(!lock_of(&f).exists(), "nothing of this for a good file");
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn qrd_config_replaced_by_another_process_is_no_damage() {
        let d = dir("replaced");
        let f = d.join("a.toml");
        std::fs::write(&f, "id = 'mine").unwrap();
        load_path::<Conf>(f.clone());
        std::fs::write(&f, "id = 'by the other one'").unwrap();
        store_path(f.clone(), conf("new")).unwrap();
        assert!(kept(&d).is_empty());
        std::fs::remove_dir_all(d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn qrd_config_without_permission_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("denied");
        let f = d.join("a.toml");
        std::fs::write(&f, "id = 'mine'").unwrap();
        let mode = |p: &PathBuf, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        mode(&f, 0);
        if std::fs::read(&f).is_ok() {
            return; // root
        }
        assert_eq!(load_path::<Conf>(f.clone()), Conf::default());
        // Cannot be kept: then it is not written either.
        mode(&d, 0o500);
        assert!(store_path(f.clone(), conf("new")).is_err());
        mode(&d, 0o700);
        // Readable again in the meantime, but what is written now does not come from it.
        mode(&f, 0o600);
        store_path(f.clone(), conf("new")).unwrap();
        let k = kept(&d);
        assert_eq!(k.len(), 1);
        assert_eq!(std::fs::read_to_string(&k[0]).unwrap(), "id = 'mine'");
        std::fs::remove_dir_all(d).ok();
    }

    /// Whatever step fails, by an error or by the power going: a complete file is at its place, and
    /// if that is the new one, the old one is beside it.
    #[test]
    fn qrd_config_always_has_a_file_at_its_place() {
        use Step::*;
        const OLD: &str = "id = 'mine";
        for (bad, written) in [
            (&[][..], true),
            (&[Write], false),
            (&[Sync], false),
            (&[Link], true),
            (&[Link, Copy], false),
            (&[Replace], false),
            (&[Link, Replace], false),
        ] {
            for gone in [false, true] {
                // The power goes at the last of them; those before it only fail.
                if gone && bad.len() != 1 {
                    continue;
                }
                let d = dir(&format!("step{gone}{bad:?}").replace([' ', '[', ']', ','], ""));
                let f = d.join("a.toml");
                std::fs::write(&f, OLD).unwrap();
                load_path::<Conf>(f.clone());
                BAD.with(|b| *b.borrow_mut() = (bad.to_vec(), gone));
                let to = f.clone();
                let r = std::panic::catch_unwind(|| store_path(to, conf("new")).is_ok());
                BAD.with(|b| *b.borrow_mut() = Default::default());
                assert_eq!(r.is_err(), gone, "{bad:?}");
                let ok = r.unwrap_or(false);
                assert_eq!(ok, written && !gone, "{bad:?}");
                let now = std::fs::read_to_string(&f).unwrap();
                if ok {
                    assert_eq!(load_path::<Conf>(f.clone()), conf("new"));
                    let k = kept(&d);
                    assert_eq!(k.len(), 1, "{bad:?} {k:?}");
                    assert_eq!(std::fs::read_to_string(&k[0]).unwrap(), OLD);
                } else {
                    assert_eq!(now, OLD, "{bad:?}");
                    if !gone {
                        assert!(kept(&d).is_empty(), "{:?}: nothing left behind", bad);
                    }
                    // Works at the next time.
                    store_path(f.clone(), conf("new")).unwrap();
                    assert_eq!(load_path::<Conf>(f.clone()), conf("new"));
                    // Nor is there more than that after it, not of the time before either.
                    let k = kept(&d);
                    assert_eq!(k.len(), 1, "{bad:?} {k:?}");
                    assert_eq!(std::fs::read_to_string(&k[0]).unwrap(), OLD);
                }
                std::fs::remove_dir_all(d).ok();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn qrd_config_kept_is_not_open_to_more() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        for (was, bad, now) in [
            (0o600, &[][..], 0o600),
            (0o400, &[], 0o400),
            (0o600, &[Step::Link], 0o600),
            (0o400, &[Step::Link], 0o400),
            (0o644, &[Step::Link], 0o600),
        ] {
            let d = dir(&format!("mode{was:o}{}", bad.len()));
            let f = d.join("a.toml");
            std::fs::write(&f, "id = 'mine").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(was)).unwrap();
            load_path::<Conf>(f.clone());
            BAD.with(|b| b.borrow_mut().0 = bad.to_vec());
            store_path(f.clone(), conf("new")).unwrap();
            BAD.with(|b| b.borrow_mut().0.clear());
            assert_eq!(mode(&kept(&d)[0]), now);
            assert_eq!(mode(&f), 0o600);
            std::fs::remove_dir_all(d).ok();
        }
    }

    #[test]
    fn qrd_config_keeps_three_at_most() {
        let d = dir("many");
        let f = d.join("a.toml");
        // Not named by this: they stay.
        let others = [
            "a.toml.unreadable-mine",
            "a.toml.unreadable-1-x",
            "a.toml.unreadable-",
            "b.toml.unreadable-1",
        ];
        for o in others {
            std::fs::write(d.join(o), "x").unwrap();
        }
        std::fs::create_dir(d.join("a.toml.unreadable-2")).unwrap();
        std::fs::write(d.join("a.toml.unreadable-7"), "old").unwrap();
        for n in 0..6 {
            std::fs::write(&f, format!("id = 'mine{n}")).unwrap();
            load_path::<Conf>(f.clone());
            store_path(f.clone(), conf("new")).unwrap();
        }
        let mut left: Vec<_> = kept(&d)
            .iter()
            .filter(|p| p.is_file())
            .map(|p| std::fs::read_to_string(p).unwrap())
            .filter(|t| t != "x")
            .collect();
        left.sort();
        assert_eq!(left, ["id = 'mine3", "id = 'mine4", "id = 'mine5"]);
        assert!(others.iter().all(|o| d.join(o).exists()));
        assert!(d.join("a.toml.unreadable-2").exists());
        assert_eq!(kept_as("a.toml", "a.toml.unreadable-12-3"), Some((12, 3)));
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn qrd_config_kept_is_never_written_over() {
        let d = dir("taken");
        let f = d.join("a.toml");
        // The names are taken, as if another process had been faster since they were listed.
        let name = |n: u64| match n {
            0 => d.join("a.toml.unreadable-12"),
            n => d.join(format!("a.toml.unreadable-12-{n}")),
        };
        for n in 0..3 {
            std::fs::write(name(n), format!("{n}")).unwrap();
        }
        std::fs::write(&f, "id = 'mine").unwrap();
        for (bad, n) in [(&[][..], 3), (&[Step::Link], 4)] {
            BAD.with(|b| b.borrow_mut().0 = bad.to_vec());
            let r = super::keep_as(&f, 12, 0);
            BAD.with(|b| b.borrow_mut().0.clear());
            assert_eq!(r.unwrap(), name(n));
            assert_eq!(std::fs::read_to_string(name(n)).unwrap(), "id = 'mine");
        }
        // The copy too refuses a name that is taken.
        let e = super::copy(&f, &name(0)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        for n in 0..3 {
            assert_eq!(std::fs::read_to_string(name(n)).unwrap(), format!("{n}"));
        }
        std::fs::remove_dir_all(d).ok();
    }

    /// The kept file is a second name of the old one only until the new one is at its place: whoever
    /// writes into the configuration file after that does not write into the kept one.
    #[test]
    fn qrd_config_kept_does_not_change_with_the_file() {
        const OLD: &str = "id = 'mine";
        // Also when an earlier try ended between the two (the power, or Windows).
        for earlier in [false, true] {
            let d = dir(&format!("inplace{earlier}"));
            let f = d.join("a.toml");
            std::fs::write(&f, OLD).unwrap();
            load_path::<Conf>(f.clone());
            if earlier {
                let (aside, made) = super::keep(&f).unwrap();
                assert!(made);
                assert_eq!(super::keep(&f).unwrap(), (aside, false));
            }
            store_path(f.clone(), conf("new")).unwrap();
            // Not by another file: in place, as an editor may do it.
            std::fs::write(&f, "id = 'by hand").unwrap();
            let k = kept(&d);
            assert_eq!(k.len(), 1);
            assert_eq!(std::fs::read_to_string(&k[0]).unwrap(), OLD);
            // Damaged like this it is another one to keep.
            load_path::<Conf>(f.clone());
            store_path(f.clone(), conf("newer")).unwrap();
            let k: Vec<_> = kept(&d).iter().map(|p| std::fs::read(p).unwrap()).collect();
            assert_eq!(k.len(), 2);
            assert!(k.contains(&OLD.as_bytes().to_vec()));
            assert!(k.contains(&b"id = 'by hand".to_vec()));
            std::fs::remove_dir_all(d).ok();
        }
    }

    #[test]
    fn qrd_config_unfinished_is_removed() {
        for (n, is) in [
            ("a.toml.new-12", true),
            ("a.toml.12_ThreadId(3)_456", true),
            ("a.toml.new-", false),
            ("a.toml.new-1x", false),
            ("a.toml.12_ThreadId(3)_", false),
            ("a.12_ThreadId(3)_456", false),
            ("b.toml.new-12", false),
            ("a.toml", false),
        ] {
            assert_eq!(unfinished("a.toml", n), is, "{n}");
        }
        let d = dir("unfinished");
        let f = d.join("a.toml");
        for n in ["a.toml.new-1", "a.toml.12_ThreadId(3)_456", "a.toml.new-1x"] {
            std::fs::write(d.join(n), "x").unwrap();
        }
        std::fs::write(&f, "id = 'mine").unwrap();
        load_path::<Conf>(f.clone());
        store_path(f.clone(), conf("new")).unwrap();
        let k = kept(&d);
        assert_eq!(k.len(), 2, "{k:?}");
        assert_eq!(k[0], d.join("a.toml.new-1x"));
        std::fs::remove_dir_all(d).ok();
    }

    /// Without the lock nothing changes; who only waits for a moment gets it.
    #[test]
    fn qrd_config_locked_is_left_alone() {
        const OLD: &str = "id = 'mine";
        let d = dir("locked");
        let f = d.join("a.toml");
        std::fs::write(&f, OLD).unwrap();
        load_path::<Conf>(f.clone());
        let held = super::lock(&f, super::WAIT).unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        store_path(f.clone(), conf("new")).unwrap();
        t.join().unwrap();
        assert_eq!(load_path::<Conf>(f.clone()), conf("new"));
        assert_eq!(std::fs::read_to_string(&kept(&d)[0]).unwrap(), OLD);

        std::fs::write(&f, OLD).unwrap();
        load_path::<Conf>(f.clone());
        let held = super::lock(&f, super::WAIT).unwrap();
        let save = || {
            let start = Instant::now();
            let ok = store_path(f.clone(), conf("newer")).is_ok();
            (ok, start.elapsed() >= super::WAIT)
        };
        assert_eq!(save(), (false, true));
        // Not again soon, but later.
        assert_eq!(save(), (false, false));
        if let Some(before) = Instant::now().checked_sub(super::NO_WAIT) {
            super::IN_VAIN.lock().unwrap().insert(f.clone(), before);
            assert_eq!(save(), (false, true));
        }
        assert_eq!(std::fs::read_to_string(&f).unwrap(), OLD);
        assert_eq!(kept(&d).len(), 1);
        drop(held);
        assert_eq!(save(), (true, false));
        assert!(!super::IN_VAIN.lock().unwrap().contains_key(&f));
        assert_eq!(load_path::<Conf>(f.clone()), conf("newer"));
        std::fs::remove_dir_all(d).ok();
    }

    /// A folder that cannot be written: that holds up neither other files nor every save.
    #[cfg(unix)]
    #[test]
    fn qrd_config_without_a_lock_holds_up_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let (d, other) = (dir("nolock"), dir("nolock-good"));
        let (f, good) = (d.join("a.toml"), other.join("a.toml"));
        std::fs::write(&f, "id = 'mine").unwrap();
        load_path::<Conf>(f.clone());
        let mode = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        if std::fs::write(d.join("x"), "").is_ok() {
            return; // root
        }
        // Much longer than anything else here takes.
        let (long, short) = (Duration::from_secs(10), Duration::from_secs(5));
        let to = f.clone();
        let first =
            std::thread::spawn(move || super::store_within(&to, &conf("new"), long).is_err());
        std::thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        store_path(good.clone(), conf("good")).unwrap();
        assert!(start.elapsed() < short, "{:?}", start.elapsed());
        assert!(!first.is_finished(), "it was waiting all the time");
        assert!(first.join().unwrap());
        let start = Instant::now();
        assert!(super::store_within(&f, &conf("new"), long).is_err());
        assert!(start.elapsed() < short, "{:?}", start.elapsed());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "id = 'mine");
        // As always once it can be written.
        mode(0o700);
        store_path(f.clone(), conf("new")).unwrap();
        assert_eq!(load_path::<Conf>(f.clone()), conf("new"));
        assert_eq!(kept(&d).len(), 1);
        std::fs::remove_dir_all(d).ok();
        std::fs::remove_dir_all(other).ok();
    }

    #[cfg(unix)]
    #[test]
    fn qrd_config_lock_is_for_every_user() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("lockmode");
        let f = d.join("a.toml");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        drop(super::lock(&f, super::WAIT).unwrap());
        assert_eq!(mode(&lock_of(&f)), 0o644);
        // As if another user had made it: it can only be read.
        std::fs::set_permissions(lock_of(&f), std::fs::Permissions::from_mode(0o444)).unwrap();
        let held = super::lock(&f, super::WAIT).unwrap();
        assert!(super::lock(&f, super::WAIT).is_err());
        drop(held);
        // A link is neither followed nor are the permissions of its target changed.
        let secret = d.join("secret");
        std::fs::write(&secret, "x").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(lock_of(&f)).unwrap();
        std::os::unix::fs::symlink(&secret, lock_of(&f)).unwrap();
        assert!(super::lock(&f, super::WAIT).is_err());
        assert_eq!(mode(&secret), 0o600);
        std::fs::remove_file(lock_of(&f)).unwrap();
        std::fs::hard_link(&secret, lock_of(&f)).unwrap();
        super::lock(&f, super::WAIT).unwrap();
        assert_eq!(mode(&secret), 0o600);
        std::fs::remove_dir_all(d).ok();
    }

    const PROCESSES: usize = 4;
    const ROUNDS: usize = 60;

    /// One of the processes of the next test; does nothing by itself.
    #[test]
    fn qrd_config_one_of_many() {
        let Some(d) = std::env::var_os("QRD_TEST_KEEP_DIR").map(PathBuf::from) else {
            return;
        };
        // It ends by itself, whatever happens.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(40));
            std::process::exit(99);
        });
        let id = std::process::id();
        let file = |n: usize| d.join(n.to_string()).join("a.toml");
        for n in 0..ROUNDS {
            assert_eq!(load_path::<Conf>(file(n)), Conf::default());
        }
        std::fs::write(d.join(format!("ready-{id}")), "").unwrap();
        while !d.join("go").exists() {
            std::thread::sleep(Duration::from_millis(1));
        }
        let start: u128 = std::fs::read_to_string(d.join("go"))
            .unwrap()
            .parse()
            .unwrap();
        for n in 0..ROUNDS {
            // All at the same moment.
            let at = start + n as u128 * 100;
            while std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() < at {
                std::hint::spin_loop();
            }
            store_path(file(n), conf(&format!("new of {id}"))).unwrap();
        }
    }

    /// Several processes find the same damaged file and write at the same moment.
    #[test]
    fn qrd_config_many_processes_keep_the_old_one() {
        let d = dir("many-processes");
        let old = |n: usize| format!("id = 'mine {n}");
        for n in 0..ROUNDS {
            std::fs::create_dir(d.join(n.to_string())).unwrap();
            std::fs::write(d.join(n.to_string()).join("a.toml"), old(n)).unwrap();
        }
        let mut all: Vec<_> = (0..PROCESSES)
            .map(|_| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "qrd_config_keep::tests::qrd_config_one_of_many",
                        "--test-threads=1",
                    ])
                    .env("QRD_TEST_KEEP_DIR", &d)
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let end = Instant::now() + Duration::from_secs(50);
        let ready = || {
            let names = std::fs::read_dir(&d).unwrap().flatten();
            names
                .filter(|e| e.file_name().to_string_lossy().starts_with("ready-"))
                .count()
        };
        while ready() < PROCESSES && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let start = std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() + 200;
        std::fs::write(d.join("go.part"), start.to_string()).unwrap();
        std::fs::rename(d.join("go.part"), d.join("go")).unwrap();
        for p in &mut all {
            let status = loop {
                match p.try_wait().unwrap() {
                    Some(s) => break s,
                    None if Instant::now() > end => {
                        p.kill().ok();
                        panic!("a process does not end");
                    }
                    None => std::thread::sleep(Duration::from_millis(20)),
                }
            };
            assert!(status.success(), "{}", status);
        }
        for n in 0..ROUNDS {
            let at = d.join(n.to_string());
            let new = load_path::<Conf>(at.join("a.toml"));
            assert!(new.id.starts_with("new of "), "{}: {:?}", n, new);
            let k = kept(&at);
            assert_eq!(k.len(), 1, "{n}: {k:?}");
            assert_eq!(std::fs::read_to_string(&k[0]).unwrap(), old(n));
        }
        std::fs::remove_dir_all(d).ok();
    }
}
