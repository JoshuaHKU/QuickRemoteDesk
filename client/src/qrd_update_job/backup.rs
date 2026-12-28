//! Which copy of the old files an update goes back to, and whether there is room for it.
//!
//! `good` is always a whole build. It is made anew only from an installation that is whole, and
//! stays until an update is known to have succeeded: after an update that failed half way, the
//! files that are installed may be of two builds, and a copy of those is of no use. `prev` is what
//! builds up to 82 make each time without asking; it becomes `good` when it is one.
//!
//! 升级失败时退回哪一份旧文件，以及空间够不够。`good` 永远是一份完整的版本：只在已安装的文件确认完整
//! 时才更新，并保留到有一次升级确认成功为止。中途失败后，装着的文件可能新旧混合，备份它没有意义。
//! `prev` 是 b82 及以前每次不加判断就覆盖的那一份，核对无误才转为 `good`。

use super::{same_content, there};
use hbb_common::{bail, log, ResultType};
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
    sync::mpsc::channel,
    time::{Duration, Instant},
};

/// There from before the first file is replaced until the new build is known to work, or the old
/// one is back completely.
pub const HALF_FILE: &str = "half";
/// What it says when the old files could not all be restored.
pub const MIXED: &str = "mixed";

/// The names of all files that packages brought here since b83, one in a line.
pub const FILES_FILE: &str = "files";
/// Without these there is no program, whatever else is there.
const NEEDED: [&str; 4] = [
    "libqrdesk.dll",
    "flutter_windows.dll",
    "data/app.so",
    "data/icudtl.dat",
];

/// `a\B` and `a/b` are the same file for Windows.
fn plain(rel: &Path) -> String {
    rel.to_string_lossy().replace('\\', "/").to_lowercase()
}

/// Which files in the installation are the program's. Others (put there by the user, or written by
/// something else all the time) are copied when that is possible, but do not decide anything.
///
/// - Every `.exe` and `.dll` next to the program, and everything under `data`. That is all that
///   packages up to b82 have, but for three texts about licences.
/// - Every file a package from b83 on has brought, wherever that is: their names are noted before
///   the first of them is copied, so a new kind of file or directory cannot be forgotten here.
///
/// 安装目录里哪些文件属于本程序。其余的（用户放进去的，或别的程序一直在写的）能备份就备份，但不影响
/// 核对结果。属于本程序的是：与主程序同一层的所有 `.exe`、`.dll`，`data` 目录下的全部文件（b82 及以前
/// 的安装包除了三个许可说明，就只有这些）；以及 b83 起安装包带来的每一个文件，名单在复制之前就记下，
/// 以后新增别的类型或目录也不会漏。
#[derive(Clone, Debug, Default)]
pub struct Owned(BTreeSet<String>);

impl Owned {
    fn has(&self, rel: &Path) -> bool {
        let s = plain(rel);
        let program = s.ends_with(".exe") || s.ends_with(".dll");
        (program && !s.contains('/')) || s.starts_with("data/") || self.0.contains(&s)
    }

    /// Whether files of the program may be in the directory `rel`.
    fn has_in(&self, rel: &Path) -> bool {
        let s = plain(rel) + "/";
        s == "/" || s.starts_with("data/") || self.0.iter().any(|f| f.starts_with(&s))
    }

    /// The program's files under `dir`. An error if one of them, or a directory of them, is a link:
    /// a backup does not hold what is behind it.
    fn files(&self, dir: &Path) -> ResultType<Vec<PathBuf>> {
        self.find(dir, true)
    }

    /// As [`files`](Self::files); when not `strict`, links are passed over.
    fn find(&self, dir: &Path, strict: bool) -> ResultType<Vec<PathBuf>> {
        let mut files = Vec::new();
        let mut dirs = vec![PathBuf::new()];
        while let Some(rel) = dirs.pop() {
            for e in std::fs::read_dir(dir.join(&rel))? {
                let e = e?;
                let rel = rel.join(e.file_name());
                let kind = e.file_type()?;
                if strict && kind.is_symlink() && (self.has(&rel) || self.has_in(&rel)) {
                    bail!("{} is a link", rel.display());
                } else if kind.is_dir() && self.has_in(&rel) {
                    dirs.push(rel);
                } else if kind.is_file() && self.has(&rel) {
                    files.push(rel);
                }
            }
        }
        Ok(files)
    }
}

/// All files of an unpacked package, for [`Backups::note_files`].
pub fn files_of(dir: &Path) -> ResultType<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(rel) = dirs.pop() {
        for e in std::fs::read_dir(dir.join(&rel))? {
            let e = e?;
            let rel = rel.join(e.file_name());
            if e.file_type()?.is_dir() {
                dirs.push(rel);
            } else {
                files.push(rel);
            }
        }
    }
    Ok(files)
}

/// Whether `backup` and `installed` have the same files of the program with the same contents;
/// the error says which one is not. Time and size are not enough: after a power cut a file may
/// have both and still be empty inside.
///
/// 两边属于本程序的文件是否逐个相同。只看大小和时间不够：断电后两者可能都对，内容却是坏的。
pub fn compare_backup(
    backup: &Path,
    installed: &Path,
    app_exe: &str,
    owned: &Owned,
) -> ResultType<()> {
    if !backup.join(app_exe).is_file() {
        bail!("{app_exe} is missing");
    }
    for rel in owned.files(backup)? {
        if !same_content(&backup.join(&rel), &installed.join(&rel)) {
            bail!("{} is not the same", rel.display());
        }
    }
    for rel in owned.files(installed)? {
        if !backup.join(&rel).is_file() {
            bail!("{} is only installed", rel.display());
        }
    }
    Ok(())
}

/// Links under `dir` (junctions, too), relative to it. They are not followed.
pub fn links_in(dir: &Path) -> Vec<PathBuf> {
    let mut links = Vec::new();
    let mut dirs = vec![PathBuf::new()];
    while let Some(rel) = dirs.pop() {
        let list = std::fs::read_dir(dir.join(&rel));
        for e in list.into_iter().flatten().flatten() {
            let rel = rel.join(e.file_name());
            match e.file_type() {
                Ok(k) if k.is_symlink() => links.push(rel),
                Ok(k) if k.is_dir() => dirs.push(rel),
                _ => {}
            }
        }
    }
    links
}

/// Whether `rel` is one of the links `links`, or is reached through one.
fn behind(links: &[PathBuf], rel: &Path) -> bool {
    let rel = plain(rel) + "/";
    links.iter().any(|l| rel.starts_with(&(plain(l) + "/")))
}

/// `dir` is the secured update directory.
#[derive(Clone, Debug)]
pub struct Backups {
    dir: PathBuf,
}

impl Backups {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn good(&self) -> PathBuf {
        self.dir.join("good")
    }

    pub fn prev(&self) -> PathBuf {
        self.dir.join("prev")
    }

    pub fn half(&self) -> PathBuf {
        self.dir.join(HALF_FILE)
    }

    pub fn files(&self) -> PathBuf {
        self.dir.join(FILES_FILE)
    }

    /// Before a package is copied: its files are the program's from now on, too.
    pub fn note_files(&self, package: &Path) -> ResultType<()> {
        let mut all = self.owned().0;
        all.extend(files_of(package)?.iter().map(|p| plain(p)));
        let text: Vec<_> = all.into_iter().collect();
        std::fs::write(self.files(), text.join("\n"))?;
        Ok(())
    }

    fn owned(&self) -> Owned {
        let text = std::fs::read_to_string(self.files()).unwrap_or_default();
        let names = text.lines().map(str::trim).filter(|s| !s.is_empty());
        Owned(names.map(str::to_owned).collect())
    }

    /// See [`compare_backup`].
    pub fn compare(&self, backup: &Path, install: &Path, app_exe: &str) -> ResultType<()> {
        compare_backup(backup, install, app_exe, &self.owned())
    }

    /// Removes the program's files that `backup` does not have. Files of somebody else stay, and
    /// links are not followed. Without a program in `backup` nothing is removed.
    ///
    /// 删掉备份里没有的、属于本程序的文件。别人的文件不动，也不跟随链接；备份里没有主程序时什么都不删。
    ///
    /// True when none of them is left.
    fn remove_extras(&self, backup: &Path, install: &Path, app_exe: &str) -> ResultType<bool> {
        if !backup.join(app_exe).is_file() {
            bail!("{app_exe} is missing");
        }
        let mut all = true;
        for rel in self.owned().find(install, false)? {
            if backup.join(&rel).is_file() {
                continue;
            }
            let file = install.join(&rel);
            make_writable(&file);
            match std::fs::remove_file(&file) {
                Ok(()) => log::info!("update: removed {}", rel.display()),
                Err(e) => {
                    log::warn!("update: not removed: {}: {e}", rel.display());
                    all = false;
                }
            }
        }
        Ok(all)
    }

    /// Puts the program's files back as they are in `backup`; true when they are all there again.
    /// Every file whose contents differ is copied by itself with `copy` ([`replace_file`]), again
    /// after `pause` when it is in use. Robocopy is not asked: it passes over files of the same
    /// size and time, on Windows 11 even with `/IS /IT` (that takes `/IM`, which older ones
    /// lack). Gives up after `limit`, even when a file hangs.
    ///
    /// Whatever else is in `install` is not touched, and links are not written through: the backup
    /// may lack a file of the user that could not be read, or may be older than what the user has
    /// changed since.
    ///
    /// 把属于本程序的文件恢复成备份里的样子，全部核对无误才返回 true。内容不同的文件逐个直接复制，不靠
    /// robocopy 判断：大小、时间相同的文件它会跳过，Windows 11 上加了 `/IS /IT` 也一样（要 `/IM`，旧系统
    /// 没有）。到了 `limit` 就放弃，某个文件卡住也不例外。安装目录里其余的文件一律不动，也不顺着链接写：用户的文件可能当时
    /// 读不了、备份里没有，备份也可能比用户后来的改动更早。
    pub fn put_back(
        &self,
        backup: &Path,
        install: &Path,
        app_exe: &str,
        (limit, pause): (Duration, Duration),
        copy: impl Fn(&Path, &Path) -> std::io::Result<()> + Send + 'static,
    ) -> bool {
        let until = Instant::now() + limit;
        let (tx, rx) = channel();
        let (kept, app_exe) = (self.clone(), app_exe.to_owned());
        let (backup, install) = (backup.to_owned(), install.to_owned());
        std::thread::spawn(move || {
            let r = kept.put_back_until(&backup, &install, &app_exe, until, pause, copy);
            tx.send(r).ok();
        });
        match rx.recv_timeout(limit) {
            Ok(r) => {
                log::info!("update: compared with the backup: {r:?}");
                r.is_ok()
            }
            Err(_) => {
                log::error!("update: the files were not put back within {limit:?}");
                false
            }
        }
    }

    fn put_back_until(
        &self,
        backup: &Path,
        install: &Path,
        app_exe: &str,
        until: Instant,
        pause: Duration,
        copy: impl Fn(&Path, &Path) -> std::io::Result<()>,
    ) -> ResultType<()> {
        const ROUNDS: usize = 5;
        let links = links_in(install);
        let mut left = self.owned().files(backup)?;
        left.retain(|rel| !behind(&links, rel));
        for round in 0..ROUNDS {
            if round > 0 {
                std::thread::sleep(pause);
            }
            let mut failed = Vec::new();
            for rel in left {
                // Nothing is touched any more once somebody else goes on.
                if Instant::now() >= until {
                    bail!("out of time");
                }
                let (from, to) = (backup.join(&rel), install.join(&rel));
                if same_content(&from, &to) {
                    continue;
                }
                let r = copy(&from, &to);
                if r.is_err() || !same_content(&from, &to) {
                    log::warn!("update: not put back: {}: {r:?}", rel.display());
                    failed.push(rel);
                }
            }
            left = failed;
            if Instant::now() >= until {
                bail!("out of time");
            }
            if self.remove_extras(backup, install, app_exe)? && left.is_empty() {
                break;
            }
        }
        self.compare(backup, install, app_exe)
    }

    /// The new files, to the disk: after a power cut nobody restores them once the marks are gone.
    pub fn flush_installed(&self, install: &Path) {
        for rel in self.owned().find(install, false).unwrap_or_default() {
            flush_file(&install.join(rel));
        }
    }

    /// The first file is about to be replaced.
    pub fn begin(&self) -> std::io::Result<()> {
        std::fs::write(self.half(), "copying")
    }

    /// The old files could not all be restored.
    pub fn failed(&self) {
        if let Err(e) = std::fs::write(self.half(), MIXED) {
            log::error!("update: cannot note that the files are not of one build: {e}");
        }
    }

    /// What is installed is one whole build.
    pub fn settled(&self) {
        if let Err(e) = std::fs::remove_file(self.half()) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::error!("update: cannot note that the files are of one build: {e}");
            }
        }
    }

    /// Whether the last update ended with files of two builds. `watched`: its watchdog is still at
    /// work, and may yet restore them.
    pub fn is_mixed(&self, watched: bool) -> bool {
        std::fs::read_to_string(self.half()).is_ok_and(|s| s.trim() == MIXED || !watched)
    }

    /// The files in `install` may be of two builds, or some are missing.
    fn is_doubtful(&self, install: &Path, app_exe: &str) -> bool {
        // The second is left by a build up to 82 that was cut off.
        there(&self.half())
            || there(&install.join(crate::qrd_update::UPGRADING_FILE))
            || std::iter::once(app_exe)
                .chain(NEEDED)
                .any(|f| !std::fs::metadata(install.join(f)).is_ok_and(|m| m.len() > 0))
    }

    /// Whether [`choose`](Self::choose) will need room for a copy of `install`.
    pub fn may_copy(&self, app_exe: &str) -> bool {
        ![self.good(), self.prev()]
            .iter()
            .any(|p| p.join(app_exe).is_file())
    }

    /// The backup to go back to if the update of `install` fails. `copy` makes its argument an
    /// exact copy of `install`. Never leaves more than two copies, nor spoils a whole one that may
    /// be needed.
    ///
    /// 选定本次升级失败时退回的备份。`install` 可能新旧混合时，绝不动已有的完整备份。
    pub fn choose(
        &self,
        install: &Path,
        app_exe: &str,
        mut copy: impl FnMut(&Path) -> ResultType<()>,
    ) -> ResultType<PathBuf> {
        let (good, prev) = (self.good(), self.prev());
        let same = |p: &Path| self.compare(p, install, app_exe).is_ok();
        if self.is_doubtful(install, app_exe) {
            if good.join(app_exe).is_file() {
                if same(&good) {
                    // All back after all, or nothing had been replaced.
                    self.settled();
                } else {
                    log::warn!(
                        "update: an earlier one was not undone completely; its backup is kept"
                    );
                }
                remove(&prev);
                return Ok(good);
            }
            // Better than nothing, but never taken for a whole one.
            log::warn!("update: the installed files may be of two builds, and no whole backup");
            if !same(&prev) {
                remove(&prev);
                copy(&prev)?;
                self.compare(&prev, install, app_exe)?;
            }
            return Ok(prev);
        }
        if same(&good) {
            remove(&prev);
            return Ok(good);
        }
        if same(&prev) {
            remove(&good);
            match std::fs::rename(&prev, &good) {
                Ok(()) => {
                    flush(&good);
                    return Ok(good);
                }
                Err(e) => log::warn!("update: {e}; copying the installed files again"),
            }
        }
        remove(&prev);
        copy(&good)?;
        if let Err(e) = self.compare(&good, install, app_exe) {
            // Files with the right time and size are passed over, whatever is in them. What is
            // removed here is not needed only as long as the installation is whole: look again.
            //
            // 大小、时间都对的文件会被跳过，内容坏了也补不上，所以删掉重做。只有安装目录确实完整时才能
            // 删，动手之前再确认一次。
            if self.is_doubtful(install, app_exe) {
                bail!("the installed files have changed meanwhile");
            }
            log::warn!("update: backup: {e}; made anew");
            remove(&good);
            copy(&good)?;
            if let Err(e) = self.compare(&good, install, app_exe) {
                bail!("the backup is not the same as the installed files: {e}");
            }
        }
        flush(&good);
        Ok(good)
    }
}

/// Windows neither replaces nor removes a file that is read-only.
fn make_writable(file: &Path) {
    #[cfg(windows)]
    if let Ok(m) = std::fs::metadata(file) {
        let mut p = m.permissions();
        if p.readonly() {
            p.set_readonly(false);
            std::fs::set_permissions(file, p).ok();
        }
    }
    #[cfg(not(windows))]
    let _ = file;
}

/// Copies `from` to `to`, whatever is there, and has it written to the disk: what is compared
/// afterwards comes from the cache, and the marks that would bring the files back go next.
///
/// 复制后落盘。之后的核对读的是缓存，紧接着就会删掉“还要恢复”的标记；不落盘的话，这时断电会留下大小对、
/// 内容是零的文件，开机后也没有谁再恢复。
pub fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    if let Some(dir) = to.parent() {
        std::fs::create_dir_all(dir)?;
    }
    make_writable(to);
    std::fs::copy(from, to).map(|_| ()).or_else(|e| {
        // A hidden file is not written over, either.
        std::fs::remove_file(to).map_err(|_| e)?;
        std::fs::copy(from, to).map(|_| ())
    })?;
    flush_file(to);
    Ok(())
}

/// Writes a file to the disk. Not being able to is no failure: its contents are there.
fn flush_file(file: &Path) {
    if let Err(e) = to_disk(file) {
        log::warn!("update: {} not flushed: {e}", file.display());
    }
}

/// Windows flushes only what is open for writing; a read-only file stays read-only.
pub(super) fn to_disk(file: &Path) -> std::io::Result<()> {
    let was = std::fs::metadata(file)?.permissions();
    if was.readonly() {
        let mut p = was.clone();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        std::fs::set_permissions(file, p)?;
    }
    let f = std::fs::OpenOptions::new().write(true).open(file);
    let r = f.and_then(|f| f.sync_all());
    if was.readonly() {
        std::fs::set_permissions(file, was)?;
    }
    r
}

/// To the disk, before the files it was made from are replaced: a power cut would leave files of
/// the right size without their contents.
fn flush(dir: &Path) {
    for rel in files_of(dir).unwrap_or_default() {
        flush_file(&dir.join(rel));
    }
}

fn remove(dir: &Path) {
    if let Err(e) = std::fs::remove_dir_all(dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log::warn!("update: {}: {e}", dir.display());
        }
    }
}

// ------------------------------------------------------------------ room on the disk

/// What must stay free on every disk that is written to.
pub const SPARE: u64 = 200 << 20;

/// A disk without room for the update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoRoom {
    pub volume: String,
    pub need_mb: u64,
    pub free_mb: u64,
}

const NO_ROOM: &str = "not enough free space on";

/// For the log and the server; the window takes it apart again and says it in its own language.
impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{NO_ROOM} {} {} MB needed, {} MB free",
            self.volume, self.need_mb, self.free_mb
        )
    }
}

impl std::error::Error for NoRoom {}

impl NoRoom {
    pub fn parse(s: &str) -> Option<Self> {
        let mut w = s.trim().strip_prefix(NO_ROOM)?.split_whitespace();
        let volume = w.next()?.to_owned();
        let need_mb = w.next()?.parse().ok()?;
        let free_mb = w.nth(2)?.parse().ok()?;
        Some(Self {
            volume,
            need_mb,
            free_mb,
        })
    }
}

/// `C:` for a path of Windows.
fn volume(p: &Path) -> String {
    match p.components().next() {
        Some(Component::Prefix(x)) => {
            let s = x.as_os_str().to_string_lossy().to_uppercase();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
        }
        _ => "/".to_owned(),
    }
}

/// Whether the disks have room for `needs` (where, how many bytes) and [`SPARE`] besides. `free`
/// is asked about a directory that exists; a disk that does not tell is not in the way.
pub fn check_room(
    needs: &[(PathBuf, u64)],
    free: impl Fn(&Path) -> Option<u64>,
) -> Result<(), NoRoom> {
    room_on(needs, volume, free)
}

pub(super) fn room_on(
    needs: &[(PathBuf, u64)],
    volume: impl Fn(&Path) -> String,
    free: impl Fn(&Path) -> Option<u64>,
) -> Result<(), NoRoom> {
    let mb = |n: u64| n >> 20;
    for (at, _) in needs {
        let v = volume(at);
        let sum = needs.iter().filter(|(p, _)| volume(p) == v);
        let need = sum.fold(SPARE, |n, (_, b)| n.saturating_add(*b));
        let Some(free) = at.ancestors().find(|p| p.is_dir()).and_then(&free) else {
            log::warn!("update: free space on {v} is not known");
            continue;
        };
        if free < need {
            return Err(NoRoom {
                volume: v,
                need_mb: mb(need) + 1,
                free_mb: mb(free),
            });
        }
    }
    Ok(())
}

/// Bytes of all files under `dir`; what cannot be read is left out.
pub fn size_of(dir: &Path) -> u64 {
    let mut n = 0;
    let mut dirs = vec![dir.to_owned()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            // Does not follow links.
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                dirs.push(e.path());
            } else if m.is_file() {
                n += m.len();
            }
        }
    }
    n
}
