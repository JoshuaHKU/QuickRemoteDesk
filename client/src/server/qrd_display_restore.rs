//! Puts display modes back that a controller changed (doc 70 §2), also when this process was
//! killed or the computer lost power meanwhile: what was changed is on disk before it is changed,
//! and the next `--server` takes it over before it accepts connections.
//!
//! A mode is only taken back while it is still the one we set and the display offers the former
//! one. Whatever somebody chose at the computer stays.
//!
//! GNOME on Wayland is different: Mutter's whole layout is kept and put back by
//! `scrap::wayland::mutter`; here it is only stored.
//!
//! 恢复被控制端改过的分辨率（文档 70 §2），本进程中途被强行结束或电脑断电也一样：改之前先把记录写到
//! 磁盘，下一个 `--server` 在接受连接之前接过来。
//!
//! 只有当前仍是我们设的值，而且显示器支持原来的模式，才恢复；有人在电脑上自己选的一律不动。
//!
//! GNOME Wayland 不同：由 `scrap::wayland::mutter` 保存并恢复整套布局，这里只负责存盘。

use crate::qrd_boot::{self, BootMatch};
use hbb_common::{
    config::Config,
    log,
    serde_json::{self, Value},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
    time::Duration,
};

const FILE: &str = "qrd_display_restore.json";
const VERSION: u32 = 1;
/// More than any computer has: a file that says so was damaged.
const MAX_ITEMS: usize = 32;
const MAX_FILE_SIZE: u64 = 256 * 1024;
const MAX_SIDE: i32 = 32767;
/// A controller whose session broke off is back by then.
const RECONNECT_TIME: Duration = Duration::from_secs(60);
/// How soon to look again for a display that was not there, or for the end of privacy mode; twice
/// as long each time, up to `MAX_RETRY`.
const RETRY: Duration = Duration::from_secs(20);
const MAX_RETRY: Duration = Duration::from_secs(600);
/// A display that has refused, or not followed, so many times is left as it is.
const MAX_ATTEMPTS: u32 = 5;
/// A display that has been away for so long is not waited for any longer. In seconds.
const MAX_AGE: i64 = 30 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Mode {
    w: i32,
    h: i32,
    /// Windows only; None = not known, or the driver's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hz: Option<u32>,
}

impl Mode {
    fn new(size: (i32, i32)) -> Self {
        Self {
            w: size.0,
            h: size.1,
            hz: None,
        }
    }

    fn size(&self) -> (i32, i32) {
        (self.w, self.h)
    }

    fn is_sane(&self) -> bool {
        (1..=MAX_SIDE).contains(&self.w) && (1..=MAX_SIDE).contains(&self.h)
    }

    /// Drivers report 59 for 59.94 as well as 60.
    fn other_rate(&self, than: &Mode) -> bool {
        matches!((self.hz, than.hz), (Some(a), Some(b)) if a.abs_diff(b) > 1)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Item {
    /// Which monitor, however the system numbers it now. Empty: not known, kept in memory only.
    monitor: String,
    original: Mode,
    changed: Mode,
    /// The mode before the last change, still in effect when that failed or was cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<Mode>,
    #[serde(default)]
    boot: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    at: i64,
}

impl Item {
    fn is_sane(&self) -> bool {
        !self.monitor.is_empty()
            && self.monitor.len() <= 512
            && self.original.is_sane()
            && self.changed.is_sane()
            && self.before.map_or(true, |m| m.is_sane())
    }

    fn is_ours(&self, now: &Mode) -> bool {
        now.size() == self.changed.size() || self.before.map_or(false, |b| now.size() == b.size())
    }
}

/// Mutter's layout as `scrap` gave it, not looked into here.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct GnomeItem {
    layout: Value,
    #[serde(default)]
    boot: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    at: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    v: u32,
    #[serde(default)]
    items: Vec<Item>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gnome: Option<GnomeItem>,
}

/// This boot and graphical session. `modes_end`: the system itself puts the modes back when the
/// session ends (macOS, Linux); Windows keeps them in the registry.
#[derive(Debug, Clone, Default)]
struct Here {
    boot: Option<String>,
    session: Option<String>,
    modes_end: bool,
    /// Unix time in seconds.
    now: i64,
}

impl Here {
    fn is_too_old(&self, at: i64) -> bool {
        self.now.saturating_sub(at) > MAX_AGE
    }

    /// Whether the system has put the modes back since. A boot that is not known on either side
    /// says nothing, and session numbers start again with every boot.
    ///
    /// 系统是否已经自己恢复过。开机标识有一边不知道就不能下结论；会话编号每次开机都从头开始，所以
    /// 只在确知是同一次开机时才比较。
    fn has_ended(&self, boot: &Option<String>, session: &Option<String>) -> bool {
        self.modes_end
            && match qrd_boot::compare(self.boot.as_deref(), boot.as_deref()) {
                BootMatch::Restarted => true,
                BootMatch::Same => matches!((&self.session, session), (Some(a), Some(b)) if a != b),
                BootMatch::Unknown => false,
            }
    }

    fn boot_unknown(&self, boot: &Option<String>) -> bool {
        self.modes_end
            && qrd_boot::compare(self.boot.as_deref(), boot.as_deref()) == BootMatch::Unknown
    }
}

/// What one item meets when it is to be restored.
#[derive(Debug, Clone, Copy)]
struct Seen {
    /// None: the display is not there.
    now: Option<Mode>,
    /// The display offers the original mode.
    offered: bool,
    /// Privacy mode is on: the displays are not what they seem.
    privacy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Restore,
    /// Not now; keep it.
    Wait,
    Forget(&'static str),
}

/// What to do with one record. When in doubt the display is left alone.
///
/// 一条记录怎么处理。拿不准就不动显示器。
fn judge(item: &Item, seen: &Seen, here: &Here) -> Verdict {
    if here.has_ended(&item.boot, &item.session) {
        return Verdict::Forget("the system has restored it");
    }
    if here.boot_unknown(&item.boot) && is_weak_id(&item.monitor) {
        return Verdict::Forget("not sure it is the same monitor");
    }
    let wait = || match here.is_too_old(item.at) {
        true => Verdict::Forget("waited long enough"),
        false => Verdict::Wait,
    };
    if seen.privacy {
        return wait();
    }
    let Some(now) = seen.now else {
        return if item.monitor.is_empty() {
            Verdict::Forget("the display is gone")
        } else {
            wait()
        };
    };
    if now.size() == item.original.size() {
        // We may still have changed the rate: with the size the driver picks one.
        let ours = item.is_ours(&now) && now.other_rate(&item.original);
        if !ours {
            return Verdict::Forget("it is back already");
        }
    } else if !item.is_ours(&now) {
        return Verdict::Forget("somebody chose another mode");
    }
    if seen.offered {
        Verdict::Restore
    } else {
        Verdict::Forget("the display does not offer the former mode")
    }
}

/// The displays of this computer; tests put another one in its place.
trait Host {
    /// (current name, stable id)
    fn displays(&self) -> Vec<(String, String)>;
    fn mode(&self, name: &str) -> Option<Mode>;
    fn offers(&self, name: &str, mode: &Mode) -> bool;
    fn set(&mut self, name: &str, mode: &Mode) -> Result<(), String>;
    /// What the display shows after `set`; None: cannot be told, so `set` is believed.
    fn mode_after_set(&self, name: &str) -> Option<Mode> {
        self.mode(name)
    }
    fn in_privacy_mode(&self) -> bool;
    /// One of our virtual displays: made for the session, nothing to put back.
    fn is_virtual(&self, name: &str) -> bool;
}

/// Without a unique id: two monitors that say the same about themselves are not told apart.
fn id_of(displays: &[(String, String)], name: &str) -> Option<String> {
    let id = &displays.iter().find(|d| d.0 == name)?.1;
    (!id.is_empty() && displays.iter().filter(|d| d.1 == *id).count() == 1).then(|| id.clone())
}

fn name_of(displays: &[(String, String)], id: &str) -> Option<String> {
    let name = &displays.iter().find(|d| d.1 == id)?.0;
    id_of(displays, name).map(|_| name.clone())
}

#[derive(Debug, Clone)]
struct Entry {
    /// The name the system has for it now, or had when we last looked.
    name: Option<String>,
    /// The original size as the controller is told.
    shown: (i32, i32),
    /// How often it was to go back and did not. Not stored: another process may have more luck.
    failures: u32,
    item: Item,
}

struct Tracker {
    path: PathBuf,
    entries: Vec<Entry>,
    gnome: Option<GnomeItem>,
}

impl Tracker {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            entries: vec![],
            gnome: None,
        }
    }

    /// Reads what a former process left and keeps what may still have to be restored. A file that
    /// cannot be understood is deleted: nothing is restored from it.
    ///
    /// 读入上一个进程留下的记录，只保留可能还要恢复的。看不懂的文件直接删掉，不据此恢复任何东西。
    fn load(&mut self, host: &dyn Host, here: &Here) {
        let stored = match read(&self.path) {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(e) => {
                log::error!("display restore: {FILE} is not usable, deleting it: {e}");
                remove(&self.path);
                return;
            }
        };
        let displays = host.displays();
        for item in stored.items {
            if !item.is_sane() || self.entries.iter().any(|e| e.item.monitor == item.monitor) {
                log::error!("display restore: a record makes no sense, dropping it");
            } else if here.is_too_old(item.at) {
                log::info!("display restore: dropping a record from more than 30 days ago");
            } else if here.has_ended(&item.boot, &item.session) {
                log::info!("display restore: the system has restored a display itself");
            } else {
                self.entries.push(Entry {
                    name: name_of(&displays, &item.monitor),
                    shown: item.original.size(),
                    failures: 0,
                    item,
                });
            }
        }
        self.gnome = stored
            .gnome
            .filter(|g| !here.has_ended(&g.boot, &g.session) && !here.is_too_old(g.at));
        self.save();
    }

    /// Before a display is changed. The record is on disk when this returns; if that failed the
    /// change is made all the same.
    ///
    /// A mode that is neither ours nor the original one was chosen at the computer since: from now
    /// on that is the original.
    ///
    /// 改分辨率之前调用。返回时记录已经写盘；写失败只记警告，照样可以改。
    ///
    /// 当前模式既不是我们设的、也不是原来的，说明有人在电脑上自己改过，以后就恢复成他选的这个。
    fn changing(
        &mut self,
        host: &dyn Host,
        here: &Here,
        name: &str,
        current: (i32, i32),
        changed: (i32, i32),
        store: bool,
    ) {
        if host.is_virtual(name) {
            return;
        }
        let monitor = if store {
            id_of(&host.displays(), name).unwrap_or_default()
        } else {
            String::new()
        };
        let now = store
            .then(|| host.mode(name))
            .flatten()
            .unwrap_or(Mode::new(current));
        let found = self.entries.iter().position(|e| {
            e.item.monitor == monitor && (!monitor.is_empty() || e.name.as_deref() == Some(name))
        });
        // Another display may have had this name before.
        for e in self.entries.iter_mut() {
            if e.name.as_deref() == Some(name) {
                e.name = None;
            }
        }
        match found {
            Some(i) => {
                let e = &mut self.entries[i];
                e.name = Some(name.to_owned());
                let ours = e.item.is_ours(&now);
                let original =
                    now.size() == e.item.original.size() && !now.other_rate(&e.item.original);
                if !ours && !original {
                    e.shown = current;
                    e.item.original = now;
                }
                e.item.before = ours.then_some(now);
                e.failures = 0;
                e.item.changed = Mode::new(changed);
                e.item.boot = here.boot.clone();
                e.item.session = here.session.clone();
                e.item.at = here.now;
            }
            None if self.entries.len() >= MAX_ITEMS => {
                log::warn!("display restore: too many displays, not keeping the mode of this one");
                return;
            }
            None => {
                self.entries.push(Entry {
                    name: Some(name.to_owned()),
                    shown: current,
                    failures: 0,
                    item: Item {
                        monitor,
                        original: now,
                        changed: Mode::new(changed),
                        before: None,
                        boot: here.boot.clone(),
                        session: here.session.clone(),
                        at: here.now,
                    },
                });
            }
        }
        self.save();
    }

    /// Puts back what can be put back. What has to wait stays (`has_work`); everything else is
    /// forgotten. A display that refuses or does not follow is tried again, `MAX_ATTEMPTS` times
    /// in all: right after the session Windows may just be changing to the lock screen.
    ///
    /// 能恢复的都恢复。要等的留下（`has_work`），其余删掉。显示器拒绝或实际没变的也留下再试，一共试
    /// `MAX_ATTEMPTS` 次：会话刚结束时，Windows 可能正在切换到锁屏。
    fn restore(&mut self, host: &mut dyn Host, here: &Here) {
        if self.entries.is_empty() {
            return;
        }
        let count = self.entries.len();
        let displays = host.displays();
        let privacy = host.in_privacy_mode();
        for mut e in std::mem::take(&mut self.entries) {
            if !e.item.monitor.is_empty() {
                e.name = name_of(&displays, &e.item.monitor);
            }
            let name = e.name.clone().unwrap_or_default();
            let now = e.name.as_ref().and_then(|n| host.mode(n));
            let to = e.item.original;
            let seen = Seen {
                now,
                offered: now.is_some() && host.offers(&name, &to),
                privacy,
            };
            match judge(&e.item, &seen, here) {
                Verdict::Wait => self.entries.push(e),
                Verdict::Forget(why) => {
                    log::info!("display restore: leaving display '{name}' alone: {why}")
                }
                Verdict::Restore => match set_and_check(host, &name, &to) {
                    Ok(()) => log::info!(
                        "display restore: display '{name}' is back at {}x{}",
                        to.w,
                        to.h
                    ),
                    Err(why) => {
                        e.failures += 1;
                        log::error!(
                            "display restore: display '{name}' did not go back to {}x{}, \
                             attempt {}: {why}",
                            to.w,
                            to.h,
                            e.failures
                        );
                        if e.failures < MAX_ATTEMPTS {
                            self.entries.push(e);
                        }
                    }
                },
            }
        }
        // What is stored is only dropped here, never altered: while all wait the file stays.
        // 这里只会删除记录，不会改动存盘的内容：全都在等待时不重写文件。
        if self.entries.len() != count {
            self.save();
        }
    }

    fn save(&self) {
        let items: Vec<_> = self
            .entries
            .iter()
            .filter(|e| !e.item.monitor.is_empty())
            .map(|e| e.item.clone())
            .collect();
        if items.is_empty() && self.gnome.is_none() {
            remove(&self.path);
            return;
        }
        let stored = Stored {
            v: VERSION,
            items,
            gnome: self.gnome.clone(),
        };
        if let Err(e) = write(&self.path, &stored) {
            log::warn!("display restore: {FILE} not written, a crash would leave the mode: {e}");
        }
    }

    /// The display `name` shows `size`; the answer is its size before the first change. Once the
    /// last change is seen, the mode before it is not ours any more: somebody who chooses that
    /// one later keeps it.
    ///
    /// 显示器 `name` 当前是 `size`；返回第一次修改前的大小。看到最近一次修改已生效后，再之前的模式
    /// 不再算我们设的，以后有人自己选了它就不动。
    fn seen(&mut self, name: &str, size: (i32, i32)) -> Option<(i32, i32)> {
        let e = self
            .entries
            .iter_mut()
            .find(|e| e.name.as_deref() == Some(name))?;
        let shown = e.shown;
        if e.item.before.is_some() && size == e.item.changed.size() {
            e.item.before = None;
            self.save();
        }
        Some(shown)
    }
}

/// Some drivers accept a mode and keep the one they have.
fn set_and_check(host: &mut dyn Host, name: &str, to: &Mode) -> Result<(), String> {
    host.set(name, to)?;
    match host.mode_after_set(name) {
        Some(now) if now.size() != to.size() => {
            Err(format!("accepted, but it shows {}x{}", now.w, now.h))
        }
        _ => Ok(()),
    }
}

fn read(path: &Path) -> ResultType<Option<Stored>> {
    let len = match fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if len > MAX_FILE_SIZE {
        hbb_common::bail!("too large");
    }
    let stored: Stored = serde_json::from_slice(&fs::read(path)?)?;
    if stored.v != VERSION {
        hbb_common::bail!("version {}", stored.v);
    }
    if stored.items.len() > MAX_ITEMS {
        hbb_common::bail!("{} records", stored.items.len());
    }
    Ok(Some(stored))
}

/// The former file stays complete until the new one is: written beside it, synced, renamed.
///
/// 新文件写完整之前旧文件一直有效：先写在旁边，同步到磁盘，再改名替换。
fn write(path: &Path, stored: &Stored) -> ResultType<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    remove(&tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&tmp)?;
    f.write_all(&serde_json::to_vec(stored)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    if let Some(Ok(dir)) = path.parent().map(fs::File::open) {
        dir.sync_all().ok();
    }
    Ok(())
}

fn remove(path: &Path) {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            log::error!("display restore: cannot delete {}: {e}", path.display())
        }
        _ => {}
    }
}

/// X11 without EDID: only the name of the connector.
fn is_weak_id(id: &str) -> bool {
    id.starts_with("x11:") && !id.contains('#')
}

/// One output of `xrandr --props --current`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default, PartialEq)]
struct XOutput {
    name: String,
    id: String,
    now: Option<(i32, i32)>,
    modes: Vec<(i32, i32)>,
}

/// The connected outputs. The current mode is the marked one of the list: the size in the
/// headline is turned with the screen, and modes are asked for unturned.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_xrandr(text: &str) -> Vec<XOutput> {
    use hbb_common::sha2::{Digest, Sha256};
    let mut v: Vec<XOutput> = vec![];
    let mut edids: Vec<String> = vec![];
    let mut connected = false;
    let mut in_edid = false;
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            let mut words = line.split(' ');
            let name = words.next().unwrap_or_default();
            connected = words.next() == Some("connected");
            in_edid = false;
            if connected {
                v.push(XOutput {
                    name: name.to_owned(),
                    ..Default::default()
                });
                edids.push(String::new());
            }
            continue;
        }
        let (true, Some(out), Some(edid)) = (connected, v.last_mut(), edids.last_mut()) else {
            continue;
        };
        let word = line.trim();
        if line.starts_with('\t') {
            if in_edid && word.len() >= 2 && word.chars().all(|c| c.is_ascii_hexdigit()) {
                edid.push_str(word);
            } else {
                in_edid = word == "EDID:";
            }
            continue;
        }
        in_edid = false;
        let mut words = word.split_whitespace();
        let size = words.next().and_then(|m| m.split_once('x'));
        let Some((Ok(w), Ok(h))) = size.map(|(w, h)| (w.parse(), h.parse())) else {
            continue;
        };
        if words.any(|rate| rate.contains('*')) {
            out.now = Some((w, h));
        }
        out.modes.push((w, h));
    }
    for (out, edid) in v.iter_mut().zip(edids) {
        out.id = format!("x11:{}", out.name);
        if !edid.is_empty() {
            let hash = Sha256::digest(edid.to_lowercase().as_bytes());
            let hash: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
            out.id += &format!("#{hash}");
        }
    }
    v
}

#[cfg(windows)]
struct System;

#[cfg(windows)]
impl System {
    fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl Host for System {
    fn displays(&self) -> Vec<(String, String)> {
        crate::platform::windows::qrd_displays()
    }

    fn mode(&self, name: &str) -> Option<Mode> {
        let (w, h, hz) = crate::platform::windows::qrd_current_mode(name)?;
        let hz = (hz > 1).then_some(hz);
        Some(Mode { w, h, hz })
    }

    fn offers(&self, name: &str, mode: &Mode) -> bool {
        crate::platform::windows::qrd_modes(name)
            .iter()
            .any(|m| (m.0, m.1) == mode.size())
    }

    fn set(&mut self, name: &str, mode: &Mode) -> Result<(), String> {
        let rate = mode.hz.filter(|hz| {
            crate::platform::windows::qrd_modes(name).contains(&(mode.w, mode.h, *hz))
        });
        crate::platform::windows::qrd_set_mode(name, mode.w, mode.h, rate)
    }

    fn in_privacy_mode(&self) -> bool {
        crate::privacy_mode::is_in_privacy_mode()
    }

    fn is_virtual(&self, name: &str) -> bool {
        crate::virtual_display_manager::amyuni_idd::is_my_display(name)
    }
}

#[cfg(target_os = "macos")]
struct System;

#[cfg(target_os = "macos")]
impl System {
    fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "macos")]
impl Host for System {
    fn displays(&self) -> Vec<(String, String)> {
        core_graphics::display::CGDisplay::active_displays()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| {
                Some((
                    id.to_string(),
                    crate::platform::macos::qrd_display_uuid(id)?,
                ))
            })
            .collect()
    }

    fn mode(&self, name: &str) -> Option<Mode> {
        let r = crate::platform::current_resolution(name).ok()?;
        Some(Mode::new((r.width, r.height)))
    }

    fn offers(&self, name: &str, mode: &Mode) -> bool {
        // The list leaves small modes out when it is long; setting one that is not there fails
        // without touching the display.
        mode.w < 800
            || crate::platform::resolutions(name)
                .iter()
                .any(|r| (r.width, r.height) == mode.size())
    }

    fn set(&mut self, name: &str, mode: &Mode) -> Result<(), String> {
        crate::platform::change_resolution(name, mode.w as _, mode.h as _)
            .map_err(|e| e.to_string())
    }

    fn in_privacy_mode(&self) -> bool {
        crate::privacy_mode::is_in_privacy_mode()
    }

    fn is_virtual(&self, name: &str) -> bool {
        name.parse().map_or(false, crate::vdisplay::is_vd)
    }
}

/// X11, as `xrandr` saw it when this was made. On a Wayland desktop other than GNOME `xrandr`
/// only emulates modes for X11 programs: there nothing is stored and all goes as before.
#[cfg(target_os = "linux")]
struct System {
    x11: Option<Vec<XOutput>>,
}

#[cfg(target_os = "linux")]
impl System {
    fn new() -> Self {
        if !crate::platform::linux::is_x11() {
            return Self { x11: None };
        }
        // `--current`: do not probe the outputs, which can make a screen flicker.
        let out = std::process::Command::new("xrandr")
            .args(["--props", "--current"])
            .env("LC_ALL", "C")
            .output();
        let outputs = match out {
            Ok(o) if o.status.success() => parse_xrandr(&String::from_utf8_lossy(&o.stdout)),
            r => {
                log::warn!("display restore: xrandr failed: {:?}", r.map(|o| o.status));
                vec![]
            }
        };
        Self { x11: Some(outputs) }
    }

    fn output(&self, name: &str) -> Option<&XOutput> {
        self.x11.as_ref()?.iter().find(|o| o.name == name)
    }
}

#[cfg(target_os = "linux")]
impl Host for System {
    fn displays(&self) -> Vec<(String, String)> {
        let outputs = self.x11.iter().flatten().filter(|o| o.now.is_some());
        outputs.map(|o| (o.name.clone(), o.id.clone())).collect()
    }

    fn mode(&self, name: &str) -> Option<Mode> {
        if self.x11.is_some() {
            return self.output(name)?.now.map(Mode::new);
        }
        let r = crate::platform::current_resolution(name).ok()?;
        Some(Mode::new((r.width, r.height)))
    }

    fn offers(&self, name: &str, mode: &Mode) -> bool {
        if self.x11.is_some() {
            return self
                .output(name)
                .map_or(false, |o| o.modes.contains(&mode.size()));
        }
        crate::platform::resolutions(name)
            .iter()
            .any(|r| (r.width, r.height) == mode.size())
    }

    fn set(&mut self, name: &str, mode: &Mode) -> Result<(), String> {
        // Waited for, so that a refusal is seen.
        let status = std::process::Command::new("xrandr")
            .args([
                "--output",
                name,
                "--mode",
                &format!("{}x{}", mode.w, mode.h),
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(status.to_string());
        }
        if self.x11.is_some() {
            *self = Self::new();
        }
        Ok(())
    }

    fn mode_after_set(&self, name: &str) -> Option<Mode> {
        // Elsewhere `xrandr` only emulates modes and need not show the one it was given.
        self.x11.as_ref().and_then(|_| self.mode(name))
    }

    fn in_privacy_mode(&self) -> bool {
        crate::privacy_mode::is_in_privacy_mode()
    }

    fn is_virtual(&self, _name: &str) -> bool {
        // Our Mutter monitor is resized by making it anew; that never comes here.
        false
    }
}

/// Asked for at the first use and kept: a `--server` stays in one session.
fn here() -> Here {
    static HERE: Mutex<Option<Here>> = Mutex::new(None);
    let mut here = HERE.lock().unwrap();
    let here = here.get_or_insert_with(|| Here {
        boot: None,
        session: session_id(),
        modes_end: !cfg!(windows),
        now: 0,
    });
    here.now = hbb_common::get_time() / 1000;
    if here.boot.is_none() {
        here.boot = qrd_boot::boot_id();
    }
    here.clone()
}

fn session_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    return crate::platform::linux::served_session_id();
    #[cfg(target_os = "macos")]
    return crate::platform::macos::qrd_security_session();
    #[cfg(windows)]
    return None;
}

lazy_static::lazy_static! {
    static ref TRACKER: Mutex<Tracker> = Mutex::new(Tracker::new(Config::path(FILE)));
}
lazy_static::lazy_static! {
    /// Some while the watcher runs: how long it is to wait next, set by `watch`.
    static ref WATCHING: Mutex<Option<Option<Duration>>> = Mutex::new(None);
}
static WAKE: Condvar = Condvar::new();

/// At the start of `--server`, before connections are accepted. A controller that comes back finds
/// the former record, so that neither another change nor none at all loses the original mode.
///
/// `--server` 启动时调用，早于接受连接。这样控制端连回来时记录已在内存里：无论再改一次还是不再改，
/// 原来的分辨率都不会丢。
pub fn start() {
    // On Windows this process makes the value for all others.
    // Windows 上由本进程生成，其他进程只读。
    qrd_boot::boot_id();
    #[cfg(target_os = "linux")]
    scrap::wayland::mutter::set_on_change(on_mutter_change);
    if !Config::path(FILE).exists() {
        return;
    }
    let here = here();
    TRACKER.lock().unwrap().load(&System::new(), &here);
    #[cfg(target_os = "linux")]
    adopt_mutter();
    if has_work() {
        log::info!("display restore: a former process left changed displays");
        watch(RECONNECT_TIME);
    }
}

/// A controller is about to change the display `name`, now `current`, to `changed`.
pub fn changing(name: &str, current: (i32, i32), changed: (i32, i32)) {
    // Mutter's layout is stored by `on_mutter_change`; here only the size for the controller.
    let store = !uses_mutter();
    let here = here();
    TRACKER
        .lock()
        .unwrap()
        .changing(&System::new(), &here, name, current, changed, store);
}

/// The size display `name` had before a controller changed it; `size` is what it shows now.
pub fn original_of(name: &str, size: (i32, i32)) -> Option<(i32, i32)> {
    TRACKER.lock().unwrap().seen(name, size)
}

/// Whether the end of a connection ends the control of the screen. A file transfer that ends
/// while a controller is coming back after a crash does not.
///
/// 一个连接断开是否意味着屏幕控制结束。崩溃后控制端正在重连时，先断开的文件传输不算。
pub fn ends_control(controlled_screen: bool, controllers_left: usize) -> bool {
    controlled_screen && controllers_left == 0
}

/// No controller is connected any more.
pub fn restore() {
    // On Windows in a thread of its own: it changes the thread's desktop, which the caller's, a
    // worker of the connections, must keep. Waited for, as the virtual displays go next.
    // Windows 上另开线程：要切换线程所在的桌面，而调用者是处理连接的工作线程，不能动它的桌面。等它
    // 做完再返回，因为接下来要移除虚拟显示器。
    #[cfg(windows)]
    {
        let r = std::thread::Builder::new()
            .name("qrd-display-restore".into())
            .spawn(restore_now);
        match r {
            Ok(thread) => {
                thread.join().ok();
            }
            Err(e) => log::error!("display restore: no thread: {e}"),
        }
    }
    #[cfg(not(windows))]
    restore_now();
    if has_work() {
        watch(RETRY);
    }
}

/// On Windows only in a thread of this module.
fn restore_now() {
    // Locking at the end of the session, or the login screen, has changed the input desktop; a
    // thread on another one cannot change a mode.
    // 会话结束时锁屏、停在登录界面，都会换掉输入桌面；线程不在输入桌面上就改不了分辨率。
    #[cfg(windows)]
    crate::platform::windows::try_change_desktop();
    #[cfg(target_os = "linux")]
    if uses_mutter() {
        // Not with the tracker locked: Mutter's side calls `on_mutter_change`.
        // 调用时不能持有 TRACKER 的锁：Mutter 一侧会回调 `on_mutter_change`。
        scrap::wayland::mutter::restore_modes();
        let at = TRACKER.lock().unwrap().gnome.as_ref().map(|g| g.at);
        if scrap::wayland::mutter::is_restore_pending()
            && at.map_or(false, |at| here().is_too_old(at))
        {
            log::info!("display restore: Mutter's layout has waited long enough");
            scrap::wayland::mutter::forget_restore();
        }
        if !scrap::wayland::mutter::is_restore_pending() {
            TRACKER.lock().unwrap().entries.clear();
        }
    }
    if !uses_mutter() && !TRACKER.lock().unwrap().entries.is_empty() {
        let here = here();
        let mut system = System::new();
        TRACKER.lock().unwrap().restore(&mut system, &here);
    }
}

fn uses_mutter() -> bool {
    #[cfg(target_os = "linux")]
    return !crate::platform::linux::is_x11() && scrap::wayland::mutter::is_available();
    #[cfg(not(target_os = "linux"))]
    false
}

fn has_work() -> bool {
    #[cfg(target_os = "linux")]
    if scrap::wayland::mutter::is_restore_pending() {
        return true;
    }
    !TRACKER.lock().unwrap().entries.is_empty()
}

fn is_controlled() -> bool {
    crate::server::AUTHED_CONNS
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.conn_type.controls_screen())
}

/// Restores after `delay`, and again at growing intervals until nothing is left. While a
/// controller is connected this only waits: the end of its session restores. Called again, it
/// starts over with the new `delay`.
///
/// `delay` 之后恢复，没做完的再试，间隔逐次加长。有控制端连着时只等待，由它的会话结束时恢复。再次调用
/// 则按新的 `delay` 重新开始。
fn watch(delay: Duration) {
    let mut watching = WATCHING.lock().unwrap();
    let running = watching.is_some();
    *watching = Some(Some(delay));
    if running {
        WAKE.notify_all();
        return;
    }
    let r = std::thread::Builder::new()
        .name("qrd-display-restore".into())
        .spawn(watcher);
    if let Err(e) = r {
        log::error!("display restore: no thread: {e}");
        *watching = None;
    }
}

fn watcher() {
    let mut delay = RETRY;
    loop {
        let mut watching = WATCHING.lock().unwrap();
        // Waits the whole `delay`, or anew when `watch` gives another one.
        loop {
            if let Some(new) = watching.as_mut().and_then(|w| w.take()) {
                delay = new;
            }
            let (guard, wait) = WAKE.wait_timeout(watching, delay).unwrap();
            watching = guard;
            let new = watching.as_ref().map_or(false, |w| w.is_some());
            if wait.timed_out() && !new {
                break;
            }
        }
        drop(watching);
        delay = next_delay(delay);
        if !is_controlled() {
            restore_now();
        }
        let mut watching = WATCHING.lock().unwrap();
        let new = watching.as_ref().map_or(false, |w| w.is_some());
        if !new && !has_work() {
            *watching = None;
            return;
        }
    }
}

fn next_delay(delay: Duration) -> Duration {
    (delay * 2).clamp(RETRY, MAX_RETRY)
}

/// Mutter's side has the modes locked: only store.
#[cfg(target_os = "linux")]
fn on_mutter_change(saved: Option<&scrap::wayland::mutter::SavedLayout>) {
    let gnome = saved.and_then(|s| serde_json::to_value(s).ok()).map(|l| {
        let here = here();
        GnomeItem {
            layout: l,
            boot: here.boot,
            session: here.session,
            at: hbb_common::get_time() / 1000,
        }
    });
    let mut tracker = TRACKER.lock().unwrap();
    tracker.gnome = gnome;
    tracker.save();
}

#[cfg(target_os = "linux")]
fn adopt_mutter() {
    let Some(gnome) = TRACKER.lock().unwrap().gnome.clone() else {
        return;
    };
    let layout = serde_json::from_value::<scrap::wayland::mutter::SavedLayout>(gnome.layout);
    let sizes = layout.as_ref().map(|l| l.sizes()).unwrap_or_default();
    let adopted = layout.map_or(false, scrap::wayland::mutter::adopt);
    let mut tracker = TRACKER.lock().unwrap();
    if !adopted {
        log::error!("display restore: Mutter's layout makes no sense, dropping it");
        tracker.gnome = None;
        tracker.save();
        return;
    }
    for (name, original, changed) in sizes {
        tracker.entries.push(Entry {
            name: Some(name),
            shown: original,
            failures: 0,
            item: Item {
                monitor: String::new(),
                original: Mode::new(original),
                changed: Mode::new(changed),
                before: None,
                boot: gnome.boot.clone(),
                session: gnome.session.clone(),
                at: gnome.at,
            },
        });
    }
}

#[cfg(test)]
#[path = "qrd_display_restore_tests.rs"]
mod tests;
