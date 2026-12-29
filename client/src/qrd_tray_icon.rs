//! Whether our icon really is on the Windows taskbar (doc 99 §2).
//!
//! The connection window goes away for the icon, so it has to be true. `tray-icon` does not say
//! that adding the icon failed (the taskbar not there yet, or too busy), nor that it was lost with
//! Explorer. So it is asked for once a second, and put up again when it is gone.
//!
//! 我们的图标是否真的在 Windows 任务栏上（文档 99 §2）。
//!
//! 连接窗口会因为有图标而消失，所以这个判断必须属实。`tray-icon` 不会告知图标没加上（任务栏还没有
//! 起来，或太忙），也不会告知图标随资源管理器一起丢了。因此每秒查一次，不在就重新加上。

use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(1);

/// The icon as the taskbar has it. The calls fail when it is not there.
/// 任务栏上的图标。图标不在时，这些调用会失败。
pub trait Taskbar {
    /// Changes nothing that can be seen.
    /// 不改变任何看得见的东西。
    fn probe(&self) -> bool;
    fn add(&self);
    /// Sets the picture and the text that belong there now.
    /// 设置现在应有的图片和文字。
    fn dress(&self) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Not found yet, or lost.
    /// 还没找到，或丢了。
    Missing,
    There,
    /// Taken down on purpose; not to be put up again.
    /// 有意取下；不再重新加上。
    Down,
}

/// For the tray's main thread: whatever blocks it (an open menu, say) also stops the checks, and
/// the last finding stands until they go on.
///
/// 只在托盘主线程上使用：主线程被挡住时（例如菜单开着）检查也随之停止，在恢复之前以最后一次的结果
/// 为准。
pub struct IconWatch {
    state: State,
    /// The picture or the text is not the one that should be there.
    /// 图片或文字不是现在应有的。
    stale: bool,
    checked: Option<Instant>,
}

impl IconWatch {
    pub fn new() -> Self {
        Self {
            state: State::Missing,
            stale: true,
            checked: None,
        }
    }

    pub fn there(&self) -> bool {
        self.state == State::There
    }

    /// The picture or the text is another one now: set at the next check, which is due at once.
    /// 图片或文字变了：在下次检查时设置，下次检查立即进行。
    pub fn changed(&mut self) {
        self.stale = true;
        self.checked = None;
    }

    /// Before the icon is taken down on purpose.
    /// 有意取下图标之前调用。
    pub fn take_down(&mut self) {
        self.state = State::Down;
    }

    /// The icon was put up again after `take_down`; it counts once it has been found.
    /// `take_down` 之后图标又加上了；找到它之后才算数。
    pub fn put_back(&mut self) {
        self.state = State::Missing;
        self.changed();
    }

    /// Looks for the icon when it is time to. `report` hears of a loss before the icon is put up
    /// again: a taskbar that hangs keeps each call waiting for seconds.
    ///
    /// 到时间就查一次图标。丢失时先调用 `report`，再重新加图标：任务栏卡住时每次调用都要等好几秒。
    pub fn check(
        &mut self,
        now: impl Fn() -> Instant,
        taskbar: &impl Taskbar,
        report: impl Fn(bool),
    ) {
        let early = |t: Instant| now().saturating_duration_since(t) < EVERY;
        if self.state == State::Down || self.checked.map_or(false, early) {
            return;
        }
        let mut found = if self.stale {
            taskbar.dress()
        } else {
            taskbar.probe()
        };
        if !found {
            self.state = State::Missing;
            report(false);
            taskbar.add();
            // What `add` puts up may be of before the loss.
            // `add` 加上的可能是丢失之前的图片和文字。
            found = taskbar.dress();
        }
        self.stale = !found;
        self.state = if found { State::There } else { State::Missing };
        self.checked = Some(now());
        report(found);
    }
}

/// The icon of `tray-icon`, with what belongs on it.
/// `tray-icon` 的图标，以及它上面应有的内容。
#[cfg(any(windows, test))]
pub struct Icon<'a> {
    pub tray: &'a tray_icon::TrayIcon,
    pub picture: &'a tray_icon::Icon,
    pub text: &'a str,
}

/// On Windows both setters are NIM_MODIFY, which fails for an icon that the taskbar does not have.
/// 在 Windows 上两个设置调用都是 NIM_MODIFY，任务栏上没有这个图标时会失败。
#[cfg(any(windows, test))]
impl Taskbar for Icon<'_> {
    fn probe(&self) -> bool {
        self.tray.set_tooltip(Some(self.text)).is_ok()
    }

    fn add(&self) {
        // Always Ok; `dress` tells.
        // 总是返回 Ok；是否成功看 `dress`。
        self.tray.set_visible(true).ok();
    }

    fn dress(&self) -> bool {
        self.tray.set_icon(Some(self.picture.clone())).is_ok() && self.probe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A taskbar: whether it runs, has our icon, and what it was asked.
    struct Fake {
        runs: Cell<bool>,
        has: Cell<bool>,
        now: Cell<Instant>,
        calls: RefCell<Vec<&'static str>>,
        reports: RefCell<Vec<bool>>,
    }

    impl Taskbar for Fake {
        fn probe(&self) -> bool {
            self.calls.borrow_mut().push("probe");
            self.has.get()
        }
        fn add(&self) {
            self.calls.borrow_mut().push("add");
            self.has.set(self.runs.get());
        }
        fn dress(&self) -> bool {
            self.calls.borrow_mut().push("dress");
            self.has.get()
        }
    }

    impl Fake {
        fn new(runs: bool, has: bool) -> Self {
            Self {
                runs: Cell::new(runs),
                has: Cell::new(has),
                now: Cell::new(Instant::now()),
                calls: Default::default(),
                reports: Default::default(),
            }
        }
        /// One check `ms` later: the calls and the reports.
        fn after(&self, w: &mut IconWatch, ms: u64) -> (Vec<&'static str>, Vec<bool>) {
            self.now.set(self.now.get() + Duration::from_millis(ms));
            w.check(
                || self.now.get(),
                self,
                |r| self.reports.borrow_mut().push(r),
            );
            (self.calls.take(), self.reports.take())
        }
    }

    #[test]
    fn an_icon_counts_only_once_it_was_found() {
        let (mut w, t) = (IconWatch::new(), Fake::new(true, true));
        assert!(!w.there());
        assert_eq!(t.after(&mut w, 0), (vec!["dress"], vec![true]));
        assert!(w.there());
        // Then once a second, and without setting the picture again.
        assert_eq!(t.after(&mut w, 900), (vec![], vec![]));
        assert_eq!(t.after(&mut w, 100), (vec!["probe"], vec![true]));
    }

    #[test]
    fn started_before_the_taskbar() {
        let (mut w, t) = (IconWatch::new(), Fake::new(false, false));
        for _ in 0..3 {
            let tried = (vec!["dress", "add", "dress"], vec![false, false]);
            assert_eq!(t.after(&mut w, 1000), tried);
            assert!(!w.there());
        }
        t.runs.set(true);
        t.after(&mut w, 1000);
        assert!(w.there());
    }

    #[test]
    fn lost_and_put_up_again() {
        let (mut w, t) = (IconWatch::new(), Fake::new(true, true));
        t.after(&mut w, 0);
        // The taskbar has started again, without our icon.
        t.has.set(false);
        let again = (vec!["probe", "add", "dress"], vec![false, true]);
        assert_eq!(t.after(&mut w, 1000), again);
        assert!(w.there());
        // Explorer is gone.
        t.runs.set(false);
        t.has.set(false);
        t.after(&mut w, 1000);
        assert!(!w.there());
        // Somebody connected meanwhile, and the library itself puts the old picture back.
        w.changed();
        t.runs.set(true);
        t.has.set(true);
        assert_eq!(t.after(&mut w, 0), (vec!["dress"], vec![true]));
        assert!(w.there());
    }

    #[test]
    fn taken_down_to_stop_the_service() {
        let (mut w, t) = (IconWatch::new(), Fake::new(true, true));
        t.after(&mut w, 0);
        w.take_down();
        t.has.set(false);
        assert!(!w.there());
        w.changed();
        assert_eq!(t.after(&mut w, 5000), (vec![], vec![]));
        // Cancelled: the icon is put up again, and counts when it was found.
        t.has.set(true);
        w.put_back();
        assert!(!w.there());
        assert_eq!(t.after(&mut w, 0), (vec!["dress"], vec![true]));
        assert!(w.there());
    }

    #[test]
    fn a_blocked_main_thread_changes_nothing() {
        let (mut w, t) = (IconWatch::new(), Fake::new(true, true));
        t.after(&mut w, 0);
        // An open menu: no check for a minute.
        t.now.set(t.now.get() + Duration::from_secs(60));
        assert!(w.there());
        assert_eq!(t.after(&mut w, 0), (vec!["probe"], vec![true]));
    }
}
