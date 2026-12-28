use crate::ui_interface::get_option;
#[cfg(windows)]
use crate::{
    ipc::{connect, Data},
    platform::is_installed,
};
#[cfg(windows)]
use hbb_common::tokio;
use hbb_common::{anyhow::anyhow, bail, lazy_static, tokio::sync::oneshot, ResultType};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[cfg(windows)]
pub mod win_exclude_from_capture;
#[cfg(windows)]
mod win_input;
#[cfg(windows)]
pub mod win_mag;
#[cfg(windows)]
pub mod win_topmost_window;
// b50 (doc 32 plan A): black / notice screens drawn by the server process
// itself. The pure layout helpers are built everywhere so they are tested on
// every platform.
#[cfg_attr(not(windows), allow(dead_code))]
mod win_screen;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(windows)]
mod win_virtual_display;
#[cfg(windows)]
pub use win_virtual_display::restore_reg_connectivity;

pub const INVALID_PRIVACY_MODE_CONN_ID: i32 = 0;
pub const OCCUPIED: &'static str = "Privacy occupied by another one.";
pub const TURN_OFF_OTHER_ID: &'static str =
    "Failed to turn off privacy mode that belongs to someone else.";
pub const NO_PHYSICAL_DISPLAYS: &'static str = "no_need_privacy_mode_no_physical_displays_tip";

pub const PRIVACY_MODE_IMPL_WIN_MAG: &str = "privacy_mode_impl_mag";
pub const PRIVACY_MODE_IMPL_WIN_EXCLUDE_FROM_CAPTURE: &str =
    "privacy_mode_impl_exclude_from_capture";
pub const PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY: &str = "privacy_mode_impl_virtual_display";
/// b50 (doc 32): Windows black screen, drawn in-process (needs Win10 2004).
pub const PRIVACY_MODE_IMPL_WIN_BLACK: &str = "privacy_mode_impl_win_black";
/// b50 (doc 32): as black, with the notice text in the middle of each screen.
pub const PRIVACY_MODE_IMPL_WIN_NOTICE: &str = "privacy_mode_impl_win_notice";
// macOS keys, spelled out so the pure key mapping below builds everywhere.
const PRIVACY_MODE_IMPL_MACOS_BLACK: &str = "privacy_mode_impl_macos";
const PRIVACY_MODE_IMPL_MACOS_NOTICE: &str = "privacy_mode_impl_macos_notice";

/// Toolbar labels. The Windows black / notice modes reuse the macOS keys on
/// purpose: b49 and older controllers already translate them ("黑屏",
/// "显示提示文字"), and they show whatever label the controlled side sends.
/// The virtual display keeps its upstream key, retranslated in b50 from
/// "Mode 2" to "Virtual display", so old controllers still show a real word.
const TIP_BLACK: &str = "privacy_mode_impl_macos_tip";
const TIP_NOTICE: &str = "privacy_mode_impl_macos_notice_tip";
const TIP_VIRTUAL_DISPLAY: &str = "privacy_mode_impl_virtual_display_tip";

/// Notice text shown on the controlled side's own screens (macOS and, from
/// b50, Windows). Empty means the translated default.
pub const OPT_NOTICE_TEXT: &str = "qrd-privacy-notice";
/// Used when no translation is available for the controlled side's language.
const DEFAULT_NOTICE: &str = "This computer is under remote maintenance. Please do not use it.";
const NOTICE_KEY: &str = "qrd_privacy_notice_default";

/// The notice text: the user's own text if set, else the translation, else
/// the English default.
fn choose_notice_text(option: &str, translated: &str) -> String {
    if !option.trim().is_empty() {
        return option.trim().to_owned();
    }
    if translated.trim().is_empty() || translated == NOTICE_KEY {
        return DEFAULT_NOTICE.to_owned();
    }
    translated.to_owned()
}

/// Shown on the controlled computer, so in that computer's UI language.
pub fn privacy_notice_text() -> String {
    choose_notice_text(
        &hbb_common::config::Config::get_option(OPT_NOTICE_TEXT),
        &crate::lang::translate(NOTICE_KEY.to_owned()),
    )
}

/// What a Windows controlled side lists. `black_ok`: Win10 2004 or later
/// (WDA_EXCLUDEFROMCAPTURE); `vd_ok`: the virtual display mode can run.
/// The upstream "Mode 1" (injected WindowInjection.dll, or the magnifier on
/// older systems) is no longer offered: we never shipped the DLL.
///
/// Windows 被控端提供哪些隐私模式。上游的“模式 1”依赖一个我们从未发布的 DLL，不再提供。
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_impls(black_ok: bool, vd_ok: bool) -> Vec<(&'static str, &'static str)> {
    let mut v = Vec::new();
    if black_ok {
        v.push((PRIVACY_MODE_IMPL_WIN_BLACK, TIP_BLACK));
        v.push((PRIVACY_MODE_IMPL_WIN_NOTICE, TIP_NOTICE));
    }
    if vd_ok {
        v.push((PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY, TIP_VIRTUAL_DISPLAY));
    }
    v
}

/// The mode used when the controller names none (or one we do not have).
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_default_impl(black_ok: bool, vd_ok: bool) -> &'static str {
    if black_ok {
        PRIVACY_MODE_IMPL_WIN_BLACK
    } else if vd_ok {
        PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY
    } else {
        ""
    }
}

/// Keys an older controller may still send (saved per peer from earlier
/// sessions) mapped to what this side offers, so they work instead of failing.
///
/// 旧控制端按设备保存过的模式名，换成本机现在提供的对应模式，不让它直接失败。
fn map_legacy_impl_key<'a>(key: &'a str, windows: bool, win_black_ok: bool) -> &'a str {
    if windows {
        if !win_black_ok {
            return key;
        }
        match key {
            PRIVACY_MODE_IMPL_WIN_MAG
            | PRIVACY_MODE_IMPL_WIN_EXCLUDE_FROM_CAPTURE
            | PRIVACY_MODE_IMPL_MACOS_BLACK => PRIVACY_MODE_IMPL_WIN_BLACK,
            PRIVACY_MODE_IMPL_MACOS_NOTICE => PRIVACY_MODE_IMPL_WIN_NOTICE,
            _ => key,
        }
    } else {
        match key {
            PRIVACY_MODE_IMPL_WIN_BLACK => PRIVACY_MODE_IMPL_MACOS_BLACK,
            PRIVACY_MODE_IMPL_WIN_NOTICE => PRIVACY_MODE_IMPL_MACOS_NOTICE,
            _ => key,
        }
    }
}

#[inline]
fn map_legacy_impl_key_here(key: &str) -> &str {
    #[cfg(windows)]
    {
        map_legacy_impl_key(key, true, win_screen::is_supported())
    }
    #[cfg(not(windows))]
    {
        map_legacy_impl_key(key, false, false)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "t", content = "c")]
pub enum PrivacyModeState {
    OffSucceeded,
    OffByPeer,
    OffUnknown,
}

pub trait PrivacyMode: Sync + Send {
    fn is_async_privacy_mode(&self) -> bool;

    fn init(&self) -> ResultType<()>;
    fn clear(&mut self);
    fn turn_on_privacy(&mut self, conn_id: i32) -> ResultType<bool>;
    fn turn_off_privacy(&mut self, conn_id: i32, state: Option<PrivacyModeState>)
        -> ResultType<()>;

    fn pre_conn_id(&self) -> i32;

    fn get_impl_key(&self) -> &str;

    #[inline]
    fn check_on_conn_id(&self, conn_id: i32) -> ResultType<bool> {
        let pre_conn_id = self.pre_conn_id();
        if pre_conn_id == conn_id {
            return Ok(true);
        }
        if pre_conn_id != INVALID_PRIVACY_MODE_CONN_ID {
            bail!(OCCUPIED);
        }
        Ok(false)
    }

    #[inline]
    fn check_off_conn_id(&self, conn_id: i32) -> ResultType<()> {
        let pre_conn_id = self.pre_conn_id();
        if pre_conn_id != INVALID_PRIVACY_MODE_CONN_ID
            && conn_id != INVALID_PRIVACY_MODE_CONN_ID
            && pre_conn_id != conn_id
        {
            bail!(TURN_OFF_OTHER_ID)
        }
        Ok(())
    }
}

lazy_static::lazy_static! {
    pub static ref DEFAULT_PRIVACY_MODE_IMPL: String = {
        #[cfg(windows)]
        {
            windows_default_impl(
                win_screen::is_supported(),
                is_installed() && crate::virtual_display_manager::is_driver_available(),
            )
            .to_owned()
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "macos")]
            {
                macos::PRIVACY_MODE_IMPL.to_owned()
            }
            #[cfg(not(target_os = "macos"))]
            {
                "".to_owned()
            }
        }
    };

    static ref PRIVACY_MODE: Arc<Mutex<Option<Box<dyn PrivacyMode>>>> = {
        let cur_impl = get_option("privacy-mode-impl-key".to_owned());
        let mut cur_impl = map_legacy_impl_key_here(&cur_impl).to_owned();
        if !get_supported_privacy_mode_impl().iter().any(|(k, _)| k == &cur_impl) {
            cur_impl = DEFAULT_PRIVACY_MODE_IMPL.to_owned();
        }

        let privacy_mode = match PRIVACY_MODE_CREATOR.lock().unwrap().get(&(&cur_impl as &str)) {
            Some(creator) => Some(creator(&cur_impl)),
            None => None,
        };
        Arc::new(Mutex::new(privacy_mode))
    };
}

pub type PrivacyModeCreator = fn(impl_key: &str) -> Box<dyn PrivacyMode>;
lazy_static::lazy_static! {
    static ref PRIVACY_MODE_CREATOR: Arc<Mutex<HashMap<&'static str, PrivacyModeCreator>>> = {
        #[cfg(not(windows))]
        let mut map: HashMap<&'static str, PrivacyModeCreator> = HashMap::new();
        #[cfg(target_os = "macos")]
        {
            map.insert(macos::PRIVACY_MODE_IMPL, |impl_key: &str| {
                Box::new(macos::PrivacyModeImpl::new(impl_key))
            });
            // legacy 1.6.0: notice instead of black.
            map.insert(macos::PRIVACY_MODE_IMPL_NOTICE, |impl_key: &str| {
                Box::new(macos::PrivacyModeImpl::new(impl_key))
            });
        }
        #[cfg(windows)]
        let mut map: HashMap<&'static str, PrivacyModeCreator> = HashMap::new();
        #[cfg(windows)]
        {
            // b50 (doc 32): the upstream "Mode 1" (win_exclude_from_capture /
            // win_mag, which need WindowInjection.dll) is kept in the tree but
            // no longer created; its keys map to the black screen.
            if win_screen::is_supported() {
                map.insert(PRIVACY_MODE_IMPL_WIN_BLACK, |impl_key: &str| {
                    Box::new(win_screen::PrivacyModeImpl::new(impl_key))
                });
                map.insert(PRIVACY_MODE_IMPL_WIN_NOTICE, |impl_key: &str| {
                    Box::new(win_screen::PrivacyModeImpl::new(impl_key))
                });
            }

            map.insert(win_virtual_display::PRIVACY_MODE_IMPL, |impl_key: &str| {
                    Box::new(win_virtual_display::PrivacyModeImpl::new(impl_key))
                });
        }
        Arc::new(Mutex::new(map))
    };
}

#[inline]
pub fn init() -> Option<ResultType<()>> {
    Some(PRIVACY_MODE.lock().unwrap().as_ref()?.init())
}

#[inline]
pub fn clear() -> Option<()> {
    Some(PRIVACY_MODE.lock().unwrap().as_mut()?.clear())
}

#[inline]
pub fn switch(impl_key: &str) {
    let mut privacy_mode_lock = PRIVACY_MODE.lock().unwrap();
    if let Some(privacy_mode) = privacy_mode_lock.as_ref() {
        if privacy_mode.get_impl_key() == impl_key {
            return;
        }
    }

    if let Some(creator) = PRIVACY_MODE_CREATOR.lock().unwrap().get(impl_key) {
        *privacy_mode_lock = Some(creator(impl_key));
    }
}

/// The implementation a request for `impl_key` really gets (b50: also what
/// the reply names, so the controller marks the right menu item).
pub fn resolve_impl_key(impl_key: &str) -> String {
    get_supported_impl(impl_key)
}

fn get_supported_impl(impl_key: &str) -> String {
    let impl_key = map_legacy_impl_key_here(impl_key);
    let supported_impls = get_supported_privacy_mode_impl();
    if supported_impls.iter().any(|(k, _)| k == &impl_key) {
        return impl_key.to_owned();
    };
    // TODO: Is it a good idea to use fallback here? Because user do not know the fallback.
    // fallback
    let cur_impl = get_option("privacy-mode-impl-key".to_owned());
    let mut cur_impl = map_legacy_impl_key_here(&cur_impl).to_owned();
    if !get_supported_privacy_mode_impl()
        .iter()
        .any(|(k, _)| k == &cur_impl)
    {
        // fallback
        cur_impl = DEFAULT_PRIVACY_MODE_IMPL.to_owned();
    }
    cur_impl
}

pub async fn turn_on_privacy(impl_key: &str, conn_id: i32) -> Option<ResultType<bool>> {
    if is_async_privacy_mode() {
        turn_on_privacy_async(impl_key.to_string(), conn_id).await
    } else {
        turn_on_privacy_sync(impl_key, conn_id)
    }
}

#[inline]
fn is_async_privacy_mode() -> bool {
    PRIVACY_MODE
        .lock()
        .unwrap()
        .as_ref()
        .map_or(false, |m| m.is_async_privacy_mode())
}

#[inline]
async fn turn_on_privacy_async(impl_key: String, conn_id: i32) -> Option<ResultType<bool>> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let res = turn_on_privacy_sync(&impl_key, conn_id);
        let _ = tx.send(res);
    });
    // Wait at most 7.5 seconds for the result.
    // Because it may take a long time to turn on the privacy mode with amyuni idd.
    // Some laptops may take time to plug in a virtual display.
    match hbb_common::timeout(7500, rx).await {
        Ok(res) => match res {
            Ok(res) => res,
            Err(e) => Some(Err(anyhow!(e.to_string()))),
        },
        Err(e) => Some(Err(anyhow!(e.to_string()))),
    }
}

fn turn_on_privacy_sync(impl_key: &str, conn_id: i32) -> Option<ResultType<bool>> {
    // Check if privacy mode is already on or occupied by another one
    let mut privacy_mode_lock = PRIVACY_MODE.lock().unwrap();

    // Check or switch privacy mode implementation
    let impl_key = get_supported_impl(impl_key);

    let mut cur_impl_key = "".to_string();
    if let Some(privacy_mode) = privacy_mode_lock.as_ref() {
        cur_impl_key = privacy_mode.get_impl_key().to_string();
        let check_on_conn_id = privacy_mode.check_on_conn_id(conn_id);
        match check_on_conn_id.as_ref() {
            Ok(true) => {
                if cur_impl_key == impl_key {
                    // Same peer, same implementation.
                    return Some(Ok(true));
                } else {
                    // Same peer, switch to new implementation.
                }
            }
            Err(_) => return Some(check_on_conn_id),
            _ => {}
        }
    }

    if cur_impl_key != impl_key {
        if let Some(creator) = PRIVACY_MODE_CREATOR
            .lock()
            .unwrap()
            .get(&(&impl_key as &str))
        {
            if let Some(privacy_mode) = privacy_mode_lock.as_mut() {
                privacy_mode.clear();
            }

            *privacy_mode_lock = Some(creator(&impl_key));
        } else {
            return Some(Err(anyhow!("Unsupported privacy mode: {}", impl_key)));
        }
    }

    // turn on privacy mode
    Some(privacy_mode_lock.as_mut()?.turn_on_privacy(conn_id))
}

#[inline]
pub fn turn_off_privacy(conn_id: i32, state: Option<PrivacyModeState>) -> Option<ResultType<()>> {
    Some(
        PRIVACY_MODE
            .lock()
            .unwrap()
            .as_mut()?
            .turn_off_privacy(conn_id, state),
    )
}

/// Doc 43 CP-04 (macOS): `Some(implementation)` once when the privacy mode that
/// `conn_id` turned on has ended by itself, with its state here cleared, so the
/// controller can be told and can turn it on again. Other connections leave the
/// event to its owner.
///
/// 隐私模式自己结束时（例如接上了无法变黑的显示器），只报告一次、只报告给开启它的那个
/// 连接，并清掉这里的状态：控制端必须知道屏幕已经露出来了，也才能再次开启。
#[cfg(target_os = "macos")]
pub fn qrd_take_lost(conn_id: i32) -> Option<String> {
    let mut lock = PRIVACY_MODE.lock().unwrap();
    let mode = lock.as_mut()?;
    if mode.pre_conn_id() != conn_id || !macos::take_lost() {
        return None;
    }
    mode.clear();
    Some(mode.get_impl_key().to_owned())
}

#[inline]
pub fn check_on_conn_id(conn_id: i32) -> Option<ResultType<bool>> {
    Some(
        PRIVACY_MODE
            .lock()
            .unwrap()
            .as_ref()?
            .check_on_conn_id(conn_id),
    )
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn set_privacy_mode_state(
    conn_id: i32,
    state: PrivacyModeState,
    impl_key: String,
    ms_timeout: u64,
) -> ResultType<()> {
    let mut c = connect(ms_timeout, "_cm").await?;
    c.send(&Data::PrivacyModeState((conn_id, state, impl_key)))
        .await
}

pub fn get_supported_privacy_mode_impl() -> Vec<(&'static str, &'static str)> {
    #[cfg(target_os = "windows")]
    {
        windows_impls(
            win_screen::is_supported(),
            is_installed()
                && crate::platform::windows::is_self_service_running()
                && crate::virtual_display_manager::is_driver_available(),
        )
    }
    #[cfg(target_os = "macos")]
    {
        // legacy 1.6.0: two modes now, so the toolbar shows a choice; both
        // tips are translated in lang/cn.rs and en.rs.
        vec![
            (macos::PRIVACY_MODE_IMPL, TIP_BLACK),
            (macos::PRIVACY_MODE_IMPL_NOTICE, TIP_NOTICE),
        ]
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[inline]
pub fn get_cur_impl_key() -> Option<String> {
    PRIVACY_MODE
        .lock()
        .unwrap()
        .as_ref()
        .map(|pm| pm.get_impl_key().to_owned())
}

#[inline]
pub fn is_current_privacy_mode_impl(impl_key: &str) -> bool {
    PRIVACY_MODE
        .lock()
        .unwrap()
        .as_ref()
        .map(|pm| pm.get_impl_key() == impl_key)
        .unwrap_or(false)
}

#[inline]
#[cfg(not(windows))]
pub fn check_privacy_mode_err(
    _privacy_mode_id: i32,
    _display_idx: usize,
    _timeout_millis: u64,
) -> String {
    "".to_owned()
}

#[inline]
#[cfg(windows)]
pub fn check_privacy_mode_err(
    privacy_mode_id: i32,
    display_idx: usize,
    timeout_millis: u64,
) -> String {
    // win magnifier implementation requires a test of creating a capturer.
    if is_current_privacy_mode_impl(PRIVACY_MODE_IMPL_WIN_MAG) {
        crate::video_service::test_create_capturer(privacy_mode_id, display_idx, timeout_millis)
    } else {
        "".to_owned()
    }
}

#[inline]
pub fn is_privacy_mode_supported() -> bool {
    !DEFAULT_PRIVACY_MODE_IMPL.is_empty()
}

#[inline]
pub fn get_privacy_mode_conn_id() -> Option<i32> {
    PRIVACY_MODE
        .lock()
        .unwrap()
        .as_ref()
        .map(|pm| pm.pre_conn_id())
}

#[inline]
pub fn is_in_privacy_mode() -> bool {
    PRIVACY_MODE
        .lock()
        .unwrap()
        .as_ref()
        .map(|pm| pm.pre_conn_id() != INVALID_PRIVACY_MODE_CONN_ID)
        .unwrap_or(false)
}

#[cfg(test)]
mod qrd_privacy_tests {
    use super::*;

    #[test]
    fn windows_list_per_version() {
        // Win10 2004+, virtual display running: black, notice, virtual display.
        let v = windows_impls(true, true);
        let keys: Vec<_> = v.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec![
                PRIVACY_MODE_IMPL_WIN_BLACK,
                PRIVACY_MODE_IMPL_WIN_NOTICE,
                PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY
            ]
        );
        assert_eq!(v[0].1, "privacy_mode_impl_macos_tip");
        assert_eq!(v[1].1, "privacy_mode_impl_macos_notice_tip");
        assert_eq!(v[2].1, "privacy_mode_impl_virtual_display_tip");
        // The DLL modes are never listed.
        for b in [true, false] {
            for vd in [true, false] {
                assert!(!windows_impls(b, vd)
                    .iter()
                    .any(|(k, _)| *k == PRIVACY_MODE_IMPL_WIN_MAG
                        || *k == PRIVACY_MODE_IMPL_WIN_EXCLUDE_FROM_CAPTURE));
            }
        }
        // Below 2004: only the virtual display, if it can run.
        assert_eq!(
            windows_impls(false, true),
            vec![(
                PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY,
                "privacy_mode_impl_virtual_display_tip"
            )]
        );
        assert!(windows_impls(false, false).is_empty());
        assert_eq!(windows_impls(true, false).len(), 2);
    }

    #[test]
    fn windows_default() {
        assert_eq!(
            windows_default_impl(true, true),
            PRIVACY_MODE_IMPL_WIN_BLACK
        );
        assert_eq!(
            windows_default_impl(true, false),
            PRIVACY_MODE_IMPL_WIN_BLACK
        );
        assert_eq!(
            windows_default_impl(false, true),
            PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY
        );
        assert_eq!(windows_default_impl(false, false), "");
    }

    #[test]
    fn legacy_keys() {
        let w = |k| map_legacy_impl_key(k, true, true);
        assert_eq!(w(PRIVACY_MODE_IMPL_WIN_MAG), PRIVACY_MODE_IMPL_WIN_BLACK);
        assert_eq!(
            w(PRIVACY_MODE_IMPL_WIN_EXCLUDE_FROM_CAPTURE),
            PRIVACY_MODE_IMPL_WIN_BLACK
        );
        assert_eq!(w("privacy_mode_impl_macos"), PRIVACY_MODE_IMPL_WIN_BLACK);
        assert_eq!(
            w("privacy_mode_impl_macos_notice"),
            PRIVACY_MODE_IMPL_WIN_NOTICE
        );
        assert_eq!(
            w(PRIVACY_MODE_IMPL_WIN_NOTICE),
            PRIVACY_MODE_IMPL_WIN_NOTICE
        );
        assert_eq!(
            w(PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY),
            PRIVACY_MODE_IMPL_WIN_VIRTUAL_DISPLAY
        );
        assert_eq!(w(""), "");
        // Below 2004 nothing is mapped (the fallback picks the default).
        assert_eq!(
            map_legacy_impl_key(PRIVACY_MODE_IMPL_WIN_MAG, true, false),
            PRIVACY_MODE_IMPL_WIN_MAG
        );
        // A Mac host given the Windows keys.
        let m = |k| map_legacy_impl_key(k, false, false);
        assert_eq!(m(PRIVACY_MODE_IMPL_WIN_BLACK), "privacy_mode_impl_macos");
        assert_eq!(
            m(PRIVACY_MODE_IMPL_WIN_NOTICE),
            "privacy_mode_impl_macos_notice"
        );
        assert_eq!(m("privacy_mode_impl_macos"), "privacy_mode_impl_macos");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keys_match() {
        assert_eq!(macos::PRIVACY_MODE_IMPL, PRIVACY_MODE_IMPL_MACOS_BLACK);
        assert_eq!(
            macos::PRIVACY_MODE_IMPL_NOTICE,
            PRIVACY_MODE_IMPL_MACOS_NOTICE
        );
    }

    #[test]
    fn notice_text() {
        assert_eq!(choose_notice_text("  Hi  ", "x"), "Hi");
        assert_eq!(
            choose_notice_text("", "此电脑正在远程维护中"),
            "此电脑正在远程维护中"
        );
        assert_eq!(choose_notice_text(" ", NOTICE_KEY), DEFAULT_NOTICE);
        assert_eq!(choose_notice_text("", ""), DEFAULT_NOTICE);
    }

    #[test]
    fn default_notice_translated() {
        // The key the notice falls back to exists in the languages we ship.
        for lang in ["en", "zh-cn", "zh-tw", "de"] {
            let t = crate::lang::translate_locale(NOTICE_KEY.to_owned(), lang);
            assert_ne!(t, NOTICE_KEY, "{lang}");
            assert!(!t.trim().is_empty(), "{lang}");
        }
    }
}
