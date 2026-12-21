//! QRDesk: the macOS virtual-display backend (CGVirtualDisplay), moved out of
//! vdisplay.rs unchanged (doc 36 §7.2, 36a L4a). The native half is
//! `src/platform/macos_vdisplay.m`; the manager is in `mod.rs`.
//!
//! macOS 的虚拟显示器后端，用的是私有接口 CGVirtualDisplay；原生部分在
//! `src/platform/macos_vdisplay.m`，管理逻辑在 `mod.rs`。显示器活在 WindowServer 里，按厂商 /
//! 产品 / 序列号三者识别，macOS 也按它们记住排列和模式。

use super::{
    default_name, load_configs, new_serial, save_configs, second_screen_origin, SlotConfig,
    VdBackend,
};
use hbb_common::log;
use std::{
    ffi::{CStr, CString},
    os::raw::c_char,
    time::{Duration, Instant},
};

/// Vendor id stamped on every display we create ("FR"). It must be non-zero
/// (otherwise `initWithDescriptor:` returns nil) and is how our displays are told
/// apart from real panels: `CGDisplayVendorNumber` reports it immediately.
pub const VENDOR: u32 = 0x4652;
/// Product id = PRODUCT_BASE | slot. Together with the persisted serial this is
/// the display's identity, under which macOS remembers arrangement and mode.
const PRODUCT_BASE: u32 = 0x5600;

// ------------------------------------------------------------------ FFI

/// Mirror of `fr_disp` in macos_vdisplay.m: one online display as CoreGraphics
/// reports it. `w`/`h` are the looks-like size, `px_w`/`px_h` the pixel size.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
struct FrDisp {
    id: u32,
    vendor: u32,
    model: u32,
    serial: u32,
    active: i32,
    builtin: i32,
    main: i32,
    mirrored: i32,
    w: u32,
    h: u32,
    px_w: u32,
    px_h: u32,
}

extern "C" {
    fn fr_vd_probe(report: *mut c_char, cap: u32) -> i32;
    fn fr_vd_create(
        vendor: u32,
        product: u32,
        serial: u32,
        name: *const c_char,
        max_px_w: u32,
        max_px_h: u32,
        modes: *const u32,
        n: u32,
        hidpi: i32,
        err: *mut c_char,
        err_cap: u32,
    ) -> u32;
    fn fr_vd_apply_mode(id: u32, w: u32, h: u32, px_w: u32, px_h: u32, hz: u32) -> i32;
    fn fr_vd_current_mode(
        id: u32,
        w: *mut u32,
        h: *mut u32,
        px_w: *mut u32,
        px_h: *mut u32,
        hz: *mut u32,
    ) -> i32;
    fn fr_vd_destroy(id: u32, wait_offline_ms: u32) -> i32;
    // legacy 1.6.0, second screen (macos_vdisplay.m).
    fn fr_vd_set_origin(id: u32, x: i32, y: i32) -> i32;
    fn fr_vd_bounds(id: u32, x: *mut i32, y: *mut i32, w: *mut i32, h: *mut i32) -> i32;
    fn fr_main_display() -> u32;
    fn fr_vd_find(vendor: u32, product: u32, serial: u32) -> u32;
    fn fr_vd_list_online(out: *mut FrDisp, cap: u32) -> u32;
    fn fr_vd_wait_quiet(quiet_ms: u32, max_ms: u32);
    fn fr_vd_has_battery() -> i32;
    fn fr_run_nsapp_forever();
}

/// Main-thread fallback for `--server` when the tray could not start. Never returns.
pub fn run_nsapp_forever() -> ! {
    // SAFETY: takes no arguments. AppKit wants the main thread; `--server` calls this from its
    // main thread only.
    // SAFETY：没有参数。AppKit 要求在主线程运行，只由 `--server` 的主线程调用。
    unsafe { fr_run_nsapp_forever() };
    // [NSApp run] only returns on terminate:.
    std::process::exit(0)
}

fn list_online() -> Vec<FrDisp> {
    let mut buf = [FrDisp::default(); 32];
    // SAFETY: `FrDisp` is `repr(C)` and mirrors `fr_disp`; at most `cap` entries are written to `buf`.
    // SAFETY：`FrDisp` 与 C 侧的 `fr_disp` 布局一致，最多写入 `cap` 项，不会越过 `buf`。
    let n = unsafe { fr_vd_list_online(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    buf[..n.min(buf.len())].to_vec()
}

fn current_mode(id: u32) -> Option<(u32, u32, u32, u32, u32)> {
    let (mut w, mut h, mut pw, mut ph, mut hz) = (0, 0, 0, 0, 0);
    // SAFETY: the out pointers are live locals for the whole call.
    // SAFETY：输出指针都指向调用期间有效的局部变量。
    if unsafe { fr_vd_current_mode(id, &mut w, &mut h, &mut pw, &mut ph, &mut hz) } == 1 {
        Some((w, h, pw, ph, hz))
    } else {
        None
    }
}

/// Modes declared for a slot: (px_w, px_h, hz) triples and the pixel maximum.
fn modes_for(c: &SlotConfig) -> (Vec<u32>, u32, u32) {
    let mut rates = vec![60u32];
    if c.refresh != 60 && c.refresh > 0 {
        rates.insert(0, c.refresh);
    }
    let mut sizes = vec![c.px()];
    if c.hidpi {
        sizes.push((c.w, c.h)); // offers looks-like w/2 x h/2 and the 1x w x h
    }
    let mut v = vec![];
    for (pw, ph) in &sizes {
        for r in &rates {
            v.extend_from_slice(&[*pw, *ph, *r]);
        }
    }
    let (mw, mh) = c.px();
    (v, mw, mh)
}

/// A display that is a real panel, as opposed to the headless placeholder macOS
/// spawns, a mirror, or one of ours (legacy virtual-display notes 8.5).
///
/// 真正的屏幕，区别于 macOS 在无屏时造的占位显示器、镜像和我们自己建的显示器。判断错会
/// 在没接屏幕时不建虚拟显示器，或在有屏幕时多建一个。
fn is_real_panel(d: &FrDisp) -> bool {
    if d.vendor == VENDOR || d.vendor == 0 || d.vendor > 0xFFFF {
        return false;
    }
    // Not `active`: a panel whose screen is asleep reads inactive, and an idle
    // MacBook with its lid open is not headless. A closed lid drops the built-in
    // from the online list altogether.
    if d.mirrored != 0 {
        return false;
    }
    d.builtin != 0 || d.px_w > 1280
}

fn headless_of(list: &[FrDisp]) -> bool {
    !list.iter().any(is_real_panel)
}

pub fn is_headless() -> bool {
    headless_of(&list_online())
}

pub fn is_vd(display_id: u32) -> bool {
    list_online()
        .iter()
        .any(|d| d.id == display_id && d.vendor == VENDOR)
}

/// QRDesk b33: the C string the ObjC side wrote into `buf`, without
/// trusting it to have written the NUL (a buffer filled to the end yields the
/// whole buffer rather than a read past it).
///
/// 不假定 ObjC 一侧写了结尾的 NUL：写满时返回整个缓冲区，不会读越界。
fn c_buf_str(buf: &[u8]) -> std::borrow::Cow<'_, CStr> {
    match CStr::from_bytes_until_nul(buf) {
        Ok(c) => std::borrow::Cow::Borrowed(c),
        Err(_) => std::borrow::Cow::Owned(std::ffi::CString::new(buf.to_vec()).unwrap_or_default()),
    }
}

/// `QRDesk --vdisplay probe`: run the probe in this process.
pub fn probe_report() -> (i32, String) {
    let mut buf = vec![0u8; 4096];
    // SAFETY: `buf` is writable for the length passed; the C side cuts the text to it.
    // SAFETY：`buf` 可写且长度如实传入，C 侧按长度截断。
    let fails = unsafe { fr_vd_probe(buf.as_mut_ptr() as *mut c_char, buf.len() as u32) };
    let report = c_buf_str(&buf).to_string_lossy().to_string();
    (fails, report)
}

/// CGVirtualDisplay through `macos_vdisplay.m`. Holds nothing: the displays
/// live in WindowServer, keyed by vendor / product / serial.
#[derive(Default)]
pub(crate) struct MacBackend;

pub(crate) type Backend = MacBackend;

impl VdBackend for MacBackend {
    const IDD_IMPL: &'static str = "mac_cgvd";

    fn probe(&mut self) -> (i32, String) {
        probe_report()
    }

    fn unavailable_reason(&self) -> String {
        "CGVirtualDisplay unavailable on this macOS".to_owned()
    }

    fn installed(&self) -> bool {
        crate::platform::is_installed()
    }

    /// Creates the display, first waiting for a leftover one of the same identity; when that stays
    /// (WindowServer can keep it after its creator has gone) the slot gets a new serial, which is saved.
    ///
    /// 创建显示器。先等同一身份的残留显示器消失；若它一直在（创建者退出后 WindowServer 可能
    /// 仍保留），就换一个新序列号并存盘，否则同一身份会被拒绝。
    fn create(&mut self, c: &SlotConfig, live: &[u32]) -> Result<(u32, SlotConfig), String> {
        let product = PRODUCT_BASE | c.slot as u32;
        // SAFETY: only numbers are passed (the same for the two `fr_vd_find` calls below).
        // SAFETY：只传数值，下面两处 `fr_vd_find` 相同。
        let stale = unsafe { fr_vd_find(VENDOR, product, c.serial) };
        if stale != 0 && !live.contains(&stale) {
            log::warn!(
                "vdisplay: stale display {} for slot {}, waiting",
                stale,
                c.slot
            );
            let t = Instant::now();
            while unsafe { fr_vd_find(VENDOR, product, c.serial) } != 0
                && t.elapsed() < Duration::from_millis(1500)
            {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        // Measured 2026-11-29: while a virtual display is the only active one, WindowServer
        // keeps it after its creator is gone, owned by nobody, so the wait above
        // can run out. The same identity would then be refused; take a new serial
        // (losing only macOS's remembered arrangement for this slot) and keep it.
        let rotated;
        let c = if unsafe { fr_vd_find(VENDOR, product, c.serial) } != 0 && !live.contains(&stale) {
            let mut n = c.clone();
            n.serial = new_serial();
            log::warn!(
                "vdisplay: slot {} identity still held by an orphaned display, serial {:08x} -> {:08x}",
                c.slot,
                c.serial,
                n.serial
            );
            let mut configs = load_configs();
            if let Some(x) = configs.iter_mut().find(|x| x.slot == c.slot) {
                x.serial = n.serial;
                save_configs(&configs);
            }
            rotated = n;
            &rotated
        } else {
            c
        };
        let (modes, mw, mh) = modes_for(c);
        let name = CString::new(if c.name.is_empty() {
            default_name(c.slot)
        } else {
            c.name.clone()
        })
        .unwrap_or_default();
        let mut err = vec![0u8; 512];
        let t = Instant::now();
        // SAFETY: `name` is NUL-terminated, `modes` holds the `len / 3` triples announced, `err` is
        // writable for its length; all outlive the call. A retry on the main thread, which may run after the
        // call returned, reads a copy of `modes` and never `err`.
        // SAFETY：`name` 以 NUL 结尾，`modes` 有 `len / 3` 组，`err` 按长度可写，调用期间都有效。C 侧
        // 改到主线程的重试可能在返回之后才执行，它读的是 `modes` 的副本，也不碰 `err`。
        let id = unsafe {
            fr_vd_create(
                VENDOR,
                product,
                c.serial,
                name.as_ptr(),
                mw,
                mh,
                modes.as_ptr(),
                (modes.len() / 3) as u32,
                c.hidpi as i32,
                err.as_mut_ptr() as *mut c_char,
                err.len() as u32,
            )
        };
        if id == 0 {
            let e = c_buf_str(&err).to_string_lossy().to_string();
            log::error!(
                "vdisplay: create slot {} {} failed: {}",
                c.slot,
                c.label(),
                e
            );
            return Err(e);
        }
        // SAFETY: only numbers are passed; it just waits.
        // SAFETY：只传数值，仅等待。
        unsafe { fr_vd_wait_quiet(500, 3000) };
        let applied = apply_target(id, c);
        log::info!(
            "vdisplay: created slot {} id {} {} px {:?} in {} ms (mode {})",
            c.slot,
            id,
            c.label(),
            c.px(),
            t.elapsed().as_millis(),
            applied
        );
        Ok((id, c.clone()))
    }

    fn destroy(&mut self, display_id: u32, settle: bool) -> bool {
        // SAFETY: only numbers are passed; an id that is not ours is ignored by the C side.
        // SAFETY：只传数值；不是我们建的 id，C 侧不处理。
        let r = unsafe { fr_vd_destroy(display_id, 1500) };
        if settle {
            unsafe { fr_vd_wait_quiet(500, 3000) };
        }
        r == 1
    }

    fn other_displays(&self, display_id: u32) -> usize {
        list_online()
            .iter()
            .filter(|d| d.id != display_id && d.mirrored == 0)
            .filter(|d| d.vendor != 0 && d.vendor <= 0xFFFF)
            .count()
    }

    fn has_battery(&self) -> bool {
        // SAFETY: takes no arguments.
        unsafe { fr_vd_has_battery() != 0 }
    }

    fn place(&mut self, display_id: u32, placement: i32) {
        // SAFETY: takes no arguments.
        let main = unsafe { fr_main_display() };
        if main != display_id {
            let (mut mx, mut my, mut mw, mut mh) = (0, 0, 0, 0);
            let (mut vx, mut vy, mut vw, mut vh) = (0, 0, 0, 0);
            // SAFETY: the out pointers are live locals for the whole call.
            // SAFETY：输出指针都指向调用期间有效的局部变量。
            let ok = unsafe {
                fr_vd_bounds(main, &mut mx, &mut my, &mut mw, &mut mh) == 1
                    && fr_vd_bounds(display_id, &mut vx, &mut vy, &mut vw, &mut vh) == 1
            };
            if ok {
                let (x, y) = second_screen_origin((mx, my, mw, mh), vw, vh, placement);
                // SAFETY: only numbers are passed. The C side hops to the main thread and waits for it, so
                // this must not run while the main thread waits for the actor.
                // SAFETY：只传数值。C 侧会切到主线程并等待，所以主线程不能正在等待 actor。
                let rc = unsafe { fr_vd_set_origin(display_id, x, y) };
                log::info!(
                    "vdisplay: second screen {} placed at ({}, {}) rc={}",
                    display_id,
                    x,
                    y,
                    rc
                );
                // SAFETY: only numbers are passed; it just waits.
                unsafe { fr_vd_wait_quiet(300, 2000) };
            }
        }
    }
}

/// Make sure the display runs the slot's target mode. Returns a log word.
fn apply_target(id: u32, c: &SlotConfig) -> &'static str {
    let (pw, ph) = c.px();
    for _ in 0..30 {
        // SAFETY: only numbers are passed.
        match unsafe { fr_vd_apply_mode(id, c.w, c.h, pw, ph, c.refresh) } {
            1 => {
                // Crisp #284: WindowServer may replace a mode that already held
                // once during registration; confirm it survives a quiet period.
                // SAFETY: only numbers are passed; it just waits.
                unsafe { fr_vd_wait_quiet(300, 1500) };
                if let Some((w, h, ..)) = current_mode(id) {
                    if w == c.w && h == c.h {
                        return "ok";
                    }
                }
            }
            0 => return "not-declared",
            -2 => {} // modes not visible to this process yet
            _ => return "config-failed",
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    "timeout"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_modes() {
        let mut c = SlotConfig::new(1, 1920, 1080, true);
        let (m, mw, mh) = modes_for(&c);
        assert_eq!((mw, mh), (3840, 2160));
        assert_eq!(m, vec![3840, 2160, 60, 1920, 1080, 60]);
        c.refresh = 30;
        let (m, ..) = modes_for(&c);
        assert_eq!(m.len() / 3, 4);
        c.hidpi = false;
        let (m, mw, _) = modes_for(&c);
        assert_eq!(mw, 1920);
        assert_eq!(m.len() / 3, 2);
    }

    fn disp(vendor: u32, builtin: bool, px_w: u32) -> FrDisp {
        FrDisp {
            id: 1,
            vendor,
            active: 1,
            builtin: builtin as i32,
            px_w,
            ..Default::default()
        }
    }

    #[test]
    fn headless_rules() {
        assert!(headless_of(&[]));
        assert!(headless_of(&[disp(0, false, 1920)])); // vendor 0 stub
        assert!(headless_of(&[disp(0x756e6b6e, false, 1920)])); // 'unkn' placeholder
        assert!(headless_of(&[disp(0x4cab, false, 1024)])); // tiny fallback
        assert!(headless_of(&[disp(VENDOR, false, 3840)])); // only ours
        assert!(!headless_of(&[disp(0x4cab, false, 5120)])); // a real monitor
        assert!(!headless_of(&[disp(0x610, true, 1024)])); // a built-in panel
        let mut asleep = disp(0x610, true, 2940);
        asleep.active = 0;
        assert!(!headless_of(&[asleep])); // screen asleep, lid open
    }
}
