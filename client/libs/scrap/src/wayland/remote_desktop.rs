//! QRDesk (doc 36 A.12 item 1): RemoteDesktop input for either kind of session. The functions
//! have the names and arguments of the portal's `OrgFreedesktopPortalRemoteDesktop` methods,
//! so a caller swaps its import and keeps its calls; a Mutter session (see `super::mutter`) is
//! recognised by its object path and gets the matching `org.gnome.Mutter.RemoteDesktop.Session`
//! call, anything else goes to the portal unchanged.
//!
//! 两种会话共用的输入函数，名称和参数与 portal 的方法相同。按会话的对象路径区分：Mutter 的
//! 会话调用 Mutter 的接口，其余原样交给 portal。

use super::mutter;
use super::remote_desktop_portal::OrgFreedesktopPortalRemoteDesktop as Portal;
use dbus::{
    arg::PropMap,
    blocking::{Proxy, SyncConnection},
    Path,
};

type P<'a, 'b> = &'a Proxy<'b, &'b SyncConnection>;

/// Mutter's axis numbers for NotifyPointerAxisDiscrete.
const AXIS_VERTICAL: u32 = 0;
const AXIS_HORIZONTAL: u32 = 1;
/// One wheel event never turns into more than this many notches.
const MAX_STEPS: f64 = 10.0;

pub fn notify_keyboard_keycode(
    p: P,
    session: &Path,
    options: PropMap,
    keycode: i32,
    state: u32,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        return mutter::call(
            p.connection,
            session,
            "NotifyKeyboardKeycode",
            (keycode as u32, state != 0),
        );
    }
    Portal::notify_keyboard_keycode(p, session, options, keycode, state)
}

pub fn notify_keyboard_keysym(
    p: P,
    session: &Path,
    options: PropMap,
    keysym: i32,
    state: u32,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        return mutter::call(
            p.connection,
            session,
            "NotifyKeyboardKeysym",
            (keysym as u32, state != 0),
        );
    }
    Portal::notify_keyboard_keysym(p, session, options, keysym, state)
}

pub fn notify_pointer_motion_absolute(
    p: P,
    session: &Path,
    options: PropMap,
    stream: u32,
    x: f64,
    y: f64,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        let Some(stream_path) = mutter::stream_path(stream) else {
            return Err(dbus::Error::new_failed("no Mutter stream for this node"));
        };
        // stream pixels -> the monitor's logical space (see mutter::STREAM_SCALES)
        let scale = mutter::stream_scale(stream);
        return mutter::call(
            p.connection,
            session,
            "NotifyPointerMotionAbsolute",
            (stream_path, x / scale, y / scale),
        );
    }
    Portal::notify_pointer_motion_absolute(p, session, options, stream, x, y)
}

pub fn notify_pointer_motion(
    p: P,
    session: &Path,
    options: PropMap,
    dx: f64,
    dy: f64,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        return mutter::call(
            p.connection,
            session,
            "NotifyPointerMotionRelative",
            (dx, dy),
        );
    }
    Portal::notify_pointer_motion(p, session, options, dx, dy)
}

pub fn notify_pointer_button(
    p: P,
    session: &Path,
    options: PropMap,
    button: i32,
    state: u32,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        return mutter::call(
            p.connection,
            session,
            "NotifyPointerButton",
            (button, state != 0),
        );
    }
    Portal::notify_pointer_button(p, session, options, button, state)
}

/// The server passes wheel notches here (one per wheel step), so a Mutter session gets them
/// as discrete steps, with the portal's sign convention (positive: down / right).
pub fn notify_pointer_axis(
    p: P,
    session: &Path,
    options: PropMap,
    dx: f64,
    dy: f64,
) -> Result<(), dbus::Error> {
    if mutter::is_mutter_session(session) {
        for (axis, v) in [(AXIS_VERTICAL, dy), (AXIS_HORIZONTAL, dx)] {
            let steps = v.clamp(-MAX_STEPS, MAX_STEPS).round() as i32;
            if steps != 0 {
                mutter::call(
                    p.connection,
                    session,
                    "NotifyPointerAxisDiscrete",
                    (axis, steps),
                )?;
            }
        }
        return Ok(());
    }
    Portal::notify_pointer_axis(p, session, options, dx, dy)
}
