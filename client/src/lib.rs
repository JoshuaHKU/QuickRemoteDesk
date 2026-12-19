mod keyboard;
/// cbindgen:ignore
pub mod platform;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use platform::{
    clip_cursor, get_cursor, get_cursor_data, get_cursor_pos, get_focused_display, set_cursor_pos,
    start_os_service,
};
#[cfg(not(any(target_os = "ios")))]
/// cbindgen:ignore
mod server;
#[cfg(not(any(target_os = "ios")))]
pub use self::server::*;
mod client;
// legacy 1.9: private-address candidates.
mod lan;
mod qrd_candidates;
mod qrd_repunch;
pub mod qrd_handover;
pub mod qrd_broker;
pub mod qrd_diag;
pub mod qrd_mcp;
pub mod qrd_pathfinder;
// b29: interface list without blocking on Windows gateway ARP.
pub mod qrd_ifaces;
mod qrd_relay;
// b45: relay round trips for the server's relay choice.
#[cfg(not(target_os = "ios"))]
mod qrd_relay_probe;
pub mod qrd_ttff;
// S6b: primary / backup ID servers (doc 17 §3.3).
pub mod qrd_id_servers;
// Doc 30 (b50): LAN mode and the encrypted LAN channel.
pub mod qrd_lan;
// Doc 54: unlock a FileVault Mac waiting at its pre-boot screen.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_fv_unlock;
#[cfg(not(any(target_os = "ios")))]
mod rendezvous_mediator;
#[cfg(not(any(target_os = "ios")))]
pub use self::rendezvous_mediator::*;
/// cbindgen:ignore
pub mod common;
#[cfg(not(any(target_os = "ios")))]
pub mod ipc;
// QRDesk ships only the Flutter UI; the upstream Sciter UI was removed.
#[cfg(not(any(target_os = "android", target_os = "ios", feature = "flutter")))]
compile_error!("desktop builds require the `flutter` feature (the Sciter UI was removed)");
mod version;
pub use version::*;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
mod bridge_generated;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter_ffi;
use common::*;
mod auth_2fa;
#[cfg(not(target_os = "ios"))]
mod clipboard;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod core_main;
mod custom_server;
mod lang;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod port_forward;

#[cfg(all(feature = "flutter", feature = "plugin_framework"))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod plugin;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tray;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod whiteboard;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod updater;

mod ui_cm_interface;
mod ui_interface;
mod ui_session_interface;

mod hbbs_http;

/// 被控端提示窗（CM）的纯逻辑。
pub mod qrd_cm;

/// The host's connection window inside the tray menu (doc 45).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_cm_tray;

/// "Test connection" for the first-run wizard and Network settings.
pub mod qrd_server_test;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod clipboard_file;

pub mod privacy_mode;

#[cfg(windows)]
pub mod virtual_display_manager;

// QRDesk: macOS virtual displays.
/// 进入密码（桌面主窗口的本地密码）。
pub mod qrd_app_lock;
pub mod qrd_logout;
#[cfg(target_os = "macos")]
pub mod qrd_restart;
#[cfg(target_os = "linux")]
pub mod qrd_reboot_linux;
#[cfg(target_os = "linux")]
pub mod qrd_gdm_greeter;
/// legacy 1.7.0: updates from the self-hosted server.
pub mod qrd_update;
#[cfg(target_os = "macos")]
pub mod vdisplay;
#[cfg(target_os = "macos")]
pub mod vdisplay_cli;

mod kcp_stream;
