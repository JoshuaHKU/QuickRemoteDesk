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
/// Which boot of the computer this is (doc 70 §2.3).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_boot;
pub mod qrd_broker;
mod qrd_candidates;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_clip_read;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_copy_first;
pub mod qrd_diag;
pub mod qrd_handover;
mod qrd_heard;
mod qrd_held;
pub mod qrd_mcp;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_paste;
#[cfg(target_os = "linux")]
mod qrd_x11_clipboard;
#[cfg(all(test, target_os = "linux"))]
mod qrd_x11_stall_tests;
// Doc 60: UDP behaviour of our NAT, and ports opened on the router.
mod qrd_nat;
mod qrd_path_stat;
pub mod qrd_pathfinder;
// Doc 70 §5: no picture for a window that nobody sees.
#[cfg(feature = "flutter")]
pub mod qrd_pause;
mod qrd_port_map;
mod qrd_repunch;
// Doc 99: when sound is recorded or played again after it stopped.
mod qrd_sound;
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
// Doc 72 §1: proof of the device's key when it registers.
#[cfg(not(any(target_os = "ios")))]
mod qrd_reg_client;
#[cfg(not(any(target_os = "ios")))]
mod qrd_reg_state;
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
/// Entry point of the root `service` launcher (doc 74 A1).
#[cfg(target_os = "macos")]
mod qrd_service_entry;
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
mod qrd_kept;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_rdp;
#[cfg(test)]
mod qrd_test_accept;
mod qrd_tunnel_beats;
mod qrd_tunnel_pump;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod qrd_tunnel_state;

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

/// Plain logic of the host's connection window (CM).
///
/// 被控端提示窗（CM）的纯逻辑。
pub mod qrd_cm;

/// The connection window apart from the connection manager (doc 58).
#[cfg(all(
    feature = "flutter",
    not(any(target_os = "android", target_os = "ios"))
))]
pub mod qrd_cm_split;
/// The host's connection window inside the tray menu (doc 45).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_cm_tray;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_tray_icon;

/// "Test connection" for the first-run wizard and Network settings.
pub mod qrd_server_test;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_web_files;
pub mod qrd_web_host;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod clipboard_file;

pub mod privacy_mode;

#[cfg(windows)]
pub mod virtual_display_manager;

// QRDesk: macOS virtual displays.
/// App entry password (a local password for the desktop main window).
///
/// 进入密码（桌面主窗口的本地密码）。
pub mod qrd_app_lock;
/// The diagnostic package (doc 72 §4) and what is taken out of its texts.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_diag_pack;
#[cfg(target_os = "linux")]
pub mod qrd_gdm_greeter;
/// Why the host process ended (doc 74 A6).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_host_exits;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_ipc_wait;
pub mod qrd_logout;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_option_keys;
/// Restart and shutdown without a session (doc 72 §7).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_power;
#[cfg(target_os = "linux")]
pub mod qrd_reboot_linux;
#[cfg(target_os = "macos")]
pub mod qrd_restart;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_scrub;
/// `--status` and the exit codes of the command line (doc 72 §5).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_status;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_stay_awake;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod qrd_stop_service;
/// legacy 1.7.0: updates from the self-hosted server.
pub mod qrd_update;
/// The steps of a Windows update and their time limits.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[cfg_attr(not(windows), allow(dead_code))]
pub mod qrd_update_job;
#[cfg(target_os = "macos")]
pub mod vdisplay;
#[cfg(target_os = "macos")]
pub mod vdisplay_cli;

mod kcp_stream;
