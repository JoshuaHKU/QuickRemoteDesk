//! Which names `--option <name> <value>` takes. A misspelt one used to be stored and reported as
//! done, while nothing ever read it.

use hbb_common::config::keys;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Kind {
    /// Read from the options of this device.
    Device,
    /// Read only from the settings of the window, which each user has: what is stored here has no
    /// effect.
    Window,
    /// Belongs to one session, to a custom build or to an older version, or it is not certain where
    /// it is read: stored as before, with a note.
    Elsewhere,
    Unknown,
}

/// Read from the options of this device, beside `KEYS_SETTINGS`.
const DEVICE: &[&str] = &[
    "2fa",
    "allow-hide-cm",
    "allow-qrd-browser",
    "allow-qrd-browser-ask-password",
    "allow-qrd-browser-files",
    // Not stored with the others, see `qrd_power::switch`.
    "allow-qrd-power",
    "audio-input",
    "av1-test",
    "bot",
    "enable-drm-display-wake",
    "local-ip-addr",
    "mac-vd-allow-remote",
    "mac-vd-headless",
    "mac-vd-hidpi",
    "mac-vd-keep",
    "mac-virtual-displays",
    "privacy-mode-impl-key",
    "qrd-allow-agent",
    "qrd-blacklist-ids",
    "qrd-blacklist-ips",
    "qrd-broker",
    "qrd-candidate-kcp",
    "qrd-candidate-mss",
    "qrd-cm-split",
    "qrd-device-name",
    "qrd-downscale",
    "qrd-file-yield",
    "qrd-held-guard",
    "qrd-id-servers",
    "qrd-kcp-fec",
    "qrd-kcp-resend",
    "qrd-lan-listen",
    "qrd-lan-mode",
    "qrd-lan-port",
    "qrd-link-cap",
    "qrd-linux-hevc-vaapi",
    "qrd-paste-wait-ms",
    "qrd-path-migrate",
    "qrd-path-prefer",
    "qrd-port-map",
    "qrd-privacy-lock-on-end",
    "qrd-privacy-notice",
    "qrd-quality-headroom",
    "qrd-relay-kcp",
    "qrd-relay-kcp-fec",
    "qrd-relay-mss",
    "qrd-repunch",
    "qrd-stay-awake",
    "qrd-still",
    "qrd-udp-ports",
    "qrd-update-auto",
    "qrd-update-channel",
    "qrd-update-check",
    "qrd-video-ack",
    "qrd-video-inflight",
    "qrd-video-pace",
    "qrd-wake-proxy",
    "reg_recovery",
    "rendezvous-servers",
    "stop-service",
    "voice-call-input",
];

/// Read only from `LocalConfig`, beside `KEYS_LOCAL_SETTINGS`.
const WINDOW: &[&str] = &[
    "access_token",
    "enable-check-update",
    "headless-orphaned-session",
    "qrd-avoid-routed",
    "qrd-bind-pending",
    "qrd-bind-seq",
    "qrd-clipboard-relay",
    "qrd-cm-bar-pos",
    "qrd-copy-first",
    "qrd-degrade-hints",
    "qrd-devices-view",
    "qrd-fv-auto",
    "qrd-last-path",
    "qrd-mcp-enable",
    "qrd-no-server",
    "qrd-rdv-caps",
    "qrd-rdv-proof",
    "qrd-rdv-token",
    "qrd-server-p2p",
    "qrd-update-deferred",
    "qrd-update-failed",
    "qrd-update-rolled-back",
    "qrd-update-pending",
    "qrd-update-resume",
    "qrd-update-skip",
    "wayland-pipewire-display-offset",
    "wayland-restore-token",
];

/// Names for elsewhere, beside the lists of `config::keys`.
const ELSEWHERE: &[&str] = &[
    "allow-monitor-switch-main-toolbar",
    "allow-monitor-switch-min-toolbar",
    "allow-multi-edge-toolbar-dock",
    "allow-open-in-tabs",
    "allow-open-in-windows",
    "allow-printer-auto-print",
    "auto-login",
    "enable-show-terminal-extra-keys",
    "force-always-relay",
    "hide-toolbar",
    "input-source",
    "os-password",
    "os-username",
    "other-server-key",
    "printer-incomming-job-action",
    "printer-selected-name",
    "qrd-force-relay-by",
    "rdp_password",
    "rdp_port",
    "rdp_username",
    "remote-menubar-edge",
    "remote-menubar-frac",
    "remote_dir",
    "remote_show_hidden",
    "show-my-cursor",
    "show-terminal-extra-ctrl-keys",
    "showMobileActions",
    "strategy_timestamp",
    "trust-this-device",
    "user_info",
    "view-only",
    "virtual-display",
    "virtual-mouse-scale",
];

pub fn kind(key: &str) -> Kind {
    if keys::KEYS_SETTINGS.contains(&key)
        || DEVICE.contains(&key)
        // One for each server.
        || key.starts_with("qrd-known-key-")
    {
        Kind::Device
    } else if keys::KEYS_LOCAL_SETTINGS.contains(&key) || WINDOW.contains(&key) {
        Kind::Window
    } else if [
        keys::KEYS_DISPLAY_SETTINGS,
        keys::KEYS_BUILDIN_SETTINGS,
        ELSEWHERE,
    ]
    .iter()
    .any(|l| l.contains(&key))
        // As the predecessor of this program called its own.
        || key.starts_with("fast-")
    {
        Kind::Elsewhere
    } else {
        Kind::Unknown
    }
}

/// Whether `value` may be stored under `key`; says on the terminal what is wrong or doubtful. An
/// unknown name can still be cleared: older versions stored any.
///
/// 是否可以把 `value` 存到 `key`；有问题或拿不准时在终端说明。不认识的名称仍可清空，因为旧版本什么
/// 名称都会存。
pub fn may_write(key: &str, value: &str) -> bool {
    match kind(key) {
        Kind::Device => true,
        Kind::Elsewhere => {
            eprintln!(
                "Note: {key} is not known as an option of this device; it may have no effect."
            );
            true
        }
        // Never was of use, but may be there.
        Kind::Window if value.is_empty() => true,
        Kind::Window => {
            eprintln!(
                "{key} is a setting of the window, separate for each user; it cannot be set here. \
                 Nothing was changed."
            );
            false
        }
        Kind::Unknown if value.is_empty() => {
            eprintln!("Note: there is no option {key}; removing it.");
            true
        }
        Kind::Unknown => {
            eprintln!("There is no option {key}; nothing was changed. Check the spelling.");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::regex::Regex;
    use std::path::{Path, PathBuf};

    fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if e.file_name() != "lang" && e.file_name() != "target" {
                    sources(&p, out);
                }
            } else if p.extension().is_some_and(|x| x == "rs" || x == "dart") {
                out.push(p);
            }
        }
    }

    #[test]
    fn qrd_option_misspelt_is_refused() {
        assert_eq!(kind("qrd-update-atuo"), Kind::Unknown);
        assert!(!may_write("no-such-option", "Y"));
        assert!(!may_write("", "Y"));
        // What an older version stored can be removed.
        assert!(may_write("no-such-option", ""));
        // Read from elsewhere only: said, and not taken for done.
        for k in ["qrd-mcp-enable", "enable-udp-punch", "theme"] {
            assert_eq!(kind(k), Kind::Window);
            assert!(!may_write(k, "Y") && may_write(k, ""));
        }
        // Only noted.
        assert_eq!(kind("view_style"), Kind::Elsewhere);
        assert!(may_write("view_style", "original"));
    }

    /// All that `client/release/`, the design documents and the manuals use.
    #[test]
    fn qrd_option_names_in_scripts_and_manuals_are_taken() {
        for k in [
            "api-server",
            "custom-rendezvous-server",
            "direct-server",
            "key",
            "qrd-broker",
            "qrd-cm-split",
            "qrd-path-migrate",
            "qrd-port-map",
            "qrd-udp-ports",
            "qrd-update-auto",
            "qrd-update-channel",
            "relay-server",
        ] {
            assert_eq!(kind(k), Kind::Device, "{k}");
        }
        assert!(may_write("fast-relay-mss", "1200"));
    }

    /// Fails when an option is added to the program and not to the lists above.
    #[test]
    fn qrd_option_names_in_the_sources_are_known() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for d in [
            "src",
            "libs/hbb_common/src",
            "libs/scrap/src",
            "flutter/lib",
        ] {
            sources(&root.join(d), &mut files);
        }
        assert!(files.len() > 100);
        let named = [
            // const OPT_X: &str = "x"; const kOptionX = "x";
            r#"const (?:String )?(?:[A-Z_]*OPT(?:ION)?(?:_[A-Z0-9_]+)?|kOpt[A-Za-z0-9]*)(?:: &(?:'static )?str)?\s*=\s*["']([^"']+)["']"#,
            // get_option("x"), mainSetOption(key: "x"
            r#"\b(?:Config::[gs]et_option|ipc::[gs]et_option|get_option|set_option|get_bool_option|get_option_async|main[GS]et(?:Bool)?Option(?:Sync)?)\(\s*(?:key:\s*)?&?["']([^"']+)["']"#,
        ]
        .map(|p| Regex::new(p).unwrap());
        let mut unknown = std::collections::BTreeSet::new();
        let mut seen = 0;
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            let name = f.file_name().unwrap().to_string_lossy().into_owned();
            for r in &named {
                for c in r.captures_iter(&text) {
                    seen += 1;
                    // Single letters are from tests, the two others no options.
                    let other = c[1].len() < 2 || ["plugin_option", "refresh"].contains(&&c[1]);
                    if !other && kind(&c[1]) == Kind::Unknown {
                        unknown.insert(format!("{} ({name})", &c[1]));
                    }
                }
            }
        }
        assert!(seen > 200, "{seen}");
        assert!(unknown.is_empty(), "{unknown:#?}");
    }
}
