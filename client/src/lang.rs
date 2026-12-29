use hbb_common::regex::Regex;
use std::ops::Deref;

mod ar;
mod be;
mod bg;
mod ca;
mod cn;
mod cs;
mod da;
mod de;
mod el;
mod en;
mod eo;
mod es;
mod et;
mod eu;
mod fa;
mod fi;
mod fr;
mod ge;
mod gu;
mod he;
mod hi;
mod hr;
mod hu;
mod id;
mod it;
mod ja;
mod ko;
mod kz;
mod lt;
mod lv;
mod ml;
mod nb;
mod nl;
mod pl;
mod ptbr;
mod ro;
mod ru;
mod sc;
mod sk;
mod sl;
mod sq;
mod sr;
mod sv;
mod ta;
mod th;
mod tr;
mod tw;
mod uk;
mod vi;

pub const LANGS: &[(&str, &str)] = &[
    ("en", "English"),
    ("it", "Italiano"),
    ("fr", "Français"),
    ("de", "Deutsch"),
    ("nl", "Nederlands"),
    ("nb", "Norsk bokmål"),
    ("zh-cn", "简体中文"),
    ("zh-tw", "繁體中文"),
    ("pt", "Português"),
    ("es", "Español"),
    ("et", "Eesti keel"),
    ("eu", "Euskara"),
    ("hu", "Magyar"),
    ("bg", "Български"),
    ("be", "Беларуская"),
    ("ru", "Русский"),
    ("sk", "Slovenčina"),
    ("id", "Indonesia"),
    ("cs", "Čeština"),
    ("da", "Dansk"),
    ("eo", "Esperanto"),
    ("tr", "Türkçe"),
    ("vi", "Tiếng Việt"),
    ("pl", "Polski"),
    ("ja", "日本語"),
    ("ko", "한국어"),
    ("kz", "Қазақ"),
    ("uk", "Українська"),
    ("fa", "فارسی"),
    ("ca", "Català"),
    ("el", "Ελληνικά"),
    ("sv", "Svenska"),
    ("sq", "Shqip"),
    ("sr", "Srpski"),
    ("th", "ภาษาไทย"),
    ("sl", "Slovenščina"),
    ("ro", "Română"),
    ("lt", "Lietuvių"),
    ("lv", "Latviešu"),
    ("ar", "العربية"),
    ("he", "עברית"),
    ("hr", "Hrvatski"),
    ("sc", "Sardu"),
    ("ta", "தமிழ்"),
    ("ge", "ქართული"),
    ("fi", "Suomi"),
    ("ml", "മലയാളം"),
    ("hi", "हिंदी"),
    ("gu", "ગુજરાતી"),
];

pub(crate) fn cjk_ui_unavailable() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        feature = "flutter"
    ))
}

pub(crate) fn is_cjk_lang(lang_or_locale: &str) -> bool {
    let lang = lang_or_locale
        .split(|c| c == '-' || c == '_')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    matches!(lang.as_str(), "zh" | "ja" | "ko")
}

fn resolve_lang(saved_lang: &str, locale: &str, cjk_fallback: bool) -> String {
    let locale = locale.to_lowercase();
    let mut lang = saved_lang.to_lowercase();
    if cjk_fallback && is_cjk_lang(&lang) {
        return "en".to_owned();
    }
    if lang.is_empty() {
        // zh_CN on Linux, zh-Hans-CN on mac, zh_CN_#Hans on Android
        if locale.starts_with("zh") {
            lang = (if locale.contains("tw") {
                "zh-tw"
            } else {
                "zh-cn"
            })
            .to_owned();
        }
    }
    if lang.is_empty() {
        lang = locale
            .split("-")
            .next()
            .map(|x| x.split("_").next().unwrap_or_default())
            .unwrap_or_default()
            .to_owned();
    }
    if cjk_fallback && is_cjk_lang(&lang) {
        "en".to_owned()
    } else {
        lang
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn translate(name: String) -> String {
    let locale = sys_locale::get_locale().unwrap_or_default();
    translate_locale(name, &locale)
}

/// Mobile has no sys-locale here: the `lang` option decides, else the default.
#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn translate(name: String) -> String {
    translate_locale(name, "")
}

pub fn translate_locale(name: String, locale: &str) -> String {
    let lang = resolve_lang(
        &hbb_common::config::LocalConfig::get_option("lang"),
        locale,
        cjk_ui_unavailable(),
    );
    let m = match lang.as_str() {
        "fr" => fr::T.deref(),
        "zh-cn" => cn::T.deref(),
        "it" => it::T.deref(),
        "zh-tw" => tw::T.deref(),
        "de" => de::T.deref(),
        "nb" => nb::T.deref(),
        "nl" => nl::T.deref(),
        "es" => es::T.deref(),
        "et" => et::T.deref(),
        "eu" => eu::T.deref(),
        "hu" => hu::T.deref(),
        "ru" => ru::T.deref(),
        "eo" => eo::T.deref(),
        "id" => id::T.deref(),
        "br" => ptbr::T.deref(),
        "pt" => ptbr::T.deref(),
        "tr" => tr::T.deref(),
        "cs" => cs::T.deref(),
        "da" => da::T.deref(),
        "sk" => sk::T.deref(),
        "vi" => vi::T.deref(),
        "pl" => pl::T.deref(),
        "ja" => ja::T.deref(),
        "ko" => ko::T.deref(),
        "kz" => kz::T.deref(),
        "uk" => uk::T.deref(),
        "fa" => fa::T.deref(),
        "fi" => fi::T.deref(),
        "ca" => ca::T.deref(),
        "el" => el::T.deref(),
        "sv" => sv::T.deref(),
        "sq" => sq::T.deref(),
        "sr" => sr::T.deref(),
        "th" => th::T.deref(),
        "sl" => sl::T.deref(),
        "ro" => ro::T.deref(),
        "lt" => lt::T.deref(),
        "lv" => lv::T.deref(),
        "ar" => ar::T.deref(),
        "bg" => bg::T.deref(),
        "be" => be::T.deref(),
        "he" => he::T.deref(),
        "hr" => hr::T.deref(),
        "sc" => sc::T.deref(),
        "ta" => ta::T.deref(),
        "ge" => ge::T.deref(),
        "ml" => ml::T.deref(),
        "hi" => hi::T.deref(),
        "gu" => gu::T.deref(),
        _ => en::T.deref(),
    };
    let (name, placeholder_value) = extract_placeholder(&name);
    let replace = |s: &&str| {
        let mut s = s.to_string();
        if let Some(value) = placeholder_value.as_ref() {
            s = s.replace("{}", &value);
        }
        // Translations say "RustDesk"; show the product name instead.
        if s.contains("RustDesk")
            && !name.starts_with("upgrade_rustdesk_server_pro")
            && name != "powered_by_me"
            && name != "qrd_about_license"
        {
            s = s.replace("RustDesk", &crate::get_app_name());
        }
        s
    };
    if let Some(v) = m.get(&name as &str) {
        if !v.is_empty() {
            return replace(v);
        }
    }
    if lang != "en" {
        if let Some(v) = en::T.get(&name as &str) {
            if !v.is_empty() {
                return replace(v);
            }
        }
    }
    replace(&name.as_str())
}

// Matching pattern is {}
// Write {value} in the UI and {} in the translation file
//
// Example:
// Write in the UI: translate("There are {24} hours in a day")
// Write in the translation file: ("There are {} hours in a day", "{} hours make up a day")
fn extract_placeholder(input: &str) -> (String, Option<String>) {
    if let Ok(re) = Regex::new(r#"\{(.*?)\}"#) {
        if let Some(captures) = re.captures(input) {
            if let Some(inner_match) = captures.get(1) {
                let name = re.replace(input, "{}").to_string();
                let value = inner_match.as_str().to_string();
                return (name, Some(value));
            }
        }
    }
    (input.to_string(), None)
}

mod test {
    #[test]
    fn test_extract_placeholders() {
        use super::extract_placeholder as f;

        assert_eq!(f(""), ("".to_string(), None));
        assert_eq!(
            f("{3} sessions"),
            ("{} sessions".to_string(), Some("3".to_string()))
        );
        assert_eq!(f(" } { "), (" } { ".to_string(), None));
        // Allow empty value
        assert_eq!(
            f("{} sessions"),
            ("{} sessions".to_string(), Some("".to_string()))
        );
        // Match only the first one
        assert_eq!(
            f("{2} times {4} makes {8}"),
            ("{} times {4} makes {8}".to_string(), Some("2".to_string()))
        );
    }

    #[test]
    fn test_resolve_lang_forces_english_for_saved_cjk_when_target_disables_cjk() {
        use super::resolve_lang as f;

        assert_eq!(f("zh-cn", "en-US", true), "en");
        assert_eq!(f("zh-tw", "en-US", true), "en");
        assert_eq!(f("ja", "en-US", true), "en");
        assert_eq!(f("ko", "en-US", true), "en");
    }

    #[test]
    fn test_resolve_lang_forces_english_for_cjk_locale_when_target_disables_cjk() {
        use super::resolve_lang as f;

        assert_eq!(f("", "zh_CN", true), "en");
        assert_eq!(f("", "ja-JP", true), "en");
        assert_eq!(f("", "ko_KR", true), "en");
    }

    #[test]
    fn test_resolve_lang_preserves_cjk_when_target_allows_cjk() {
        use super::resolve_lang as f;

        assert_eq!(f("zh-cn", "en-US", false), "zh-cn");
        assert_eq!(f("", "zh_TW", false), "zh-tw");
        assert_eq!(f("", "ja-JP", false), "ja");
    }
}

/// QRDesk: every string the fork adds must be translated in every
/// language (otherwise that language silently shows English).
#[cfg(test)]
mod fork_translation_tests {
    use super::*;
    use std::collections::HashMap;

    fn is_fork_key(k: &str) -> bool {
        k.starts_with("qrd_")
            || k.starts_with("mac_vd_")
            || k.starts_with("privacy_mode_impl_macos_")
    }

    fn all_languages() -> Vec<(&'static str, &'static HashMap<&'static str, &'static str>)> {
        vec![
            ("en", en::T.deref()),
            ("ar", ar::T.deref()),
            ("be", be::T.deref()),
            ("bg", bg::T.deref()),
            ("ca", ca::T.deref()),
            ("cn", cn::T.deref()),
            ("cs", cs::T.deref()),
            ("da", da::T.deref()),
            ("de", de::T.deref()),
            ("el", el::T.deref()),
            ("eo", eo::T.deref()),
            ("es", es::T.deref()),
            ("et", et::T.deref()),
            ("eu", eu::T.deref()),
            ("fa", fa::T.deref()),
            ("fi", fi::T.deref()),
            ("fr", fr::T.deref()),
            ("ge", ge::T.deref()),
            ("gu", gu::T.deref()),
            ("he", he::T.deref()),
            ("hi", hi::T.deref()),
            ("hr", hr::T.deref()),
            ("hu", hu::T.deref()),
            ("id", id::T.deref()),
            ("it", it::T.deref()),
            ("ja", ja::T.deref()),
            ("ko", ko::T.deref()),
            ("kz", kz::T.deref()),
            ("lt", lt::T.deref()),
            ("lv", lv::T.deref()),
            ("ml", ml::T.deref()),
            ("nb", nb::T.deref()),
            ("nl", nl::T.deref()),
            ("pl", pl::T.deref()),
            ("ptbr", ptbr::T.deref()),
            ("ro", ro::T.deref()),
            ("ru", ru::T.deref()),
            ("sc", sc::T.deref()),
            ("sk", sk::T.deref()),
            ("sl", sl::T.deref()),
            ("sq", sq::T.deref()),
            ("sr", sr::T.deref()),
            ("sv", sv::T.deref()),
            ("ta", ta::T.deref()),
            ("th", th::T.deref()),
            ("tr", tr::T.deref()),
            ("tw", tw::T.deref()),
            ("uk", uk::T.deref()),
            ("vi", vi::T.deref()),
        ]
    }

    /// Doc 29 T1/T3: "RustDesk" in a translation is shown as the product
    /// name; any other spelling ("rustdesk", "RUSTDESK") would reach the
    /// user as is. Only the three keys that keep the upstream name on
    /// purpose may carry it.
    #[test]
    fn direct_unreachable_carries_the_address() {
        // What the client returns (client::qrd_direct_unreachable) and the
        // Flutter dialog passes to translate() as one string.
        let text = "qrd_direct_ip_unreachable {192.0.2.81:21118}";
        for (locale, must) in [
            ("zh-CN", "允许 IP 直接访问"),
            ("en-US", "Enable direct IP access"),
        ] {
            let t = translate_locale(text.to_owned(), locale);
            assert!(t.contains("192.0.2.81:21118"), "{locale}: {t}");
            assert!(!t.contains("qrd_"), "{locale}: untranslated {t}");
            // Only meaningful when the test HOME has no "lang" option set.
            if hbb_common::config::LocalConfig::get_option("lang").is_empty() {
                assert!(t.contains(must), "{locale}: {t}");
            }
        }
    }

    /// Sentences a host sends as they are: a controller without the translation (an older one)
    /// shows the English, so the key itself must be readable.
    const HOST_SENTENCES: &[&str] = &[
        "Too many wrong attempts. Please try again in {} min.",
        crate::qrd_paste::SKIPPED,
        crate::qrd_paste::FAILED,
        crate::server::audio_service::NO_SOUND,
        crate::server::audio_service::NO_SOUND_OUTPUT,
        crate::server::NO_SCREEN_PERMISSION,
        crate::server::SCREEN_PAUSED,
        // From the server, see `qrd_server_sentences_are_the_servers`.
        crate::client::QRD_NO_ANSWER[0],
        crate::client::QRD_NO_ANSWER[1],
    ];

    /// The server's words are the keys. One letter of difference, and the window shows English and
    /// does not know the error either.
    ///
    /// 服务端的原文就是词条的键。差一个字，窗口就会显示英文，也认不出这个错误。
    #[test]
    fn qrd_server_sentences_are_the_servers() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |p: &str| std::fs::read_to_string(root.join(p)).expect(p);
        let server = read("../server/src/noanswer.rs");
        let window = read("flutter/lib/common/widgets/qrd_connect_failed.dart");
        let [silent, busy] = crate::client::QRD_NO_ANSWER;
        for (name, text) in [("SILENT", silent), ("BUSY", busy)] {
            assert!(server.contains(&format!("pub const {name}: &str = \"{text}\";")));
            assert!(window.contains(&format!("'{text}';")), "{text}");
        }
    }

    #[test]
    fn qrd_host_sentences_in_every_language() {
        for key in HOST_SENTENCES {
            for (lang, table) in all_languages() {
                if lang == "en" {
                    continue;
                }
                let text = table.get(key).copied().unwrap_or_default();
                assert!(!text.is_empty(), "{lang} lacks {key}");
                assert_eq!(text.contains("{}"), key.contains("{}"), "{lang}: {text}");
            }
        }
        // What `check_failure_with_scope` sends.
        let sent = "Too many wrong attempts. Please try again in {11} min.";
        let shown = translate_locale(sent.to_owned(), "zh-CN");
        assert!(shown.contains("11") && !shown.contains('{'), "{shown}");
        // An older controller: the same call with a key it does not have.
        let shown = translate_locale("No such key, wait {11} min.".to_owned(), "zh-CN");
        assert_eq!(shown, "No such key, wait 11 min.");
    }

    /// Doc 99 §2: names the icon and the arrow it may be behind.
    #[test]
    fn qrd_icon_hint_in_every_language() {
        for (lang, table) in all_languages() {
            let text = table.get("qrd_cm_icon_hint").copied().unwrap_or_default();
            assert!(text.contains("QRDesk") && text.contains('^'), "{lang}");
        }
    }

    #[test]
    fn no_upstream_name_reaches_the_user() {
        let mut leaks = Vec::new();
        for (code, m) in all_languages() {
            for (k, v) in m.iter() {
                if k.starts_with("upgrade_rustdesk_server_pro")
                    || *k == "powered_by_me"
                    || *k == "qrd_about_license"
                {
                    continue;
                }
                if v.replace("RustDesk", "")
                    .to_lowercase()
                    .contains("rustdesk")
                {
                    leaks.push(format!("{code}:{k}"));
                }
            }
        }
        assert!(
            leaks.is_empty(),
            "{} values show the upstream name: {:?}",
            leaks.len(),
            leaks
        );
    }

    /// Doc 29c batch 1: the keys the Rust side shows by name.
    #[test]
    fn qrd_29c_keys_translated() {
        for k in [
            crate::client::QrdInsecure::DirectIp.tip(),
            crate::client::QrdInsecure::Unverified.tip(),
            "qrd_no_server_key",
            "qrd_direct_ip_plaintext_subtitle",
        ] {
            let en = en::T.get(k).copied().unwrap_or_default();
            assert!(!en.is_empty(), "en lacks {k}");
            for (code, m) in [
                ("cn", cn::T.deref()),
                ("tw", tw::T.deref()),
                ("de", de::T.deref()),
            ] {
                let v = m.get(k).copied().unwrap_or_default();
                assert!(!v.is_empty() && v != en, "{code}:{k} not translated");
            }
        }
    }

    /// Doc 30 (b50): the keys the Rust side shows by name, with their
    /// placeholder kept in every language.
    #[test]
    fn qrd_lan_keys_translated() {
        for k in [
            "qrd_lan_fp_title {}",
            "qrd_lan_fp_new {}",
            "qrd_lan_key_changed {}",
            "qrd_lan_unreachable {}",
            "qrd_lan_offer_text {}",
        ] {
            let en = en::T.get(k).copied().unwrap_or_default();
            assert!(en.contains("{}"), "en lacks {k}");
            for (code, m) in [
                ("cn", cn::T.deref()),
                ("tw", tw::T.deref()),
                ("de", de::T.deref()),
            ] {
                let v = m.get(k).copied().unwrap_or_default();
                assert!(v.contains("{}") && v != en, "{code}:{k} not translated");
            }
            for (code, m) in all_languages() {
                let v = m.get(k).copied().unwrap_or_default();
                assert!(
                    v.is_empty() || v.contains("{}"),
                    "{code}:{k} lost its placeholder"
                );
            }
        }
        assert!(crate::client::QRD_LAN_KEY_CHANGED == "qrd_lan_key_changed");
        assert!(crate::client::QRD_LAN_UNREACHABLE == "qrd_lan_unreachable");
    }

    /// Doc 29d [04]: keys the Dart UI builds at run time (`'qrd_hint_path_$p'`
    /// and the like) cannot be found by client/release/check-dart-keys.py, so
    /// their value sets are listed here by hand. Each list mirrors a Dart (or
    /// Rust) source named in the comment; change both together.
    #[test]
    fn dynamic_key_families() {
        let families: &[(&str, &[&str])] = &[
            // qrd_last_path.dart qrdPathOf; qrd_quality.dart, my_devices_view.dart
            ("qrd_hint_path_", &["direct", "ipv6", "private", "relay"]),
            ("qrd_path_", &["direct", "ipv6", "private", "relay"]),
            // network_tab.dart
            ("qrd_path_prefer_", &["auto", "private", "relay"]),
            // qrd_power.dart (doc 72 §7), the codes of qrd_power::error and of its controller
            (
                "qrd_power_err_",
                &[
                    "off",
                    "two_factor",
                    "click_only",
                    "not_same_account",
                    "busy_session",
                    "busy_user",
                    "stale_boot",
                    "updating",
                    "in_progress",
                    "unsupported",
                    "system",
                    "too_late",
                    "too_old",
                    "key_changed",
                    "key_unverified",
                    "bad_answer",
                    "not_connected",
                ],
            ),
            // qrd_linux_setup.dart (doc 36 §5.3)
            ("qrd_lnx_capture_", &["mutter", "portal", "x11"]),
            // qrd_api.dart kQrdErrorCodes
            (
                "qrd_err_",
                &[
                    "not_logged_in",
                    "forbidden",
                    "offline",
                    "https_required",
                    "login_required",
                    "rate_limited",
                    "bad_url",
                    "bad_ip",
                    "server_error",
                    "unsupported",
                    "transport",
                    "qrd_api_unavailable",
                    "no_mac",
                    "no_proxy",
                    "already_online",
                    "not_found",
                    "up_to_date",
                    "too_old",
                    "unknown_version",
                    "disabled",
                    "stale_request",
                    "self_connect",
                    "insecure_api_server",
                ],
            ),
            // qrd_quality.dart, the diagnostics panel; why: qrd_pathfinder.rs
            (
                "qrd_diag_ev_",
                &["switched", "reverted", "suspended", "resumed", "stayed"],
            ),
            (
                "qrd_why_",
                &[
                    "better_kind",
                    "shorter_rtt",
                    "more_bandwidth",
                    "no_data",
                    "no_pongs",
                    "longer_rtt",
                    "more_loss",
                ],
            ),
            // qrd_features.dart: wake dialog, records, alert channels and flags
            (
                "qrd_wake_",
                &["queued", "sent", "online", "timeout", "failed"],
            ),
            ("qrd_records_", &["conn", "file", "alarm"]),
            ("qrd_ch_", &["wecom", "bark", "webhook"]),
            (
                "qrd_notify_",
                &[
                    "on_auth",
                    "on_alarm",
                    "on_close",
                    "on_file",
                    "skip_same_account",
                ],
            ),
            // qrd_update.rs / qrd_api.rs unavailable_reason ("no_pubkey" is not shown)
            (
                "qrd_update_unavailable_",
                &["no_server", "not_qrd", "disabled", "ipc_failed"],
            ),
            // qrd_server_test.rs Item names and reason codes
            (
                "qrd_test_item_",
                &["id", "relay", "relay_udp", "api", "relays"],
            ),
            (
                "qrd_test_",
                &[
                    "id_unreachable",
                    "key_mismatch",
                    "not_qrd",
                    "no_answer",
                    "relay_unreachable",
                    "udp_blocked",
                    "cert_key_mismatch",
                    "cert_name",
                    "cert_invalid",
                    "api_unreachable",
                    "clock_skew",
                    "no_host",
                    "bad_key",
                ],
            ),
            // qrd_mac_permissions.dart
            ("qrd_perm_", &["screen", "accessibility", "input"]),
            (
                "qrd_perm_",
                &["screen_desc", "accessibility_desc", "input_desc"],
            ),
        ];
        let mut missing = Vec::new();
        for (prefix, values) in families {
            for v in *values {
                let k = format!("{prefix}{v}");
                if en::T.get(k.as_str()).map(|s| s.is_empty()).unwrap_or(true) {
                    missing.push(k);
                }
            }
        }
        assert!(missing.is_empty(), "en.rs lacks {:?}", missing);
    }

    #[test]
    fn fork_keys_in_every_language() {
        let all: Vec<(&str, &HashMap<&str, &str>)> = all_languages()
            .into_iter()
            .filter(|(c, _)| *c != "en")
            .collect();
        let fork: Vec<&str> = en::T.keys().copied().filter(|k| is_fork_key(k)).collect();
        assert!(
            fork.len() > 150,
            "fork keys not found in en ({})",
            fork.len()
        );
        let mut missing = Vec::new();
        for (code, m) in &all {
            for k in &fork {
                if m.get(k).map(|v| v.trim().is_empty()).unwrap_or(true) {
                    missing.push(format!("{code}:{k}"));
                }
            }
            // And nothing the fork added only to one language.
            for k in m.keys().filter(|k| is_fork_key(k)) {
                assert!(en::T.contains_key(k), "{code} has {k}, which en.rs lacks");
            }
        }
        assert!(
            missing.is_empty(),
            "{} untranslated, e.g. {:?}",
            missing.len(),
            &missing[..missing.len().min(10)]
        );
    }
}
