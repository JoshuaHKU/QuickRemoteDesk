//! Replaces what identifies people, devices and networks in a text that is going to be sent to
//! somebody else (doc 72 §4.3). Pure: no IO.
//!
//! The same value gets the same code within one package (`DEV-3fa91c`), and another one in the
//! next: the code is the start of an HMAC under a salt that is thrown away afterwards. Secrets get
//! no code at all. Two kinds of rules: values we know (this device, the device list, the
//! servers), and things with a form of their own (addresses, mail, tokens, paths).
//!
//! In doubt a rule takes too much rather than too little: the log becomes a little harder to
//! read, nothing gets out. What cannot be recognised is written in the package for the user: IDs
//! and names that are in no list and stand in no known context.
//!
//! A log is taken entry by entry: an open quote then hides no more than its own entry, the time in
//! front of an entry cannot be taken for an address, and the work can be stopped or shared out.
//!
//! While the rules run, what has been replaced stands as a marker of private-use characters that
//! no rule can match, so that a later rule never takes a code apart.
//!
//! 把将要发给别人的文字里能认出人、设备和网络的内容换掉（文档 72 §4.3）。纯函数，没有 IO。
//!
//! 同一个包里同一个值的代号相同（`DEV-3fa91c`），换一个包就不同：代号取自加盐 HMAC 的开头，盐用完
//! 就丢。机密不给代号。规则有两类：已知的值（本机、设备名单、服务器），以及有固定样子的内容（地址、
//! 邮箱、令牌、路径）。
//!
//! 拿不准时宁可多换：日志难读一点，但不会泄露。认不出的会在包里向用户写明：不在名单里、也没有可识别
//! 上下文的编号和名称。
//!
//! 日志按条目处理：没有闭合的引号最多影响它所在的那一条，条目开头的时间不会被当成地址，处理过程也可以
//! 中途停止或分给几个线程。
//!
//! 执行规则期间，已替换的内容用私有区字符做的标记占位，任何规则都匹配不到，后面的规则不会把代号拆开。

use aho_corasick::{AhoCorasick, MatchKind};
use hbb_common::{
    bail, base64,
    base64::Engine as _,
    regex::{Captures, Regex, RegexBuilder},
    serde_json::{self, Value as Json},
    sha2::{Digest, Sha256},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, Ordering},
};
use unicode_normalization::UnicodeNormalization;

pub const REMOVED: &str = "[removed]";
/// A line longer than this is taken out as a whole: a rule could be slow on it, and it is no log
/// text anyway.
const MAX_LINE: usize = 64 * 1024;
/// A text without the times of a log is taken in pieces of about this size.
const MAX_ENTRY: usize = 256 * 1024;
/// Known values of more characters are cut out of the list by the caller.
const MAX_VALUE: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Class {
    Dev,
    Host,
    Name,
}

impl Class {
    fn prefix(self) -> &'static str {
        match self {
            Class::Dev => "DEV",
            Class::Host => "HOST",
            Class::Name => "NAME",
        }
    }
}

/// What this device knows to be private, and the salt of the package. Goes to the process that
/// reads the service's logs, as a `Secret`; never logged.
///
/// 本机已知的私有内容，以及这个包的盐。会以 `Secret` 交给读取服务日志的进程；绝不写日志。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    pub salt: [u8; 16],
    pub items: Vec<(Class, String)>,
}

/// Names that are ordinary words in a log. Replaced only where a name is expected.
///
/// 在日志里就是普通用词的名称，只在应当出现名称的位置替换。
const COMMON: &[&str] = &[
    "account",
    "admin",
    "administrator",
    "android",
    "apple",
    "audio",
    "client",
    "computer",
    "config",
    "connection",
    "default",
    "desktop",
    "device",
    "display",
    "error",
    "false",
    "file",
    "guest",
    "home",
    "host",
    "info",
    "input",
    "ipad",
    "iphone",
    "laptop",
    "linux",
    "local",
    "localhost",
    "login",
    "macbook",
    "macos",
    "main",
    "monitor",
    "mouse",
    "network",
    "none",
    "null",
    "office",
    "owner",
    "peer",
    "phone",
    "qrdesk",
    "quickremotedesk",
    "relay",
    "remote",
    "root",
    "screen",
    "server",
    "service",
    "session",
    "started",
    "status",
    "stopped",
    "system",
    "test",
    "true",
    "ubuntu",
    "unknown",
    "update",
    "user",
    "video",
    "warn",
    "window",
    "windows",
    "work",
];

/// Names under a user's home that are ours or the system's, kept because they help.
const OUR_DIRS: &[&str] = &[
    "Library/Logs/",
    "Library/Preferences/com.quickremotedesk",
    "Library/LaunchAgents/com.quickremotedesk",
    ".config/qrdesk",
    ".local/share/logs/",
    "AppData/Roaming/QRDesk",
    "AppData/Local/qrdesk",
];

/// First parts of an absolute path that belong to the system. Any other path may name a person,
/// a customer or a project.
const SYSTEM_DIRS: &[&str] = &[
    "Applications",
    "Library",
    "System",
    "bin",
    "boot",
    "dev",
    "etc",
    "lib",
    "lib64",
    "proc",
    "run",
    "sbin",
    "snap",
    "sys",
    "usr",
    "var",
];
/// Places below them that are named after users or hold their files.
const USER_DIRS: &[&str] = &[
    "var/lib/AccountsService",
    "var/mail",
    "var/spool",
    "var/tmp",
    "var/www",
];
/// What we and the system make in the folder for temporary files.
const TEMPORARY: &[&str] = &["qrd", "quickremotedesk", ".x", ".ice", "pulse", "com.apple"];

/// Last parts of a name with dots that mean a file or code, not a domain.
const NOT_DOMAIN: &[&str] = &[
    "app",
    "bat",
    "c",
    "cc",
    "cfg",
    "conf",
    "cpp",
    "dart",
    "deb",
    "desktop",
    "dll",
    "dmg",
    "dylib",
    "exe",
    "framework",
    "h",
    "html",
    "ini",
    "ipc",
    "js",
    "json",
    "kext",
    "lock",
    "log",
    "m",
    "md",
    "mm",
    "msi",
    "pid",
    "plist",
    "png",
    "ps",
    "py",
    "rs",
    "scpt",
    "service",
    "sh",
    "so",
    "socket",
    "sock",
    "sqlite",
    "svg",
    "sys",
    "tar",
    "tmp",
    "toml",
    "txt",
    "wasm",
    "xml",
    "yaml",
    "yml",
    "zip",
];

/// Endings taken for a domain after a single dot; with two dots or more any word is enough.
const TLD: &[&str] = &[
    "app",
    "arpa",
    "biz",
    "cloud",
    "com",
    "corp",
    "dev",
    "edu",
    "example",
    "gov",
    "home",
    "info",
    "internal",
    "invalid",
    "lan",
    "live",
    "local",
    "localdomain",
    "mil",
    "mobi",
    "name",
    "net",
    "network",
    "online",
    "org",
    "pro",
    "shop",
    "site",
    "space",
    "store",
    "tech",
    "test",
    "top",
    "vip",
    "wang",
    "website",
    "work",
    "workgroup",
    "world",
    "xyz",
    "中国",
    "公司",
    "网络",
];

/// Program names written like domains.
const NOT_PRIVATE: &[&str] = &[
    "com.apple.",
    "com.quickremotedesk",
    "com.microsoft.",
    "org.freedesktop.",
    "org.gnome.",
    "org.kde.",
];

const DOCUMENTS: &str = "pdf|docx?|xlsx?|pptx?|pages|numbers|key|rtf|odt|ods|csv|txt|md|jpe?g|png|\
    gif|heic|webp|tiff?|bmp|svg|psd|ai|mov|mp4|m4v|avi|mkv|webm|mp3|m4a|wav|flac|zip|rar|7z|tar|gz|\
    tgz|iso|eml|msg|ics|vcf|sql|db|sqlite|bak|pem|p12|pfx|crt|cer|ppk|kdbx|ovpn";

/// What stands in one of our own log lines at the place marked `v`.
#[derive(Clone, Copy)]
enum Own {
    Gone,
    File,
    Name,
    Id,
}

/// Log lines of ours that print a name, a path or an ID without anything around it that would tell
/// what it is. The newer builds say less at the source; the logs of the last days may still be
/// from before. `qrd_scrub_what_our_own_lines_print` has a sample of each.
///
/// 我们自己的日志里，直接写出名称、路径或编号而旁边没有任何提示的句式。新版本在源头已经少写，但最近几天
/// 的日志可能还是旧版本写的。每一种在测试 `qrd_scrub_what_our_own_lines_print` 里都有样本。
const OWN_LINES: &[(Own, &[&str])] = &[
    (
        Own::Gone,
        &[
            // Whole lists of files, also as JSON inside a string.
            r"job set_files: (?P<v>(?s:.+))",
            r"(?:^|\] )meta: (?P<v>(?s:.+))",
            r"restore (?:read|write)_job: (?P<v>(?s:.+))",
            r"nothing to unlock; sessions: (?P<v>.+)",
            r#"banner (?P<v>".*") ->"#,
            r"read from child: (?P<v>(?s:.+))",
            r"received not empty line: (?P<v>.+), clear",
            r"onlines: (?P<v>\[.*\]), offlines",
            r"offlines: (?P<v>\[.*\]), failed",
            r"by policy, key=.*?, value=(?P<v>.+)",
            r"Invalid environment variable value: (?P<v>.+)",
            // The other side writes this. Ours are plain English.
            r"receive close reason: (?P<v>.*[^\x00-\x7F].*)",
            // What was typed.
            r"(?:press|release) Shift for (?P<v>'[^\n]+?')(?:$|\n|: )",
            r"Could not send (?P<v>[^\n]+)",
            r"Unknown key (?P<v>[^\n]+)",
        ],
    ),
    (
        Own::File,
        &[
            r"new send: (?P<v>.+), id: ",
            r"new (?:read|write) File: (?P<v>.+)",
            r"new write waiting job \d+, write to (?P<v>.+) from remote ",
            r"new write waiting job \d+, write to .+ from remote (?P<v>.+)",
            r"new read waiting job \d+, read (?P<v>.+) to remote ",
            r"new read waiting job \d+, read .+ to remote (?P<v>.+), \d+ files",
            r"cannot write to (?P<v>.+): ",
            r#"file "(?P<v>.+)" not written"#,
            r"[Ff]ailed to open file (?P<v>.+): ",
            r"Folder not created: (?P<v>.+): ",
            r"File (?P<v>.+) not found, cannot seek",
            r"file (?P<v>.+) is pasted to ",
            r" is pasted to (?P<v>.+)",
            r"get parent path of (?P<v>.+), no need",
            r"get new file name: (?P<v>.+)",
            r"recursive files for (?P<v>.+): ",
            r"upload success, file: (?P<v>.+)",
        ],
    ),
    (
        Own::Name,
        &[
            r#"for account (?:Some\()?"?(?P<v>.+?)"?\)?, session "#,
            r"unlock armed for (?P<v>.+), restarting",
            r"arming failed for (?P<v>.+?): ",
            r"starting --server as (?P<v>.+) \(uid",
            r"start --server with user (?P<v>.+)",
            r"run_as_system: \w+ -> (?P<v>[^,\n]+)",
            r#"output device: "?(?P<v>[^"\n]+)"#,
            r"Input device: (?P<v>.+)",
            r"switch to audio input device (?P<v>.+)",
            r"audio input is already set to (?P<v>.+)",
            r"pa monitor: (?P<v>.+)",
            r"Sending data to printer: (?P<v>.+)",
            r#"Printer name "(?P<v>.+)" not found"#,
        ],
    ),
    (
        // An ID of one's own choice looks like a word.
        Own::Id,
        &[
            r"tunnel to (?P<v>[\w-]+) is not encrypted",
            r"port forward to (?P<v>[\w-]+) over direct",
            r"direct IP connection to (?P<v>[\w-]+) is not encrypted",
            r"end-to-end encryption with (?P<v>[\w-]+) could not",
            r"qrd-insecure: \w+ connection to (?P<v>[\w-]+): ",
            r"hole punched for (?P<v>[\w-]+)",
            r"(?:log-out requested by|account as|after a login, from|by the broker, from|hand-over ticket from|same-account grant for|refused: id|not forwarding from|SwitchBack from|keyboard mode of) (?P<v>[\w-]+)",
            r"qrd_fv_unlock: (?P<v>[\w-]+)(?:: (?:answer|connection)| is )",
            r"qrd_lan: (?:new device|device) (?P<v>[\w-]+) ",
            r"\(ID (?P<v>[\w-]+)\) presented key",
            r"server's key for (?P<v>[\w-]+) ",
            r"(?:wake|wol|probe: registered) (?P<v>[\w-]+)(?:: |, )",
            r"(?:Generated id|keypair for id:) (?P<v>[\w-]+)",
            r"id updated from (?P<v>[\w-]+) to ",
            r"id updated from \S+ to (?P<v>[\w-]+)",
            r#"request from "?(?P<v>[\w-]+)"? ignored"#,
            r"peers[/\\]+(?P<v>[\w-]+)\.toml",
            r"Session (?P<v>[\w-]+) start, use texture",
            r"own id (?P<v>[\w-]+) \(type",
            r"peer config '(?P<v>[^'\n]+)'",
        ],
    ),
];

/// Words of which one must be in a text before a slow rule is worth trying.
const SECRET_WORDS: &[&str] = &[
    "pass",
    "pwd",
    "token",
    "secret",
    "salt",
    "key",
    "cookie",
    "authorization",
    "credential",
    "signature",
    "ticket",
    "nonce",
    "challenge",
    "fingerprint",
    "invite",
    "pk",
    "sk",
    "sig",
    "pin",
    "otp",
    "2fa",
];
const ID_WORDS: &[&str] = &[
    "id", "peer", "device", "from", "to", "with", "register", "remote", "control", "wake", "wol",
    "session", "as", "by", "for", "tunnel",
];
const LABEL_WORDS: &[&str] = &[
    "user", "login", "account", "name", "ssid", "fi", "alias", "serial",
];
const HOME_WORDS: &[&str] = &["users", "home", "documents and"];

struct Rules {
    /// Finds the words above; for each, which of the four lists it is from.
    words: AhoCorasick,
    word_lists: Vec<u8>,
    own: Vec<(Own, Regex)>,
    pem: Regex,
    pem_end: Regex,
    bearer: Regex,
    cli_secret: Regex,
    secret: Regex,
    byte_string: Regex,
    byte_array: Regex,
    byte_array_cut: Regex,
    hex_groups: Regex,
    hex_words: Regex,
    wrapped: Regex,
    url: Regex,
    mail: Regex,
    home: Regex,
    other_path: Regex,
    root_path: Regex,
    tilde: Regex,
    var_folders: Regex,
    uuid: Regex,
    mac: Regex,
    mac_dots: Regex,
    ip4: Regex,
    ip4_dashed: Regex,
    ip4_masked: Regex,
    ip6_masked: Regex,
    ip6: Regex,
    domain: Regex,
    digits: Regex,
    digits_spaced: Regex,
    id_context: Regex,
    id_quoted: Regex,
    id_word: Regex,
    token: Regex,
    token_cut: Regex,
    labelled_name: Regex,
    labelled_file: Regex,
    quoted_document: Regex,
    document: Regex,
    codes: Regex,
}

/// The value after `key=`: quoted (to the end of the entry if the quote never closes), in
/// brackets, or up to the next separator. `Some(` and the like may stand around it, also with
/// line ends, as `{:#?}` prints them.
const VALUE: &str = r#"(?P<wrap>(?:[A-Za-z_]\w*\(\s*)*)(?P<val>b?"(?:[^"\\]|\\.)*(?:"|$)|b?\\"[^\n]*?\\"|'[^'\n]*(?:'|$)|\[[^\]]{0,4096}(?:\]|$)|\{[^}\n]*(?:\}|$)|[^\s,;&)}\]]+)"#;

impl Rules {
    fn new() -> ResultType<Self> {
        let re = |s: &str| {
            // The word limits of ASCII are much faster, and between a letter with an accent and a
            // digit they see one more. Not where the pattern itself has other letters.
            let plain = s.is_ascii() && !s.contains(r"\p{L}");
            let s = if plain {
                s.replace(r"\b", r"(?-u:\b)")
            } else {
                s.to_owned()
            };
            RegexBuilder::new(&s)
                .multi_line(false)
                .size_limit(64 << 20)
                .build()
        };
        let secret_names = r"[\w-]*(?:passw(?:or)?d|passwort|passphrase|passcode|pwd|token|secret|salt|api_?key|private_?key|public_?key|pubkey|cookie|authorization|credential|signature|ticket|nonce|challenge|fingerprint|invite)[\w-]*|(?:[\w-]*[_-])?(?:key|pk|sk|sig|pin|otp|psk|totp|2fa)|密码|口令|令牌|密钥|验证码";
        let sep = r"\s*(?:=>|:=|[:=：])\s*";
        let lists = [SECRET_WORDS, ID_WORDS, LABEL_WORDS, HOME_WORDS];
        let words = lists
            .iter()
            .enumerate()
            .flat_map(|(i, l)| l.iter().map(move |w| (*w, 1u8 << i)));
        let mut own = Vec::new();
        for (kind, lines) in OWN_LINES {
            for line in *lines {
                own.push((*kind, re(line)?));
            }
        }
        Ok(Self {
            words: AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(words.clone().map(|w| w.0))?,
            word_lists: words.map(|w| w.1).collect(),
            own,
            // Without its end, up to the next line that starts like a log line.
            pem: re(
                r"(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\n(?P<next>\[?20\d\d-)|$)",
            )?,
            pem_end: re(r"(?:[A-Za-z0-9+/=]+\s+)*-----END [A-Z0-9 ]+-----")?,
            bearer: re(r"(?i)\b(bearer|basic|digest|negotiate)\s+[^\s,;]+")?,
            cli_secret: re(
                r#"(?i)((?:^|[\s"'\[,(])--?(?:password|passwd|token|key|secret|set-unlock-pin|salt)(?:\s+|=))\S+"#,
            )?,
            secret: re(&format!(
                r#"(?i)(?P<head>(?:^|[^\w-])(?P<key>{secret_names})(?:\\?["'])?{sep}){VALUE}"#
            ))?,
            byte_string: re(r#"b"(?:[^"\\\n]|\\.){8,}(?:"|$)|b"[^"\n]{8,}\n"#)?,
            byte_array: re(r"\[?\s*(?:\b\d{1,3}\s*,\s*){7,}(?:\d{1,3}\b)?\s*,?\s*\]?")?,
            byte_array_cut: re(r"\[\s*(?:\d{1,3}\s*,\s*){2,}(?:\d{1,3})?\s*(?:\.{2,}|…|\n|$)")?,
            hex_groups: re(r"(?i)\b(?:0x)?[0-9a-f]{2}(?:(?:[:\s-]|,\s*)(?:0x)?[0-9a-f]{2}\b){7,}")?,
            hex_words: re(r"(?i)\b[0-9a-f]{4}(?: [0-9a-f]{4}\b){3,}")?,
            // Base64 broken into lines: the last one may be too short to be recognised alone.
            wrapped: re(
                r"(?m)^[ \t]*(?:[A-Za-z0-9+/_-]{40,}[ \t]*\r?\n[ \t]*)+[A-Za-z0-9+/_-]+={0,2}[ \t]*$",
            )?,
            url: re(
                r#"(?i)\b(?P<scheme>[a-z][a-z0-9+.-]{1,15})://(?P<user>[^\s/@"'<>]*@)?(?P<host>\[[0-9a-f:.%]+\]|[^\s/:?#"'<>\\,;)\]}]+)?(?P<port>:\d{1,5})?(?P<rest>[/?#][^\s"'<>\\]*)?"#,
            )?,
            mail: re(r"(?i)[\p{L}\p{N}._%+-]+(?:@|%40)[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+")?,
            home: re(
                r#"(?i)(?:(?:/System/Volumes/Data)?/(?:Users|home)/|\b[a-z]:(?:\\+|/)(?:Users|Documents and Settings)(?:\\+|/))(?P<rest>[^"'`\r\n<>|,;:()\[\]{}]*)"#,
            )?,
            other_path: re(
                r#"(?i)(?P<root>/Volumes/|(?:/run)?/media/|/mnt/|/net/|\b[a-z]:(?:\\+|/)|\\\\+(?:\?\\+)?)(?P<rest>[^"'`\r\n<>|,;:()\[\]{}]+)"#,
            )?,
            root_path: re(
                r#"(?P<lead>^|[\s"'`(=\[,:]|file://)/(?P<first>[^/\s"'`<>|,;:()\[\]{}\\]+)/(?P<rest>[^"'`\r\n<>|,;:()\[\]{}]+)"#,
            )?,
            tilde: re(r#"(?P<lead>^|[^\w.~/])~/(?P<rest>[^"'`\r\n<>|,;:()\[\]{}]+)"#)?,
            var_folders: re(r"/var/folders/[^/\s]+/[^/\s]+")?,
            uuid: re(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")?,
            mac: re(r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b")?,
            mac_dots: re(r"(?i)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b")?,
            ip4: re(r"\d{1,3}(?:\.\d{1,3}){3}")?,
            // The time in the name of a log comes first, so that no part of it is taken.
            ip4_dashed: re(
                r"(?P<time>(?:19|20)\d\d-\d\d-\d\d[_T-]\d\d-\d\d(?:-\d\d)?\b)|\b\d{1,3}(?:[-_]\d{1,3}){3}\b",
            )?,
            ip4_masked: re(
                r"\b\d{1,3}(?:\.(?:\d{1,3}|x|\*)){2,3}\b|\b\d{1,3}(?:\.\d{1,3}){0,2}\.\*",
            )?,
            // `2001:db8:4a3::x`, as our own log writes it, and `2001:db8:4a3/48`.
            ip6_masked: re(
                r"(?i)\b[0-9a-f]{1,4}:(?:[0-9a-f]{0,4}:){1,7}(?:x+\b|\*|\.{2,}|…)(?:/\d{1,3}\b)?|\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){2,7}(?:::)?/\d{1,3}\b",
            )?,
            ip6: re(r"(?i)[0-9a-f]*:[0-9a-f:]*(?:(?:\.\d{1,3}){3})?(?:%[a-z0-9]+)?")?,
            domain: re(
                r"(?i)(?:[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,62})\.)+(?P<tld>xn--[a-z0-9-]+|\p{L}{2,24})\b(?P<port>:\d{2,5})?",
            )?,
            digits: re(r"\d+")?,
            digits_spaced: re(r"\b\d{1,3}(?:[ \u{a0}\u{202f}-]\d{3}){2,3}\b")?,
            id_context: re(
                r#"(?i)(?P<head>\b(?:[a-z]+_)?(?:id|ids|peers?|device|from|to|with|as|by|for|tunnel|register(?:ed)?|remote|controlled|controller|wake|wol|session)(?:\s+(?:id|device|peer))?["']?\s*(?:[:=/\\]|=>)?\s*["'(\[]?)(?P<id>\d{5,8})\b"#,
            )?,
            id_quoted: re(r#"(["'`])(\d{5,8})(["'`])"#)?,
            id_word: re(
                r#"(?i)(?P<head>\b(?:id|peer|peer_?id|my_?id|device_?id|target)["']?\s*[:=]\s*(?:Some\()?["']?)(?P<id>[a-z][\w-]{5,31})\b"#,
            )?,
            token: re(r"[A-Za-z0-9+/_-]{24,}={0,2}")?,
            token_cut: re(r"\b[A-Za-z0-9+/_-]{8,23}(?:\.{2,}|…)")?,
            labelled_name: re(&format!(
                r#"(?i)(?P<head>\b(?:user_?name|user|login|account|(?:my|peer|device|host|computer|machine|display|real|full|owner|nick)[_ -]?name|hostname|ssid|bssid|wi-?fi(?: (?:network|name))?|network name|alias|serial(?:[_ ]?(?:number|no))?|用户名|用户|账号|设备名|主机名|无线网络)["']?{sep}){VALUE}"#
            ))?,
            labelled_file: re(&format!(
                r#"(?i)(?P<head>\b(?:file_?name|file name|folder|title|文件名|文件)["']?{sep})(?P<wrap>(?:[A-Za-z_]\w*\(\s*)*)(?P<val>"(?:[^"\\]|\\.)*(?:"|$)|'[^'\n]*(?:'|$)|[^\n,;"')}}\]]+)"#
            ))?,
            quoted_document: re(&format!(
                r#"(?i)(?P<q>["'“‘`])(?P<name>[^"'“”‘’`\n/\\]+\.(?P<ext>{DOCUMENTS}))(?P<q2>["'”’`])"#
            ))?,
            document: re(&format!(
                r#"(?i)[^\s"'`/\\<>|:;,()\[\]{{}}=\u{{E000}}-\u{{F8FF}}]+\.(?P<ext>{DOCUMENTS})\b"#
            ))?,
            codes: re(
                r"\[removed\]|\b(?:DEV|HOST|NAME|MAIL|MAC|UUID|FILE|IP-lan|IP-wan|IP-cgn)-[0-9a-f]{6}",
            )?,
        })
    }
}

fn rules() -> ResultType<&'static Rules> {
    static RULES: std::sync::OnceLock<Option<Rules>> = std::sync::OnceLock::new();
    match RULES.get_or_init(|| Rules::new().ok()) {
        Some(r) => Ok(r),
        None => bail!("the rules cannot be built"),
    }
}

/// Which code a value has: the class and the value itself.
type Value = (Class, String);

pub struct Scrubber {
    rules: &'static Rules,
    salt: [u8; 16],
    /// Finds every written form of a known value, the longest first.
    literal: AhoCorasick,
    /// Lower case written form -> the value.
    forms: HashMap<String, Value>,
    /// Ordinary words, only where a name is expected.
    in_context: Option<Regex>,
    context_values: HashMap<String, Value>,
}

/// Which rules can apply to a text at all, from the characters and words in it.
///
/// 从文字里的字符和词看，哪些规则有可能用得上。
struct Look {
    /// Letters beyond ASCII have more forms than the words are searched for: try everything.
    all: bool,
    count: [u32; 128],
    words: u8,
}

impl Look {
    fn new(rules: &Rules, text: &str) -> Self {
        let mut count = [0; 128];
        for b in text.bytes().filter(u8::is_ascii) {
            count[b as usize] += 1;
        }
        let words = rules
            .words
            .find_overlapping_iter(text)
            .fold(0, |w, m| w | rules.word_lists[m.pattern().as_usize()]);
        Look {
            all: !text.chars().all(|c| c.is_ascii() || private_use(c)),
            count,
            words,
        }
    }

    /// At least `n` of these characters together.
    fn has(&self, chars: &str, n: u32) -> bool {
        self.all || chars.bytes().map(|b| self.count[b as usize]).sum::<u32>() >= n
    }

    fn digits(&self, n: u32) -> bool {
        self.has("0123456789", n)
    }

    fn word(&self, list: usize) -> bool {
        self.all || self.words & (1 << list) != 0
    }
}

/// `text` cut before each log entry. A text without entries is cut at the ends of lines.
fn entries(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let b = line.as_bytes();
        let head = b.len() > 6
            && b.starts_with(b"[20")
            && b[3].is_ascii_digit()
            && b[4].is_ascii_digit()
            && b[5] == b'-';
        if at > start && (head || at - start > MAX_ENTRY) {
            out.push(&text[start..at]);
            start = at;
        }
        at += line.len();
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// The length of `[2026-12-23 10:11:12.123456 +08:00] `, which holds nothing but the time.
fn time_len(entry: &str) -> usize {
    let mut digits = 0;
    for (i, b) in entry.bytes().enumerate().take(48) {
        // `d` for a digit; the fraction has any number of them.
        let want = b"[dddd-dd-dd dd:dd:dd".get(i);
        let ok = match want {
            Some(b'd') => b.is_ascii_digit(),
            Some(w) => b == *w,
            None if b == b']' => return if digits <= 13 { i + 1 } else { 0 },
            None => {
                digits += b.is_ascii_digit() as usize;
                b.is_ascii_digit() || matches!(b, b'.' | b' ' | b'+' | b'-' | b':')
            }
        };
        if !ok {
            return 0;
        }
    }
    0
}

/// When a line of a log was written, `2026-12-23 10:11:12 +08:00`; None if it begins no entry.
pub fn entry_time(line: &str) -> Option<String> {
    let time = line.get(1..time_len(line).checked_sub(1)?)?;
    let (day, rest) = time.split_once(' ')?;
    let clock = rest.get(..8)?;
    let zone = rest.split_once(' ').map_or("", |z| z.1);
    Some(format!("{day} {clock} {zone}").trim_end().to_owned())
}

/// A text that was scrubbed and checked: what is left of it.
#[derive(Debug, Default, PartialEq)]
pub struct Checked {
    pub text: String,
    /// Entries that still tripped a rule and were taken out.
    pub left_out: usize,
}

/// One pass over one text: the replacements made so far, and which rules made them.
#[derive(Default)]
struct Pass {
    done: RefCell<Vec<String>>,
    hits: RefCell<BTreeMap<&'static str, usize>>,
}

const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';
const DIGIT0: u32 = 0xE010;

fn private_use(c: char) -> bool {
    ('\u{E000}'..='\u{F8FF}').contains(&c)
}

impl Pass {
    fn mark(&self, rule: &'static str, text: String) -> String {
        *self.hits.borrow_mut().entry(rule).or_default() += 1;
        self.keep(text)
    }

    /// Protects a text without counting it.
    fn keep(&self, text: String) -> String {
        let mut done = self.done.borrow_mut();
        let n = done.len().to_string();
        done.push(text);
        let digits = n
            .bytes()
            .filter_map(|b| char::from_u32(DIGIT0 + (b - b'0') as u32));
        std::iter::once(OPEN)
            .chain(digits)
            .chain(std::iter::once(CLOSE))
            .collect()
    }

    /// Puts the replacements in. One may hold the marker of an earlier one.
    fn expand(&self, text: &str) -> String {
        let done = self.done.borrow();
        let mut out = String::with_capacity(text.len());
        self.expand_into(text, &done, done.len(), &mut out);
        out
    }

    fn expand_into(&self, text: &str, done: &[String], below: usize, out: &mut String) {
        let mut rest = text;
        while let Some(at) = rest.find(OPEN) {
            out.push_str(&rest[..at]);
            rest = &rest[at + OPEN.len_utf8()..];
            let Some(end) = rest.find(CLOSE) else {
                return;
            };
            let n = rest[..end].chars().fold(0usize, |n, c| {
                n.saturating_mul(10)
                    .saturating_add((c as u32).wrapping_sub(DIGIT0) as usize)
            });
            rest = &rest[end + CLOSE.len_utf8()..];
            // Only earlier ones, so this ends.
            match done.get(n).filter(|_| n < below) {
                Some(t) => self.expand_into(t, done, n, out),
                None => out.push_str(REMOVED),
            }
        }
        out.push_str(rest);
    }
}

fn boundary(text: &str, start: usize, end: usize, inside: impl Fn(char) -> bool) -> bool {
    !text[..start].chars().next_back().is_some_and(&inside)
        && !text[end..].chars().next().is_some_and(&inside)
}

/// Whether a value has been replaced as a whole; a file keeps its extension.
fn replaced(value: &str) -> bool {
    value.starts_with(OPEN)
        && value.split_once(CLOSE).is_some_and(|(_, after)| {
            let ext = after.strip_prefix('.').unwrap_or_default();
            after.is_empty() || (1..=5).contains(&ext.len()) && ext.is_ascii()
        })
}

/// Whether a field of this name (in small letters) holds an ID.
fn is_id(name: &str) -> bool {
    matches!(name, "id" | "peer" | "remote_id" | "my_id")
        || name.ends_with("peer_id")
        || name.ends_with("device_id")
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `replace_all` that knows the whole text, and may leave a match alone. None: nothing changed.
fn each(
    re: &Regex,
    text: &str,
    f: &mut dyn FnMut(&Captures, &str) -> Option<String>,
) -> Option<String> {
    let mut out: Option<String> = None;
    let mut last = 0;
    for c in re.captures_iter(text) {
        let Some(m) = c.get(0) else { continue };
        if let Some(new) = f(&c, text) {
            let out = out.get_or_insert_with(|| String::with_capacity(text.len()));
            out.push_str(&text[last..m.start()]);
            out.push_str(&new);
            last = m.end();
        }
    }
    out.map(|out| out + &text[last..])
}

/// The text on its way through the rules.
struct Work(String);

impl Work {
    /// Applies one rule. `on` is false where it cannot find anything.
    fn step(&mut self, on: bool, re: &Regex, mut f: impl FnMut(&Captures, &str) -> Option<String>) {
        if on {
            if let Some(new) = each(re, &self.0, &mut f) {
                self.0 = new;
            }
        }
    }
}

fn span(c: &Captures) -> (usize, usize) {
    c.get(0).map_or((0, 0), |m| (m.start(), m.end()))
}

/// Small letters, every character at the same place as before.
fn fold(text: &str) -> String {
    text.chars()
        .map(|c| {
            let mut low = c.to_lowercase();
            match (low.next(), low.next()) {
                (Some(l), None) if l.len_utf8() == c.len_utf8() => l,
                _ => c,
            }
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 with a key shorter than one block.
fn hmac(key: &[u8; 16], text: &str) -> [u8; 32] {
    let pad = |x: u8| {
        let mut block = [x; 64];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(text.as_bytes())
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// How a known value may also be written: grouped digits, a host name made from a device name,
/// hexadecimal and base64.
///
/// 已知值的其他写法：分组的数字、由设备名生成的主机名、十六进制和 base64。
fn written_forms(value: &str) -> Vec<String> {
    let mut forms = vec![value.to_owned()];
    if value.bytes().all(|b| b.is_ascii_digit()) {
        for sep in [" ", "-", "\u{a0}"] {
            let mut groups: Vec<&str> = Vec::new();
            let mut end = value.len();
            while end > 0 {
                let start = end.saturating_sub(3);
                groups.insert(0, &value[start..end]);
                end = start;
            }
            forms.push(groups.join(sep));
        }
    } else if value.contains(' ') {
        for sep in ["-", "_", "+", ""] {
            forms.push(value.replace(' ', sep));
        }
        let bare: String = value.chars().filter(|c| !matches!(c, '\'' | '’')).collect();
        forms.push(bare.replace(' ', "-"));
    }
    if value.len() >= 4 {
        let nfd: String = value.nfd().collect();
        for v in [value.to_owned(), value.to_lowercase(), nfd] {
            forms.push(hex(v.as_bytes()));
            // Without the last character, which depends on what follows.
            for b64 in [
                base64::engine::general_purpose::STANDARD_NO_PAD.encode(&v),
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&v),
            ] {
                let whole = if v.len() % 3 == 0 {
                    b64.len()
                } else {
                    b64.len() - 1
                };
                forms.push(b64[..whole].to_owned());
            }
        }
    }
    forms
}

/// `%41`, `\x41`, `\u0041`, `\u{41}` as the characters they stand for, also when done twice.
/// None if there is nothing of the kind.
fn decoded(line: &str) -> Option<String> {
    let mut text = Cow::Borrowed(line);
    for _ in 0..3 {
        if !text.contains('%') && !text.contains('\\') {
            break;
        }
        match decode_once(&text) {
            Some(t) => text = Cow::Owned(t),
            None => break,
        }
    }
    match text {
        Cow::Owned(t) => Some(t.nfc().collect()),
        Cow::Borrowed(_) => None,
    }
}

fn decode_once(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let hex_at = |i: usize, n: usize| {
        let s = text.get(i..i + n)?;
        s.bytes()
            .all(|c| c.is_ascii_hexdigit())
            .then(|| u32::from_str_radix(s, 16).ok())?
    };
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    // `\u` pairs above the first plane.
    let mut high: Option<u32> = None;
    while i < b.len() {
        let (unit, len) = match (b[i], b.get(i + 1)) {
            (b'%', _) => match hex_at(i + 1, 2) {
                Some(v) => {
                    out.push(v as u8);
                    changed = true;
                    i += 3;
                    continue;
                }
                None => (None, 1),
            },
            (b'\\', Some(b'x')) => match hex_at(i + 2, 2) {
                Some(v) => {
                    out.push(v as u8);
                    changed = true;
                    i += 4;
                    continue;
                }
                None => (None, 1),
            },
            (b'\\', Some(b'u')) if b.get(i + 2) == Some(&b'{') => {
                let end = text[i..].find('}').filter(|n| (4..=9).contains(n));
                match end.and_then(|n| hex_at(i + 3, n - 3).map(|v| (v, n + 1))) {
                    Some((v, n)) => (Some(v), n),
                    None => (None, 1),
                }
            }
            (b'\\', Some(b'u')) => match hex_at(i + 2, 4) {
                Some(v) => (Some(v), 6),
                None => (None, 1),
            },
            (b'\\', Some(c @ (b'"' | b'\'' | b'/'))) => {
                out.push(*c);
                changed = true;
                i += 2;
                continue;
            }
            _ => (None, 1),
        };
        match unit {
            None => out.push(b[i]),
            Some(v) => {
                changed = true;
                let v = match (high.take(), v) {
                    (_, 0xD800..=0xDBFF) => {
                        high = Some(v);
                        i += len;
                        continue;
                    }
                    (Some(h), 0xDC00..=0xDFFF) => 0x10000 + ((h - 0xD800) << 10) + (v - 0xDC00),
                    _ => v,
                };
                let c = char::from_u32(v).unwrap_or('\u{FFFD}');
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        i += len;
    }
    // A line stays a line. The markers are left alone: they are not among the escapes.
    changed.then(|| {
        String::from_utf8_lossy(&out)
            .chars()
            .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
            .collect()
    })
}

/// Whether a run of 24 and more letters and digits looks like a key rather than like a name out
/// of the program (`authorize_service_scoped_ipc_connection`).
fn looks_random(t: &str) -> bool {
    let core = t.trim_end_matches('=');
    let (mut lower, mut upper, mut digit, mut sep, mut turns) = (0, 0, 0, 0, 0);
    let mut last = None;
    for c in core.chars() {
        let kind = match c {
            'a'..='z' => {
                lower += 1;
                0
            }
            'A'..='Z' => {
                upper += 1;
                1
            }
            '0'..='9' => {
                digit += 1;
                2
            }
            _ => {
                sep += 1;
                3
            }
        };
        turns += last.is_some_and(|l| l != kind) as usize;
        last = Some(kind);
    }
    if core.len() < t.len() {
        return true;
    }
    let all_hex = core.chars().all(|c| c.is_ascii_hexdigit());
    if all_hex && digit > 0 {
        return true;
    }
    if digit > 0 && lower > 0 && upper > 0 {
        return true;
    }
    if sep == 0 && digit >= 4 {
        return true;
    }
    // Letters only: words change between capitals and small letters now and then, keys all the
    // time.
    sep <= 2 && lower > 0 && upper > 0 && turns * 10 >= core.len() * 4
}

impl Scrubber {
    /// Fails rather than leave a value out.
    ///
    /// 宁可失败，也不漏掉任何一个已知值。
    pub fn new(known: &Known) -> ResultType<Self> {
        let mut forms: HashMap<String, Value> = HashMap::new();
        let mut context_values: HashMap<String, Value> = HashMap::new();
        let mut items = known.items.clone();
        // The class that says most wins when a value is listed twice.
        items.sort();
        for (class, value) in &items {
            let value: String = value
                .nfc()
                .filter(|c| !c.is_control() && !private_use(*c))
                .take(MAX_VALUE)
                .collect();
            let value = value.trim();
            let lower = value.to_lowercase();
            let chars = value.chars().count();
            // An address has its own rule, which also tells what kind it is.
            if chars < 2 || value.parse::<IpAddr>().is_ok() {
                continue;
            }
            let item = (*class, lower.clone());
            let digits = value.bytes().all(|b| b.is_ascii_digit());
            // Two or three Chinese characters are a whole name, and no word of a log in English.
            let han = value.chars().any(|c| matches!(c, '\u{2E80}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7AF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}'));
            let common = chars < 4 && !han || COMMON.contains(&lower.as_str());
            if common && !(digits && chars >= 4) {
                context_values.entry(lower).or_insert(item);
                continue;
            }
            for form in written_forms(value) {
                if form.chars().count() >= 4 || han && form == value {
                    forms.entry(fold(&form)).or_insert_with(|| item.clone());
                }
            }
        }
        let literal = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(forms.keys())?;
        let mut words: Vec<_> = context_values.keys().collect();
        words.sort_by_key(|w| std::cmp::Reverse(w.len()));
        let words = words
            .iter()
            .map(|w| hbb_common::regex::escape(w))
            .collect::<Vec<_>>()
            .join("|");
        let in_context = if words.is_empty() {
            None
        } else {
            Some(
                RegexBuilder::new(&format!(
                    r#"(?P<head>(?:\b(?:host|user|login|account|owner|device|computer|machine|peer|username|hostname)(?:[_ ]?name)?["']?\s*(?:[:=]\s*)?(?:Some\()?["']?)|@)(?P<v>{words})(?P<tail>\b|$)"#
                ))
                .case_insensitive(true)
                .size_limit(64 << 20)
                .build()?,
            )
        };
        Ok(Self {
            rules: rules()?,
            salt: known.salt,
            literal,
            forms,
            in_context,
            context_values,
        })
    }

    /// How many names are ordinary words and therefore only replaced in some places.
    pub fn context_only(&self) -> usize {
        self.context_values.len()
    }

    fn code(&self, prefix: &str, value: &str) -> String {
        let v: String = value.trim().to_lowercase().nfc().collect();
        format!(
            "{prefix}-{}",
            hex(&hmac(&self.salt, &format!("{prefix}\0{v}"))[..3])
        )
    }

    fn value_code(&self, v: &Value) -> String {
        self.code(v.0.prefix(), &v.1)
    }

    /// The code of a known or other device ID.
    pub fn device(&self, id: &str) -> String {
        self.code("DEV", id)
    }

    /// The text without what identifies anybody.
    ///
    /// 去掉可识别内容后的文字。
    pub fn scrub(&self, text: &str) -> String {
        let text = clean(text);
        entries(&text)
            .into_iter()
            .map(|e| self.entry(e).0)
            .collect()
    }

    /// One entry scrubbed, and whether anything in it was touched.
    fn entry(&self, entry: &str) -> (String, bool) {
        let (time, rest) = entry.split_at(time_len(entry));
        // The line end is not for the rules: an open quote would take it along.
        let (rest, end) = rest.split_at(rest.trim_end_matches(['\n', '\r']).len());
        let pass = Pass::default();
        let marked = self.run(&pass, &self.keep_codes(&pass, rest), false);
        if pass.done.borrow().is_empty() {
            return (entry.to_owned(), false);
        }
        (time.to_owned() + &pass.expand(&marked) + end, true)
    }

    /// Scrubs a text and checks the result, entry by entry. One that still trips a rule is taken
    /// out as a whole: its lines alone may not show any more that they belong to a secret. An
    /// entry in which no rule found anything has been checked by that.
    ///
    /// `go` is told now and then how many bytes were done since the last time, and stops the work
    /// by returning false; then the result is None. `threads`: how many may work at once.
    ///
    /// 逐条脱敏并复查。仍命中规则的条目整条去掉：拆成单行后可能看不出它属于机密。没有任何规则命中的
    /// 条目，等于已经查过。`go` 不时得知又处理了多少字节，返回 false 就停止，结果为 None。`threads`
    /// 是最多同时工作的线程数。
    pub fn scrub_checked(
        &self,
        text: &str,
        threads: usize,
        go: &(dyn Fn(usize) -> bool + Sync),
    ) -> Option<Checked> {
        let text = clean(text);
        let entries = entries(&text);
        let stopped = AtomicBool::new(false);
        let part = |entries: &[&str]| {
            let mut out = Checked::default();
            let mut bytes = 0;
            for (i, e) in entries.iter().enumerate() {
                bytes += e.len();
                if i % 64 == 0 || bytes > MAX_LINE {
                    if stopped.load(Ordering::Relaxed) || !go(std::mem::take(&mut bytes)) {
                        stopped.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                let (new, touched) = self.entry(e);
                if touched && self.leak(&new).is_some() {
                    out.left_out += 1;
                    out.text.push_str("[an entry was left out]\n");
                } else {
                    out.text.push_str(&new);
                }
            }
            go(bytes);
            out
        };
        let threads = threads.clamp(1, entries.len().max(1));
        // Entries of the same kind come in groups, so small parts share the work better.
        let size = (entries.len() / (threads * 8)).max(1);
        let parts: Vec<_> = entries.chunks(size).collect();
        let done: Vec<Checked> = if threads == 1 {
            parts.into_iter().map(part).collect()
        } else {
            let next = std::sync::atomic::AtomicUsize::new(0);
            let work = || {
                let mut done = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(p) = parts.get(i) else {
                        return done;
                    };
                    done.push((i, part(p)));
                }
            };
            let mut done: Vec<(usize, Checked)> = std::thread::scope(|s| {
                let all: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
                all.into_iter()
                    .flat_map(|t| t.join().ok())
                    .flatten()
                    .collect()
            });
            // A thread that died took its parts with it.
            if done.len() < parts.len() {
                return None;
            }
            done.sort_by_key(|d| d.0);
            done.into_iter().map(|d| d.1).collect()
        };
        if stopped.into_inner() {
            return None;
        }
        Some(done.into_iter().fold(Checked::default(), |mut all, c| {
            all.text.push_str(&c.text);
            all.left_out += c.left_out;
            all
        }))
    }

    /// The rule that still finds something in a text that has been scrubbed. Names that are only
    /// replaced in context do not count: they would always be found.
    ///
    /// 在已脱敏的文字里仍有命中的规则名。只按上下文处理的名称不算，否则永远通不过。
    pub fn leak(&self, scrubbed: &str) -> Option<&'static str> {
        let text = clean(scrubbed);
        entries(&text).into_iter().find_map(|entry| {
            let pass = Pass::default();
            self.run(
                &pass,
                &self.keep_codes(&pass, &entry[time_len(entry)..]),
                true,
            );
            let hits = pass.hits.borrow();
            hits.keys().next().copied()
        })
    }

    /// Values one by one, so that the result is as well formed as the input. The name of a field
    /// tells what is in it; numbers and switches stay, except for a number that can be an ID.
    /// What still trips a rule afterwards is removed, so there is nothing left to check.
    ///
    /// JSON 按字段逐个处理，结果和输入一样合法。字段名说明里面是什么；数字和开关保留，可能是编号的数字
    /// 除外。处理后仍命中规则的值直接去掉，因此不需要再查。
    pub fn scrub_json(&self, v: &Json) -> Json {
        self.field("", v)
    }

    fn field(&self, key: &str, v: &Json) -> Json {
        let low = key.to_lowercase();
        let safe = |s: String| match self.leak(&s) {
            None => s,
            Some(_) => REMOVED.to_owned(),
        };
        match v {
            Json::Array(a) => a.iter().map(|v| self.field(key, v)).collect(),
            Json::Object(o) => {
                let mut out = serde_json::Map::new();
                for (k, v) in o {
                    let mut new = safe(self.scrub(k));
                    while out.contains_key(&new) {
                        new.push('_');
                    }
                    out.insert(new, self.field(k, v));
                }
                Json::Object(out)
            }
            Json::Number(n) => {
                let digits = n.to_string();
                let whole = digits.bytes().all(|b| b.is_ascii_digit());
                // Times, durations, rates and sizes are as long as an ID.
                let measure = low == "at"
                    || [
                        "_at", "since", "secs", "_ms", "_us", "bps", "bytes", "_time",
                    ]
                    .iter()
                    .any(|e| low.ends_with(e));
                if whole && !measure && (matches!(digits.len(), 9 | 10) || is_id(&low)) {
                    Json::String(self.device(&digits))
                } else {
                    v.clone()
                }
            }
            Json::String(s) if !s.is_empty() => Json::String(if is_id(&low) {
                self.device(s)
            } else if self.rules.secret.is_match(&format!("{low}: x")) {
                REMOVED.to_owned()
            } else if self.rules.labelled_name.is_match(&format!("{low}: x")) {
                self.name_code(s)
            } else {
                safe(self.scrub(s))
            }),
            _ => v.clone(),
        }
    }

    fn name_code(&self, name: &str) -> String {
        let known = self
            .forms
            .get(&fold(name))
            .or(self.context_values.get(&name.to_lowercase()));
        match known {
            Some(v) => self.value_code(v),
            None => self.code("NAME", name),
        }
    }

    /// Codes that are there already are not taken for something else.
    fn keep_codes(&self, pass: &Pass, text: &str) -> String {
        if !text.contains(['-', '[']) {
            return text.to_owned();
        }
        let keep = |c: &Captures| pass.keep(c[0].to_owned());
        self.rules.codes.replace_all(text, keep).into_owned()
    }

    /// `checking`: only the rules that must find nothing in a finished text.
    fn run(&self, pass: &Pass, text: &str, checking: bool) -> String {
        let text = self.rules_on(pass, text, checking);
        if !text.contains('%') && !text.contains('\\') {
            return text;
        }
        // Again as it reads with the escapes undone; kept only where that brings something out.
        let mut out = String::with_capacity(text.len());
        for line in text.split_inclusive('\n') {
            let body = line.trim_end_matches(['\n', '\r']);
            match decoded(body) {
                Some(plain) => {
                    let again = self.rules_on(pass, &plain, checking);
                    out.push_str(if again != plain { &again } else { body });
                    out.push_str(&line[body.len()..]);
                }
                None => out.push_str(line),
            }
        }
        out
    }

    fn rules_on(&self, pass: &Pass, text: &str, checking: bool) -> String {
        let r = self.rules;
        let look = Look::new(r, text);
        let mut t = Work(text.to_owned());
        let removed = |rule| pass.mark(rule, REMOVED.to_owned());

        // Secrets, before anything takes them apart.
        let dashes = look.has("-", 10);
        t.step(dashes, &r.pem, |c, _| {
            let next = c
                .name("next")
                .map_or(String::new(), |m| format!("\n{}", m.as_str()));
            Some(removed("private key") + &next)
        });
        t.step(dashes, &r.pem_end, |_, _| Some(removed("private key")));
        t.step(look.has("\n", 1), &r.wrapped, |_, _| {
            Some(removed("key or token"))
        });
        t.step(true, &r.bearer, |c, _| {
            // "basic settings" is no login.
            let word = &c[0][c[1].len()..];
            let value = word.trim();
            let plain = value.chars().all(|c| c.is_ascii_lowercase()) || replaced(value);
            (!plain).then(|| format!("{} {}", &c[1], removed("login")))
        });
        let secret = look.word(0);
        t.step(secret && look.has("-", 1), &r.cli_secret, |c, _| {
            let value = &c[0][c[1].len()..];
            (!replaced(value)).then(|| format!("{}{}", &c[1], removed("secret")))
        });
        t.step(secret && look.has(":=", 1), &r.secret, |c, text| {
            let value = c["val"].trim_matches(['"', '\'', '\\']);
            // "password: true" says whether there is one.
            let harmless = matches!(
                value.to_ascii_lowercase().as_str(),
                "" | "true"
                    | "false"
                    | "none"
                    | "null"
                    | "y"
                    | "n"
                    | "yes"
                    | "no"
                    | "set"
                    | "unset"
            );
            // "authorized without password: same account as ..." gives the reason, not a password.
            let key = c.name("key").map_or(0, |k| k.start());
            let without = text[..key].trim_end().ends_with("without");
            (!harmless && !without && !replaced(value))
                .then(|| format!("{}{}{}", &c["head"], &c["wrap"], removed("secret")))
        });
        t.step(look.has("\"", 1), &r.byte_string, |_, _| {
            Some(removed("bytes"))
        });
        t.step(look.has(",", 7), &r.byte_array, |c, _| {
            let bytes = c[0]
                .split(|c: char| !c.is_ascii_digit())
                .filter(|n| !n.is_empty())
                .all(|n| n.parse::<u16>().is_ok_and(|n| n < 256));
            // Keep the line end that the pattern may have taken with it.
            let end = if c[0].ends_with('\n') { "\n" } else { "" };
            bytes.then(|| removed("bytes") + end)
        });
        let cut = look.has("[", 1) && look.has(",", 2);
        t.step(cut, &r.byte_array_cut, |c, _| {
            let end = if c[0].ends_with('\n') { "\n" } else { "" };
            Some(removed("bytes") + end)
        });
        t.step(look.has(":-, \t\n", 7), &r.hex_groups, |_, _| {
            Some(removed("bytes"))
        });
        t.step(look.has(" ", 3), &r.hex_words, |_, _| {
            Some(removed("bytes"))
        });

        for (own, re) in &r.own {
            t.step(true, re, |c, _| self.own_line(pass, *own, c));
        }

        // Addresses and paths, which hold names.
        let slashes = |n| look.has("/\\", n);
        t.step(slashes(2), &r.url, |c, _| self.url(pass, c));
        t.step(look.has("@%", 1), &r.mail, |c, _| {
            Some(pass.mark("mail", self.code("MAIL", &c[0].replace("%40", "@"))))
        });
        t.step(look.word(3) && slashes(2), &r.home, |c, _| {
            Some(self.home_path(pass, &c["rest"]))
        });
        t.step(slashes(1), &r.other_path, |c, _| {
            self.other_path(pass, &c["root"], &c["rest"])
        });
        t.step(slashes(4), &r.var_folders, |c, _| {
            let done = c[0]["/var/folders/".len()..].starts_with(OPEN);
            (!done).then(|| format!("/var/folders/{}", removed("path")))
        });
        t.step(look.has("/", 2), &r.root_path, |c, _| {
            let new = self.root_path(pass, &c["first"], &c["rest"])?;
            Some(format!("{}{new}", &c["lead"]))
        });
        t.step(look.has("~", 1), &r.tilde, |c, _| {
            let rest = &c["rest"];
            if rest.starts_with(OPEN) || below(rest, OUR_DIRS) || rest.trim().is_empty() {
                return None;
            }
            let (name, after) = path_end(rest);
            Some(format!(
                "{}~/{}{after}",
                &c["lead"],
                self.file_code(pass, name)
            ))
        });

        // What this device knows.
        t.0 = self.known_values(pass, &t.0);

        // Things with a form of their own.
        t.step(look.has("-", 4), &r.uuid, |c, _| {
            Some(pass.mark("uuid", self.code("UUID", &c[0])))
        });
        t.step(look.has(":-", 5), &r.mac, |c, _| {
            Some(pass.mark("mac address", self.code("MAC", &c[0].replace('-', ":"))))
        });
        t.step(look.has(".", 2), &r.mac_dots, |c, _| {
            Some(pass.mark("mac address", self.code("MAC", &c[0])))
        });
        let colons = look.has(":", 2);
        t.step(colons, &r.ip6_masked, |c, text| {
            // The time, or a path in the program.
            let (start, end) = span(c);
            let address = c[0].contains(|c: char| c.is_ascii_digit())
                && boundary(text, start, end, |c| is_word(c) || c == ':');
            address.then(|| removed("ip address"))
        });
        t.step(colons, &r.ip6, |c, text| {
            let (start, end) = span(c);
            if !boundary(text, start, end, |c| is_word(c) || c == ':') {
                return None;
            }
            let ip: Ipv6Addr = c[0].split('%').next()?.parse().ok()?;
            self.ip(pass, ip.into())
        });
        t.step(look.has(".", 3), &r.ip4, |c, text| {
            let (start, end) = span(c);
            if !boundary(text, start, end, |c| c.is_ascii_digit()) {
                return None;
            }
            // Leading zeros are not an address to the parser.
            let mut parts = c[0].split('.').map(|p| p.parse::<u8>());
            let mut next = || parts.next()?.ok();
            let ip = Ipv4Addr::new(next()?, next()?, next()?, next()?);
            self.ip(pass, ip.into())
        });
        t.step(look.has("-_", 3), &r.ip4_dashed, |c, _| {
            if c.name("time").is_some() {
                return None;
            }
            let ip: Ipv4Addr = c[0].replace(['-', '_'], ".").parse().ok()?;
            self.ip(pass, ip.into())
        });
        let masked = look.has(".", 1) && look.has("x*", 1);
        t.step(masked, &r.ip4_masked, |c, _| {
            c[0].contains(['x', '*']).then(|| removed("ip address"))
        });
        let dots = look.has(".", 1);
        t.step(dots, &r.domain, |c, text| {
            self.domain(pass, c, text, span(c).0)
        });
        t.step(look.digits(9), &r.digits, |c, text| {
            // "0.123456789": a part of a number.
            let mut before = text[..span(c).0].chars().rev();
            let fraction =
                before.next() == Some('.') && before.next().is_some_and(|c| c.is_ascii_digit());
            (matches!(c[0].len(), 9 | 10) && !fraction)
                .then(|| pass.mark("device id", self.device(&c[0])))
        });
        t.step(look.digits(9), &r.digits_spaced, |c, _| {
            let id: String = c[0].chars().filter(char::is_ascii_digit).collect();
            matches!(id.len(), 9 | 10).then(|| pass.mark("device id", self.device(&id)))
        });
        t.step(true, &r.token, |c, _| {
            looks_random(&c[0]).then(|| removed("key or token"))
        });
        t.step(look.has(".", 2), &r.token_cut, |c, _| {
            let v = c[0].trim_end_matches(['.', '…']);
            let has = |f: fn(&char) -> bool| v.chars().any(|c| f(&c));
            (has(char::is_ascii_digit) && has(char::is_ascii_alphabetic))
                .then(|| removed("key or token"))
        });
        if checking {
            return t.0;
        }

        // Where only the words around it tell.
        let ids = look.word(1);
        t.step(ids && look.digits(5), &r.id_context, |c, text| {
            // "for 12345 ms"
            if c["head"].ends_with(' ') && unit(&text[span(c).1..]) {
                return None;
            }
            Some(format!(
                "{}{}",
                &c["head"],
                pass.mark("device id", self.device(&c["id"]))
            ))
        });
        t.step(look.digits(5), &r.id_quoted, |c, _| {
            let code = pass.mark("device id", self.device(&c[2]));
            Some(format!("{}{code}{}", &c[1], &c[3]))
        });
        t.step(ids && look.has(":=", 1), &r.id_word, |c, _| {
            let common = COMMON.contains(&c["id"].to_lowercase().as_str());
            (!common).then(|| {
                let code = pass.mark("device id", self.device(&c["id"]));
                format!("{}{code}", &c["head"])
            })
        });
        let label = look.word(2) && look.has(":=", 1);
        t.step(label, &r.labelled_name, |c, _| {
            let value = c["val"].trim_matches(['"', '\'', '\\']);
            let harmless = matches!(
                value.to_ascii_lowercase().as_str(),
                "" | "true" | "false" | "none" | "null"
            );
            (!harmless && !replaced(value)).then(|| {
                let code = pass.mark("name", self.name_code(value));
                format!("{}{}{code}", &c["head"], &c["wrap"])
            })
        });
        if let Some(re) = &self.in_context {
            t.step(true, re, |c, _| {
                let v = self.context_values.get(&c["v"].to_lowercase())?;
                let code = pass.mark("name", self.value_code(v));
                Some(format!("{}{code}", &c["head"]))
            });
        }
        let file = |name: &str, ext: &str| {
            pass.mark("file name", format!("{}.{ext}", self.code("FILE", name)))
        };
        t.step(look.has(":=", 1), &r.labelled_file, |c, _| {
            let value = c["val"].trim().trim_matches(['"', '\'']);
            // A path has been dealt with.
            let path = value.starts_with(['/', '~']) || value.contains("\u{E001}/");
            (!value.is_empty() && !path && !replaced(value)).then(|| {
                let code = pass.mark("file name", self.code("FILE", value));
                format!("{}{}{code}", &c["head"], &c["wrap"])
            })
        });
        let quoted = dots && look.has("\"'`", 2);
        t.step(quoted, &r.quoted_document, |c, _| {
            Some(format!(
                "{}{}{}",
                &c["q"],
                file(&c["name"], &c["ext"]),
                &c["q2"]
            ))
        });
        t.step(dots, &r.document, |c, _| Some(file(&c[0], &c["ext"])));
        t.0
    }

    /// See `OWN_LINES`.
    fn own_line(&self, pass: &Pass, own: Own, c: &Captures) -> Option<String> {
        let (all, v) = (c.get(0)?, c.name("v")?);
        // Line ends stay.
        let value = v.as_str().trim_end();
        let name = value.trim_matches(['"', '\'', '\\']);
        let rest = &v.as_str()[value.len()..];
        // `<2 folder(s), 12 characters .pdf>` is all that the newer builds write.
        if name.is_empty() || name.starts_with(OPEN) || name.starts_with('<') {
            return None;
        }
        let new = match own {
            Own::Gone => pass.mark("log line", REMOVED.to_owned()),
            Own::File => self.file_code(pass, name),
            Own::Name | Own::Id => {
                let low = name.to_lowercase();
                let word = COMMON.contains(&low.as_str()) || low.bytes().all(|b| b == b' ');
                if word && !self.context_values.contains_key(&low) {
                    return None;
                }
                pass.mark(
                    "log line",
                    match own {
                        Own::Id => self.device(name),
                        _ => self.name_code(name),
                    },
                )
            }
        };
        let text = all.as_str();
        let at = v.start() - all.start();
        Some(format!(
            "{}{new}{rest}{}",
            &text[..at],
            &text[at + v.len()..]
        ))
    }

    /// `/data/customers/x.txt`: any absolute path that is not one of the system's.
    fn root_path(&self, pass: &Pass, first: &str, rest: &str) -> Option<String> {
        let whole = format!("{first}/{rest}");
        if first.starts_with(OPEN) || rest.trim().is_empty() {
            return None;
        }
        let private = whole.strip_prefix("private/").unwrap_or(&whole);
        if private.starts_with("tmp/") || private.starts_with("var/tmp/") {
            let (_, name) = private.split_once("tmp/")?;
            let low = name.trim_start_matches('.').to_lowercase();
            let ours = low.starts_with("qrd")
                || TEMPORARY.iter().any(|t| name.to_lowercase().starts_with(t));
            if ours || name.starts_with(OPEN) {
                return None;
            }
            let dir = &whole[..whole.len() - name.len()];
            let (name, after) = path_end(name);
            return Some(format!("/{dir}{}{after}", self.file_code(pass, name)));
        }
        // A part of our own web address: the first two names tell what was asked for.
        if matches!(first, "api" | "ws") {
            let (kept, more) = rest.split_once('/')?;
            let end = more.find(' ').unwrap_or(more.len());
            if more[..end].is_empty() || more.starts_with(OPEN) {
                return None;
            }
            let link = pass.mark("link", REMOVED.to_owned());
            return Some(format!("/{first}/{kept}/{link}{}", &more[end..]));
        }
        if below(private, SYSTEM_DIRS) && !below(private, USER_DIRS) {
            return None;
        }
        let (name, after) = path_end(&whole);
        Some(format!("/{}{after}", self.file_code(pass, name)))
    }

    fn known_values(&self, pass: &Pass, t: &str) -> String {
        let folded = fold(t);
        let mut out = String::with_capacity(t.len());
        let mut last = 0;
        for m in self.literal.find_iter(&folded) {
            let (s, e) = (m.start(), m.end());
            let found = &folded[s..e];
            // A short number inside a longer one is something else.
            let short = found.len() < 7 && found.bytes().all(|b| b.is_ascii_digit());
            if short && !boundary(t, s, e, |c| c.is_ascii_digit()) {
                continue;
            }
            let Some(value) = self.forms.get(found) else {
                continue;
            };
            out.push_str(&t[last..s]);
            out.push_str(&pass.mark("known value", self.value_code(value)));
            last = e;
        }
        out.push_str(&t[last..]);
        out
    }

    fn ip(&self, pass: &Pass, ip: IpAddr) -> Option<String> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        };
        if ip.is_loopback() || ip.is_unspecified() {
            return None;
        }
        let kind = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (64..128).contains(&o[1]) {
                    "IP-cgn"
                } else if v4.is_private() || v4.is_link_local() {
                    "IP-lan"
                } else {
                    "IP-wan"
                }
            }
            IpAddr::V6(v6) => match v6.segments()[0] {
                0xfc00..=0xfdff | 0xfe80..=0xfebf => "IP-lan",
                _ => "IP-wan",
            },
        };
        Some(pass.mark("ip address", self.code(kind, &ip.to_string())))
    }

    /// The code of a host, the same wherever it stands: in a URL, alone, or as a known server.
    fn host(&self, pass: &Pass, host: &str) -> Option<String> {
        let bare = host.trim_matches(['[', ']']);
        let bare = bare.split('%').next().unwrap_or(bare);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            let code = self.ip(pass, ip)?;
            return Some(if host.starts_with('[') {
                format!("[{code}]")
            } else {
                code
            });
        }
        let lower = host.to_lowercase();
        // `~`: from an earlier pass over a `file:` link.
        if replaced(bare) || lower == "localhost" || lower == "~" {
            return None;
        }
        let known = self
            .forms
            .get(&fold(host))
            .or(self.context_values.get(&lower));
        let code = match known {
            Some(v) => self.value_code(v),
            None => self.code("HOST", host),
        };
        Some(pass.mark("host", code))
    }

    /// Protocol, host, port and the first part of the path are left.
    fn url(&self, pass: &Pass, c: &Captures) -> Option<String> {
        let part = |n: &str| c.name(n).map_or("", |m| m.as_str());
        let (scheme, host, rest) = (part("scheme"), part("host"), part("rest"));
        let ours = crate::get_uri_prefix().trim_end_matches("://").to_owned();
        // `file:///Users/...` has no host; the rule for paths follows.
        if host.is_empty() {
            return None;
        }
        if scheme.eq_ignore_ascii_case(&ours) {
            // `qrdesk://connect/<id>?password=...`: the "host" is what to do.
            let more = rest.len() > 1 && !rest[1..].starts_with(OPEN);
            return more.then(|| {
                format!(
                    "{scheme}://{host}/{}",
                    pass.mark("link", REMOVED.to_owned())
                )
            });
        }
        let new_host = self.host(pass, host);
        let path = rest.split(['?', '#']).next().unwrap_or_default();
        let first = path.split('/').nth(1).unwrap_or_default();
        let kept = if first.is_empty() {
            path.get(..1).unwrap_or_default().to_owned()
        } else {
            format!("/{first}")
        };
        if new_host.is_none() && part("user").is_empty() && kept == rest {
            return None;
        }
        if kept != rest || !part("user").is_empty() {
            *pass.hits.borrow_mut().entry("link").or_default() += 1;
        }
        Some(format!(
            "{scheme}://{}{}{kept}",
            new_host.unwrap_or_else(|| host.to_owned()),
            part("port")
        ))
    }

    /// What follows `/Users/`, `/home/` or `C:\Users\`: the user becomes `~`, files a code.
    /// Without quotes the end of a name with spaces cannot be told, so more is taken then.
    ///
    /// `/Users/`、`/home/`、`C:\Users\` 之后的部分：用户换成 `~`，文件换成代号。没有引号时看不出带空
    /// 格的名称到哪里为止，所以多取一些。
    fn home_path(&self, pass: &Pass, rest: &str) -> String {
        let unix: String = rest.replace('\\', "/");
        let Some(cut) = unix.find('/') else {
            // Only the user; the words after it belong to the sentence.
            let end = rest.find(' ').unwrap_or(rest.len());
            return pass.mark("home folder", "~".to_owned()) + &rest[end..];
        };
        let inside = rest[cut..].trim_start_matches(['/', '\\']);
        let slashes = inside.replace("\\\\", "/").replace('\\', "/");
        let home = pass.mark("home folder", "~".to_owned());
        if inside.is_empty() {
            return home + "/";
        }
        if below(&slashes, OUR_DIRS) {
            // The other rules go on with it: peers/<id>.toml.
            return format!("{home}/{slashes}");
        }
        let (name, after) = path_end(inside);
        format!("{home}/{}{after}", self.file_code(pass, name))
    }

    fn other_path(&self, pass: &Pass, root: &str, rest: &str) -> Option<String> {
        let system = ["Windows", "Program Files", "ProgramData", "Applications"];
        let is_drive = root.as_bytes().get(1) == Some(&b':');
        let starts = |s: &&str| {
            rest.get(..s.len())
                .is_some_and(|r| r.eq_ignore_ascii_case(s))
        };
        let device = root.starts_with('\\') && rest.starts_with(['.', 'p', 'P']);
        if (is_drive && system.iter().any(|s| starts(&s)))
            // `\\.\pipe\...`, and the escapes of a string (`\\n`).
            || device
            || rest.starts_with(OPEN)
            || (root.starts_with('\\') && !rest.contains('\\'))
            // `a:/` of something that is no path.
            || rest.trim().is_empty()
        {
            return None;
        }
        let (name, after) = path_end(rest);
        Some(format!("{root}{}{after}", self.file_code(pass, name)))
    }

    fn file_code(&self, pass: &Pass, name: &str) -> String {
        let code = self.code("FILE", name);
        let ext = extension(name).map_or(String::new(), |e| format!(".{e}"));
        pass.mark("file name", code + &ext)
    }
}

fn extension(name: &str) -> Option<&str> {
    let last = name.rsplit(['/', '\\']).next()?;
    let (stem, ext) = last.rsplit_once('.')?;
    let plain = (1..=5).contains(&ext.len()) && ext.bytes().all(|b| b.is_ascii_alphanumeric());
    // Digits only is a part of a number, or of an ID.
    let letters = ext.bytes().any(|b| b.is_ascii_alphabetic());
    (plain && letters && !stem.is_empty()).then_some(ext)
}

/// Whether `path` is one of these places or below it. A place that ends within a name counts.
fn below(path: &str, places: &[&str]) -> bool {
    places.iter().any(|d| {
        path.get(..d.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(d))
            && (OUR_DIRS.contains(d) || matches!(path.as_bytes().get(d.len()), None | Some(b'/')))
    })
}

/// "ms", "bytes" and so on: what stands before it is an amount.
fn unit(after: &str) -> bool {
    let after = after.trim_start();
    let end = after
        .find(|c: char| !c.is_ascii_alphabetic() && c != '%')
        .unwrap_or(after.len());
    matches!(
        after[..end].to_ascii_lowercase().as_str(),
        "ms" | "us"
            | "ns"
            | "s"
            | "sec"
            | "secs"
            | "seconds"
            | "b"
            | "byte"
            | "bytes"
            | "kb"
            | "mb"
            | "bps"
            | "kbps"
            | "px"
            | "fps"
            | "frames"
            | "packets"
            | "times"
            | "%"
    )
}

/// Splits a path without quotes from the words after it. If its first word ends in an extension
/// and nothing after it looks like a path, the name ends there; otherwise all of it is the name.
fn path_end(text: &str) -> (&str, &str) {
    let pathlike = |w: &str| w.contains(['/', '\\']) || extension(w).is_some();
    let mut end = text.find(' ').unwrap_or(text.len());
    if extension(&text[..end]).is_none() {
        return (text.trim_end(), &text[text.trim_end().len()..]);
    }
    let mut at = end;
    for word in text[end..].split_inclusive(' ') {
        at += word.len();
        if pathlike(word.trim()) {
            end = at - (word.len() - word.trim_end().len());
        }
    }
    text.split_at(end)
}

impl Scrubber {
    fn domain(&self, pass: &Pass, c: &Captures, text: &str, start: usize) -> Option<String> {
        let whole = &c[0];
        let port = c.name("port").map_or("", |m| m.as_str());
        let name = &whole[..whole.len() - port.len()];
        let lower = name.to_lowercase();
        let tld = c["tld"].to_lowercase();
        let labels = lower.split('.').count();
        // Inside a path: `/Applications/QRDesk.app/...`.
        let before = text[..start].chars().next_back();
        if matches!(before, Some('/') | Some('\\') | Some('~'))
            && NOT_DOMAIN.contains(&tld.as_str())
        {
            return None;
        }
        if NOT_PRIVATE.iter().any(|p| lower.starts_with(p)) {
            return None;
        }
        let file = NOT_DOMAIN.contains(&tld.as_str());
        // `server.rs:123` is a place in the program, `x.app:41116` is not.
        let real = if file {
            !port.is_empty() && !matches!(tld.as_str(), "rs" | "dart" | "cpp" | "cc" | "h" | "mm")
        } else {
            tld.starts_with("xn--")
                || TLD.contains(&tld.as_str())
                || (tld.len() == 2 && tld.is_ascii())
                || labels >= 3
                || !port.is_empty()
        };
        if !real {
            return None;
        }
        Some(self.host(pass, name)? + port)
    }
}

/// One form for every character, no markers of its own, and no line that is too long.
///
/// 统一字符写法，去掉可能冒充标记的字符，并去掉过长的行。
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.len() > MAX_LINE {
            out.push_str(&format!("[a line of {} bytes was left out]\n", line.len()));
            continue;
        }
        if line.is_ascii() {
            out.extend(line.chars().filter(|c| *c != '\0' && *c != '\u{1b}'));
        } else {
            let hidden = |c: char| {
                // Also what does not show and would split a name.
                private_use(c)
                    || matches!(c, '\0' | '\u{1b}' | '\u{ad}' | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}')
            };
            out.extend(line.nfc().filter(|c| !hidden(*c)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "987654321";
    const OLD_ID: &str = "7654321";
    const NAME: &str = "Müller's Büro 7";
    const USER: &str = "muellerj";
    const SERVER: &str = "rs.example.com";

    fn scrubber(more: &[(Class, &str)]) -> Scrubber {
        let mut items: Vec<_> = [
            (Class::Dev, ID),
            (Class::Dev, "custom-desk"),
            (Class::Name, NAME),
            (Class::Name, USER),
            (Class::Host, SERVER),
        ]
        .iter()
        .chain(more)
        .map(|(c, v)| (*c, v.to_string()))
        .collect();
        // The order of the list must not matter.
        items.reverse();
        Scrubber::new(&Known {
            salt: [7; 16],
            items,
        })
        .unwrap()
    }

    /// Scrubs, checks that none of `bad` is left, and that the check at the end agrees.
    fn gone(s: &Scrubber, text: &str, bad: &[&str]) -> String {
        let out = s.scrub(text);
        let lower = out.to_lowercase();
        for b in bad {
            assert!(!lower.contains(&b.to_lowercase()), "{b:?} in {out:?}");
        }
        assert_eq!(s.leak(&out), None, "{out:?}");
        assert!(!out.chars().any(private_use), "{out:?}");
        out
    }

    fn same(s: &Scrubber, text: &str) {
        assert_eq!(s.scrub(text), text);
        assert_eq!(s.leak(text), None, "{text}");
    }

    #[test]
    fn qrd_scrub_hmac_is_hmac() {
        // Same as `hmac.new(b"\x0b"*16, b"Hi There", sha256)`.
        assert_eq!(
            hex(&hmac(&[0x0b; 16], "Hi There")),
            "492ce020fe2534a5789dc3848806c78f4f6711397f08e7e7a12ca5a4483c8aa6"
        );
    }

    #[test]
    fn qrd_scrub_device_ids() {
        let s = scrubber(&[]);
        let code = s.device(ID);
        assert!(code.starts_with("DEV-") && code.len() == 10);
        for t in [
            "login from 987654321",
            "peer 987 654 321 ok",
            "peer 987-654-321 ok",
            "id=987654321,",
            "987654321_987654321",
            "peers/987654321.toml",
            "x%39%38%37654321",
            r"\u0039876 54321 id 987654321",
        ] {
            let out = gone(&s, t, &[ID, "987 654 321", "987-654-321", "654321"]);
            assert!(out.contains(&code) || t.contains('\\'), "{out}");
        }
        // Of this device's list or not: nine and ten digits are taken for an ID.
        gone(&s, "to 123456789 and 1234567890", &["123456789"]);
        // An old, short one needs a word before it.
        for t in [
            "connect to 7654321",
            "id: 7654321",
            "peer_id=Some(\"7654321\")",
            "register device 7654321",
            "peers/7654321.toml",
            "session \"7654321\" closed",
            "from=7654321",
            "wake 7654321",
        ] {
            gone(&s, t, &[OLD_ID]);
        }
        gone(&s, "my_id: Some(\"custom-desk\")", &["custom-desk"]);
        gone(&s, "peer: other-desk2", &["other-desk2"]);
        same(
            &s,
            "[2026-12-23 10:11:12.123456 +08:00] INFO [src/server.rs:910] took 1234567 us",
        );
        same(&s, "build 81, 41116 ports, 1500 bytes, port 41117");
        same(&s, "2026-12-23T10:11:12.1234567Z load 3.123456789");
    }

    #[test]
    fn qrd_scrub_names_in_every_form() {
        let s = scrubber(&[]);
        let nfd: String = NAME.nfd().collect();
        let b64 = |v: &str| base64::engine::general_purpose::STANDARD.encode(v);
        for t in [
            format!("device {NAME} online"),
            format!("device {nfd} online"),
            format!("device {} online", NAME.to_uppercase()),
            format!("x={}", hex(NAME.as_bytes())),
            format!("x={}", hex(NAME.as_bytes()).to_uppercase()),
            format!("x={}", b64(NAME)),
            format!("x={}", b64(&nfd)),
            "M%C3%BCller%27s%20B%C3%BCro%207".to_owned(),
            "M%25C3%25BCller%2527s%2520B%25C3%25BCro%25207".to_owned(),
            r"M\u00fcller's B\u{fc}ro 7".to_owned(),
            r"M\xc3\xbcller's B\xc3\xbcro 7".to_owned(),
            "müller's-büro-7.local".to_owned(),
            "M\u{200b}üller's Büro 7".to_owned(),
        ] {
            let bad = [
                NAME,
                &nfd,
                "ller",
                "%C3",
                &hex(NAME.as_bytes()),
                &b64(NAME)[..12],
                &b64(&nfd)[..12],
            ];
            gone(&s, &t, &bad);
        }
        let out = gone(&s, "a muellerj b MUELLERJ", &[USER]);
        assert_eq!(out.matches(&s.code("NAME", USER)).count(), 2);
    }

    /// A device called "server" and a user called "admin": the log stays readable.
    #[test]
    fn qrd_scrub_common_words_only_in_context() {
        let s = scrubber(&[
            (Class::Name, "server"),
            (Class::Name, "admin"),
            (Class::Name, "Li"),
        ]);
        assert_eq!(s.context_only(), 3);
        same(
            &s,
            "[src/server.rs:9] start server, admin rights needed, listening",
        );
        let out = gone(
            &s,
            "user admin at host=server, /home/admin/x",
            &["admin", "=server"],
        );
        assert!(out.contains("host=NAME-"), "{out}");
        gone(&s, "device_name: \"Li\", x", &["\"Li\""]);
    }

    #[test]
    fn qrd_scrub_addresses() {
        let s = scrubber(&[]);
        let v4 = |ip: &str| s.scrub(&format!("to {ip}:41116"));
        assert!(v4("192.168.1.20").starts_with("to IP-lan-"));
        assert!(v4("100.64.3.4").starts_with("to IP-cgn-"));
        assert!(v4("192.0.2.7").starts_with("to IP-wan-"));
        assert!(v4("192.0.2.7").ends_with(":41116"));
        for (t, bad) in [
            ("[2001:db8:1::7]:41116", "2001"),
            ("2001:db8:1:2:3:4:5:6", "db8"),
            ("fe80::1c2:3ff:fe04:506%en0", "fe80"),
            ("::ffff:192.0.2.7", "192.0.2"),
            ("::ffff:192.0.2.7", "ffff"),
            ("addr=192-0-2-7.isp.example", "192"),
            ("192.0.2.x:41116", "192.0"),
            ("192.0.*", "192"),
            ("mac aa:bb:cc:dd:ee:ff", "bb"),
            ("mac AA-BB-CC-DD-EE-FF", "BB"),
            ("aabb.ccdd.eeff", "ccdd"),
            ("3F2504E0-4F89-11D3-9A0C-0305E82C3301", "11D3"),
            ("192%2E0%2E2%2E7", "2E7"),
            ("192.0.2.7", "192"),
            ("ip192.0.2.7x", "192.0"),
        ] {
            gone(&s, t, &[bad]);
        }
        same(&s, "listen 127.0.0.1:41116 and [::1]:41116 on 0.0.0.0");
        same(&s, "hbb_common::config::Config at 10:11:12, scrap::x264");
        // Equal values keep equal codes, whatever they are written in.
        let a = s.scrub("192.0.2.7");
        assert_eq!(s.scrub("::ffff:192.0.2.7"), a);
    }

    #[test]
    fn qrd_scrub_hosts_links_mail() {
        let s = scrubber(&[]);
        let host = s.code("HOST", SERVER);
        let out = gone(&s, "to rs.example.com:41116", &["example"]);
        assert_eq!(out, format!("to {host}:41116"));
        let out = gone(
            &s,
            "GET https://bob:pw@rs.example.com:41120/api/devices/987654321?x=1#y",
            &["bob", "pw", "example", "devices", "x=1", ID],
        );
        assert_eq!(out, format!("GET https://{host}:41120/api"));
        for t in [
            "https://192.0.2.7/api/x",
            "wss://[2001:db8::7]:41118/ws",
            "relay.example.test is down",
            "nas.lan, printer.local",
            "RS.EXAMPLE.COM.",
            "x.app:41116",
            "例子.中国",
            "https%3A%2F%2Frs.example.com%2Fapi%2Ftoken",
        ] {
            gone(
                &s,
                t,
                &["192", "2001", "example", "nas", "printer", "x.app", "例子"],
            );
        }
        gone(
            &s,
            "mail bob.smith+x@example.com now",
            &["bob", "smith", "example"],
        );
        gone(&s, "mail=bob%40example.com", &["bob", "example"]);
        gone(
            &s,
            "qrdesk://connection/new/987654321?password=abc",
            &[ID, "abc"],
        );
        same(
            &s,
            "src/server/connection.rs:123 com.apple.WindowServer libqrdesk.dylib",
        );
        same(&s, "http://127.0.0.1:41114/api version 1.0.0");
    }

    #[test]
    fn qrd_scrub_secrets() {
        let s = scrubber(&[]);
        for t in [
            "password: hunter2",
            "password=hunter2&x=1",
            "\"password\": \"hunter2 and more\"",
            "\"password\":\"hun\\\"ter2\"",
            "{\\\"access_token\\\":\\\"hunter2\\\"}",
            "Password(hunter) password: Some(\"hunter2\")",
            "password: Some(\n    \"hunter2\",\n)",
            "password: \"hunter2 cut off",
            "access-token = hunter2",
            "Authorization: Bearer hunter2.x",
            "authorization: hunter2",
            "Bearer hunter2x",
            "--password hunter2",
            "--set-unlock-pin hunter2",
            "ticket => hunter2",
            "密码：hunter2",
            "relay key: hunter2",
            "password%3Dhunter2",
            "password%3D%22hunter2%22",
            "api_key: 'hunter2'",
            "salt: hunter2",
            "secret: Secret(\"hunter2\")",
            "pin: hunter2",
        ] {
            gone(&s, t, &["hunter2", "ter2", "and more"]);
        }
        same(
            &s,
            "ping: 12, keyboard: us, password: false, basic settings, pinned: x",
        );
    }

    #[test]
    fn qrd_scrub_keys_and_bytes() {
        let s = scrubber(&[]);
        let key = "qG7rT2mXv9Lk3PzWc8YdNf5HjBs1Ea6RuVoKi4QwZxM=";
        let hexkey = "3f1a9b2c4d5e6f708192a3b4c5d6e7f8";
        gone(&s, &format!("using {key} now"), &["qG7r", "ZxM"]);
        gone(&s, &format!("using {hexkey} now"), &["3f1a"]);
        gone(&s, "using qG7rT2mXv9Lk… now", &["qG7r"]);
        gone(&s, "using qG7rT2mXv9Lk... now", &["qG7r"]);
        gone(&s, "[12, 200, 3, 4, 5, 6, 7, 8, 9]", &["200"]);
        gone(
            &s,
            "[\n  12,\n  200,\n  3,\n  4,\n  5,\n  6,\n  7,\n  8,\n]",
            &["200"],
        );
        gone(&s, "bytes [12, 200, 3, 4, 5", &["200"]);
        gone(&s, "bytes [12, 200, 3, ...", &["200"]);
        gone(&s, r#"b"\x01\xffabcdefgh""#, &["abcdefgh"]);
        gone(&s, "3f:1a:9b:2c:4d:5e:6f:70:81", &["9b"]);
        gone(&s, "3f 1a 9b 2c 4d 5e 6f 70 81", &["9b"]);
        gone(
            &s,
            "0x3f, 0x1a, 0x9b, 0x2c, 0x4d, 0x5e, 0x6f, 0x70",
            &["9b"],
        );
        let pem = format!(
            "x\n-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n{}\nabcd12\n-----END OPENSSH PRIVATE KEY-----\ny",
            "Ab3".repeat(20),
            "Cd4".repeat(20)
        );
        let out = gone(&s, &pem, &["Ab3", "Cd4", "abcd12"]);
        assert!(out.starts_with("x\n") && out.ends_with("\ny"), "{out}");
        // Cut off at either end.
        let cut = pem.find("-----END").unwrap();
        let out = gone(
            &s,
            &(pem[..cut].to_owned() + "[2026-12-23 10:00:00] INFO go on"),
            &["Ab3", "abcd12"],
        );
        assert!(out.contains("INFO go on"), "{out}");
        gone(
            &s,
            &pem[pem.find("Cd4").unwrap() + 90..],
            &["d4C", "abcd12"],
        );
        let wrapped = format!("{}\nabcd12==\n", "Ab3".repeat(20));
        gone(&s, &wrapped, &["abcd12"]);
        same(
            &s,
            "authorize_service_scoped_ipc_connection VideoCaptureServiceNotRunning",
        );
        same(&s, "resolution [1920, 1080, 60], monitors [0, 1, 2]");
    }

    #[test]
    fn qrd_scrub_paths() {
        let s = scrubber(&[]);
        for t in [
            "open /Users/someone/Documents/Tax 2025.pdf failed",
            "open '/Users/someone/Documents/Tax 2025.pdf' failed",
            "/home/someone/Tax 2025.pdf",
            r"C:\Users\someone\Documents\Tax 2025.pdf",
            r"C:\\Users\\someone\\Documents\\Tax 2025.pdf",
            "file:///Users/someone/Tax%202025.pdf",
            "/System/Volumes/Data/Users/someone/Tax 2025.pdf",
            r"\\someone\share\Tax 2025.pdf",
            "/Volumes/someone/Tax 2025.pdf",
            r"D:\someone\Tax 2025.pdf",
            "file_name: \"Tax 2025.pdf\" someone.xlsx",
            "sending \"Tax 2025.pdf\"",
            "title: Tax 2025 - someone",
            "title: Müller's Büro 7 - Tax 2025",
            "wifi: \"someone Tax 2025\"",
            "ssid=someone",
            "hostname: someone",
            "username=someone",
            "/Users/someone",
        ] {
            gone(&s, t, &["someone", "Tax", "2025"]);
        }
        let out = gone(
            &s,
            "/Users/someone/Library/Logs/QRDesk/server/x.log",
            &["someone"],
        );
        assert_eq!(out, "~/Library/Logs/QRDesk/server/x.log");
        let out = gone(&s, "/home/someone is full", &["someone"]);
        assert_eq!(out, "~ is full");
        same(
            &s,
            "/Applications/QRDesk.app/Contents/MacOS/QRDesk --server",
        );
        same(
            &s,
            r"C:\Program Files\QRDesk\QRDesk.exe and \\.\pipe\QRDesk\query",
        );
        gone(&s, "/var/folders/ab/xyz123/T/x", &["xyz123"]);
    }

    #[test]
    fn qrd_scrub_codes_differ_between_packages() {
        let other = Scrubber::new(&Known {
            salt: [8; 16],
            items: vec![],
        })
        .unwrap();
        assert_ne!(scrubber(&[]).device(ID), other.device(ID));
        // Once is enough: a second pass changes nothing.
        let s = scrubber(&[]);
        let text =
            "987654321 at rs.example.com (192.0.2.7), key: abc, /Users/x/a.pdf, a@example.com";
        let once = s.scrub(text);
        assert_eq!(s.scrub(&once), once);
    }

    #[test]
    fn qrd_scrub_the_check_finds_what_was_missed() {
        let s = scrubber(&[]);
        for t in [
            "987654321",
            "rs.example.com",
            "192.0.2.7",
            "muellerj",
            "password: hunter2",
            "a@example.com",
            "/Users/someone/x",
            "192%2E0%2E2%2E7",
            "DEV-3fa91c 123456789",
        ] {
            assert!(s.leak(t).is_some(), "{t}");
        }
        assert_eq!(s.leak("DEV-3fa91c [removed] IP-wan-012345:41116"), None);
    }

    #[test]
    fn qrd_scrub_what_cannot_be_read() {
        let s = scrubber(&[]);
        let long = format!("a\n{} 987654321\nb", "x".repeat(MAX_LINE));
        let out = gone(&s, &long, &[ID]);
        assert!(out.starts_with("a\n[a line of ") && out.ends_with("\nb"));
        // Text that looks like our own markers.
        let fake = format!("{OPEN}\u{E010}{CLOSE} 987654321 {OPEN}");
        gone(&s, &fake, &[ID]);
        assert_eq!(s.scrub(""), "");
    }

    #[test]
    fn qrd_scrub_a_long_list() {
        let items: Vec<_> = (0..5000)
            .map(|i| (Class::Name, format!("Büro {i:05}")))
            .collect();
        let salt = [7; 16];
        let s = Scrubber::new(&Known { salt, items }).unwrap();
        gone(&s, "to BÜRO 04711 and büro-00042", &["04711", "00042"]);
    }

    /// Slow rules would hold up the program that reads the logs.
    #[test]
    fn qrd_scrub_is_not_slow() {
        let s = scrubber(&[]);
        let line = "[2026-12-23 10:11:12.123456 +08:00] INFO [src/server/connection.rs:910] new \
                    connection from 192.0.2.7:51234, id 987654321, took 12 ms\n";
        let text = line.repeat(2 << 20 >> 7);
        let begun = std::time::Instant::now();
        s.scrub(&text);
        // A debug build on a busy computer; it is about a hundredth of this in a release build.
        assert!(begun.elapsed().as_secs() < 120, "{:?}", begun.elapsed());
        eprintln!("{} bytes in {:?}", text.len(), begun.elapsed());
    }

    /// A sample of every line of ours that prints a name, a path or an ID, as the builds up to 80
    /// wrote them, with values that are in no list. The names are of three letters or characters
    /// on purpose: nothing but the line itself tells that they are names.
    ///
    /// 我们自己的日志里会写出名称、路径或编号的每一种句式各一个样本，写法与 80 及以前的版本相同，值都不在
    /// 名单里。名称故意只有两三个字：只有句式本身能说明那是名称。
    #[test]
    fn qrd_scrub_what_our_own_lines_print() {
        let s = scrubber(&[]);
        for (line, bad) in [
            // Files.
            (r#"job set_files: [FileEntry { entry_type: File, name: "张三 合同", size: 5 }, FileEntry { name: "b/Tax" }]"#, "张三|合同|tax"),
            (r#"meta: TransferSerde { write_jobs: ["{\"id\":1,\"remote\":\"/data/赵六/x\",\"to\":\"D:\\\\张三\"}"], read_jobs: [] }"#, "赵六|张三|data"),
            (r#"restore read_job: "{\"id\":1,\"remote\":\"张三\"}""#, "张三"),
            (r#"restore write_job: "{\"id\":1,\"to\":\"张三\"}""#, "张三"),
            ("new send: 张三/合同, id: 3", "张三|合同"),
            ("new write File: 张三/合同.docx", "张三|合同"),
            ("new read File: /srv/bob/x", "srv|bob"),
            ("new write waiting job 3, write to 张三 from remote bob x", "张三|bob"),
            ("new read waiting job 3, read bob x to remote 张三, 5 files", "张三|bob"),
            ("Transfer not started, cannot write to 子文件夹/张三 合同.docx: Permission denied (os error 13)", "子文件夹|张三|合同"),
            (r#"Job 3: file "子文件夹/张三 合同" not written: Permission denied"#, "子文件夹|张三|合同"),
            ("Folder not created: 张三/合同: File exists", "张三|合同"),
            ("Failed to open file bob x: No such file", "bob"),
            ("File bob x not found, cannot seek to offset 5", "bob"),
            ("file bob x is pasted to 张三", "bob|张三"),
            ("failed to get parent path of bob x, no need to perform pasting", "bob"),
            ("Failed to get new file name: bob x", "bob"),
            ("Failed to get recursive files for bob x: No such file", "bob"),
            ("upload success, file: bob x", "bob"),
            ("open /data/customers/bob failed", "data|customers|bob"),
            ("open /srv/bob/x, /opt/bob/x", "srv|bob|opt"),
            ("mount /run/media/bob/disk, /home/bob/x", "bob|disk"),
            ("path: Some(\"/mnt2/bob/x\"), file:///data/bob/x", "bob|mnt2|data"),
            ("tidy /tmp/bob/x and /private/tmp/bob/x and /var/tmp/bob-x", "bob"),
            ("tidy ~/Documents/bob x", "documents|bob"),
            ("sync /var/mail/bob and /var/lib/AccountsService/users/bob", "bob"),
            // People.
            (r#"browser connection for account Some("赵六"), session x1, from 192.0.2.7"#, "赵六"),
            ("browser connection for account bob, session x1, from 192.0.2.7", "bob"),
            ("qrd_restart: one-time FileVault unlock armed for bob, restarting", "bob"),
            ("qrd_restart: arming failed for bob: wrong password", "bob"),
            ("greeter: starting --server as bob (uid 1000) for the login screen", "bob"),
            ("start --server with user bob", "bob"),
            ("elevate: false -> Ok(true), run_as_system: false -> bob", "bob"),
            ("Username: bob", "bob"),
            ("nothing to unlock; sessions: 3 1000 bob seat0 tty2 | 3: active", "bob"),
            ("read from child: [sudo] password for bob:", "bob"),
            ("received not empty line: Sorry bob, clear initial password", "bob"),
            // Things named after people.
            ("Default output device: 王小明的 AirPods Pro", "王小明|airpods"),
            ("Using default output device: \"Bob's AirPods\"", "bob|airpods"),
            ("Input device: Bob's Mic", "bob"),
            ("switch to audio input device Bob's Mic", "bob"),
            ("audio input is already set to Bob's Mic", "bob"),
            ("pa monitor: \"Bob's Mic\"", "bob"),
            ("Sending data to printer: Bob's Printer", "bob"),
            ("Printer name \"Bob's Printer\" not found", "bob"),
            // Text of other programs, or typed.
            ("qrd_fv_unlock: 7654321: answer Failure after 2s, banner \"Welcome to Bob's Mac\" -> Wrong", "bob|7654321"),
            ("input_char_wayland_key_event: failed to press Shift for 'Q': broken", "q"),
            ("Could not send KeyPress(KeyQ)", "keyq"),
            ("Unknown key Event { time: 1, name: Some(\"Q\") }", "\"q\""),
            ("receive close reason: \"张三 closed it\"", "张三"),
            ("blocked main_set_option by policy, key=relay-server, value=bob", "bob"),
            ("Invalid environment variable value: bob", "bob"),
            // IDs: old ones of seven digits, and ones of the user's choice.
            ("#5 authorized without password: same address-book account as 7654321", "7654321"),
            ("#5 authorized without password: same address-book account as bobs-desk", "bobs-desk"),
            ("#5 authorized without password: session hand-over after a login, from bobsdesk", "bobsdesk"),
            ("#5 authorized without password: session moved here by the broker, from bobsdesk", "bobsdesk"),
            ("#5 hand-over ticket from bobsdesk refused", "bobsdesk"),
            ("#5 log-out requested by 7654321", "7654321"),
            ("#5 log-out requested by bobsdesk", "bobsdesk"),
            ("#5 same-account grant for bobsdesk withdrawn: expired", "bobsdesk"),
            ("#5 refused: id bobsdesk is blacklisted", "bobsdesk"),
            ("same-account flag for a request from \"bobsdesk\" ignored: old", "bobsdesk"),
            ("TCP hole punched for 7654321", "7654321"),
            ("TCP hole punched for bobsdesk", "bobsdesk"),
            ("qrd_fv_unlock: bobsdesk is offline but its SSH at 192.0.2.7:22 answers", "bobsdesk"),
            ("qrd_fv_unlock: bobsdesk: connection after the password: refused", "bobsdesk"),
            ("the tunnel to bobsdesk is not encrypted", "bobsdesk"),
            ("the tunnel to 7654321 is not encrypted", "7654321"),
            ("qrd-insecure: port forward to bobsdesk over direct IP is not encrypted", "bobsdesk"),
            ("qrd-insecure: direct IP connection to bobsdesk is not encrypted; asking", "bobsdesk"),
            ("qrd-insecure: end-to-end encryption with bobsdesk could not be verified", "bobsdesk"),
            ("qrd-insecure: Relay connection to bobsdesk: continued", "bobsdesk"),
            ("qrd_lan: new device bobsdesk at 192.0.2.7:1, asking", "bobsdesk"),
            ("qrd_lan: device bobsdesk pinned", "bobsdesk"),
            ("qrd_lan: 192.0.2.7:1 (ID bobsdesk) presented key x", "bobsdesk"),
            ("qrd_lan: the server's key for bobsdesk (x) differs", "bobsdesk"),
            ("clipboard relay: not forwarding from bobsdesk: loop", "bobsdesk"),
            ("Ignored unsolicited SwitchBack from bobsdesk", "bobsdesk"),
            ("keyboard mode of bobsdesk moved from legacy to map (old default)", "bobsdesk"),
            ("wake bobsdesk: 3 packet(s) sent from this machine", "bobsdesk"),
            ("wol bobsdesk: 3 packet(s) sent via LAN discovery", "bobsdesk"),
            ("Generated id bobsdesk", "bobsdesk"),
            ("Generated new keypair for id: bobsdesk", "bobsdesk"),
            ("id updated from bobsdesk to bobsdesk2", "bobsdesk"),
            ("Session bobsdesk start, use texture render: true", "bobsdesk"),
            ("refused a session to this device's own id bobsdesk (type x)", "bobsdesk"),
            ("Failed to load peer config 'bobsdesk': x", "bobsdesk"),
            ("Failed to load config '/home/x/.config/qrdesk/peers/bobsdesk.toml': x", "bobsdesk"),
        ] {
            let bad: Vec<_> = bad.split('|').collect();
            // As it stands in the log, and with more entries around it.
            let head = "[2026-12-20 10:11:12.123456 +08:00] INFO [src/x.rs:9] ";
            let text = format!("{head}a\n{head}{line}\n{head}b\n");
            let out = s.scrub(&text);
            let got = out.lines().nth(1).unwrap();
            let got = got.strip_prefix(head).unwrap().to_lowercase();
            for b in bad {
                let found = got.split("[removed]").any(|p| match b {
                    "q" => p.contains('q'),
                    b => p.contains(b),
                });
                assert!(!found, "{b:?} in {got:?}");
            }
            assert_eq!(s.leak(&out), None, "{out}");
            assert!(out.ends_with(&format!("{head}b\n")), "{out}");
        }
    }

    #[test]
    fn qrd_scrub_what_helps_stays() {
        let s = scrubber(&[]);
        for line in [
            "#5 log-out failed: x",
            "waited for 12345 ms, resized by 123456 bytes",
            "new send: <2 folder(s), 12 characters .pdf>, id: 3",
            "Job 3: file 7 <0 folder(s), 5 characters> not written: Permission denied",
            "receive close reason: \"Closed manually by the peer\"",
            "start --server with user root",
            "xrandr /usr/bin/xrandr, /etc/gdm3/custom.conf, /run/user/1000/bus, /dev/dri/card0",
            "Started ipc server at path: /tmp/QRDesk-501/ipc",
            "GET /api/heartbeat, and/or 1/2 / 3",
        ] {
            same(&s, line);
        }
        let out = s.scrub("#5 authorized without password: same address-book account as 7654321");
        assert!(
            out.starts_with("#5 authorized without password: same address-book account as DEV-"),
            "{out}"
        );
        let out = gone(&s, "GET /api/devices/bobsdesk/x now", &["bobsdesk"]);
        assert_eq!(out, "GET /api/devices/[removed] now");
    }

    #[test]
    fn qrd_scrub_the_time_of_an_entry() {
        let t = entry_time("[2026-12-20 10:11:12.123456 +08:00] INFO x");
        assert_eq!(t.as_deref(), Some("2026-12-20 10:11:12 +08:00"));
        let t = entry_time("[2026-12-20 10:11:12] x");
        assert_eq!(t.as_deref(), Some("2026-12-20 10:11:12"));
        for bad in [
            "",
            "x",
            "[2026-12-20 1] x",
            "[2026-12-20 10:11:12 bob] x",
            "é[2026",
        ] {
            assert_eq!(entry_time(bad), None, "{bad}");
        }
    }

    /// Every hour of every month: the time in the name of a log is not an address.
    #[test]
    fn qrd_scrub_times_are_no_addresses() {
        let s = scrubber(&[]);
        for month in 1..=12 {
            for day in 1..=31 {
                for hour in 0..24 {
                    let minute = (day * 7 + hour) % 60;
                    let t = format!("2026-{month:02}-{day:02}_{hour:02}-{minute:02}-{minute:02}");
                    same(&s, &format!("  logs/server/{t}.log (5 bytes)"));
                }
            }
        }
        same(&s, "r2026-12-20_10-11-12.restart-0001.log");
        same(&s, "server/2026-12-20_10-11-12-0001-2.log");
        // An address beside a time is still one.
        gone(&s, "2026-12-20_10-11-12 192-0-2-7", &["192-0"]);
        gone(&s, "at 12-20-10-11.isp", &["12-20"]);
    }

    #[test]
    fn qrd_scrub_masked_addresses() {
        let s = scrubber(&[]);
        for t in [
            "2001:db8:4a3::x",
            "2001:db8:0::x connected",
            "to 2001:db8:4a3::x (path 3)",
            "2001:db8:4a3:*",
            "2001:db8:4a3:...",
            "2001:db8:4a3::/48",
            "2001:db8:4a3/48",
            "2001:db8::/32",
            "fd12:3456:789a::x",
            "::ffff:192.0.2.x",
            "192.0.2.0/24",
        ] {
            assert!(s.leak(t).is_some(), "{t}");
            gone(&s, t, &["2001", "db8", "4a3", "3456", "192.0"]);
        }
        same(&s, "[src/a.rs:9] at 10:11:12: dead::x, std::fs::x");
    }

    #[test]
    fn qrd_scrub_short_chinese_names() {
        let s = scrubber(&[(Class::Name, "李四"), (Class::Name, "bob")]);
        let out = gone(&s, "已连接李四的电脑, x李四", &["李四"]);
        assert_eq!(out.matches(&s.code("NAME", "李四")).count(), 2);
        assert_eq!(s.context_only(), 1);
    }

    #[test]
    fn qrd_scrub_an_open_quote_ends_with_its_entry() {
        let s = scrubber(&[]);
        let text = "[2026-12-23 1] a\n[2026-12-23 2] password: \"abc\nhunter2\n\
                    [2026-12-23 3] b\n[2026-12-23 4] name: 'x\n[2026-12-23 5] c\n";
        let out = gone(&s, text, &["abc", "hunter2"]);
        for keep in ["1] a\n", "3] b\n", "5] c\n"] {
            assert!(out.contains(keep), "{out}");
        }
        let c = s.scrub_checked(text, 1, &|_| true).unwrap();
        assert_eq!((c.text, c.left_out), (out, 0));
    }

    #[test]
    fn qrd_scrub_checked_is_the_same_with_many_threads() {
        let s = scrubber(&[]);
        let text: String = (0..3000)
            .map(|i| format!("[2026-12-23 10:11:12.1 +08:00] INFO {i} to 987654321\n"))
            .collect();
        let bytes = std::sync::atomic::AtomicUsize::new(0);
        let count = |n| {
            bytes.fetch_add(n, Ordering::Relaxed);
            true
        };
        let one = s.scrub_checked(&text, 1, &count).unwrap();
        assert_eq!(bytes.load(Ordering::Relaxed), text.len());
        assert_eq!(one.text, s.scrub(&text));
        assert_eq!(s.scrub_checked(&text, 5, &count).unwrap(), one);
        // It stops in the middle of a text.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let stop = |_| calls.fetch_add(1, Ordering::Relaxed) < 3;
        assert_eq!(s.scrub_checked(&text, 1, &stop), None);
        assert!(calls.load(Ordering::Relaxed) < 100);
        assert_eq!(s.scrub_checked("", 4, &count).unwrap(), Checked::default());
    }

    #[test]
    fn qrd_scrub_json_stays_json() {
        let s = scrubber(&[]);
        let v = serde_json::json!({
            "id": ID, "version": "1.0.0", "build": 81, "platform": "macos",
            "exits": {"list": [{"at": 1_766_480_000, "up_secs": 1_234_567_890, "kind": "crash"}]},
            "bw_bps": 987_123_456, "number": 123_456_789, "ratio": 0.987654322,
            "peer": "bobsdesk", "device_id": 7_654_321, "password": "hunter2", "token": true,
            "user": "bob", "text": "to 192.0.2.7, \"quoted\"\nand password: \"open",
            "2001:db8::7": 1, "list": ["rs.example.com", null], "error": "x 2001:db8:4a3::x",
        });
        let out = s.scrub_json(&v);
        let text = serde_json::to_string_pretty(&out).unwrap();
        assert_eq!(serde_json::from_str::<Json>(&text).unwrap(), out);
        for bad in [
            ID,
            "123456789,",
            "bobsdesk",
            "7654321,",
            "hunter2",
            "bob",
            "192.0",
            "open",
            "2001",
            "example",
        ] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
        assert_eq!(out["exits"], v["exits"]);
        for same in ["version", "build", "platform", "bw_bps", "token", "ratio"] {
            assert_eq!(out[same], v[same]);
        }
        assert_eq!(out["id"], s.device(ID));
        assert_eq!(out["user"], s.code("NAME", "bob"));
    }
}
