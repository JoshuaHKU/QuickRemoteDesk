//! App entry password: the desktop main window asks for a local password when it starts.
//!
//! It protects the GUI on this computer only and encrypts nothing; the background service and
//! the host's connection window are not affected. Anyone who can write this user's files can
//! remove it. All rules are enforced here (Dart only displays them). The state is kept in a file
//! of its own in this user's config directory (`<APP_NAME>_applock.json`); a damaged file keeps
//! the window locked.
//!
//! 进入密码（app entry password）：桌面主窗口启动后先验证本地密码。
//!
//! 只保护本机 GUI，不加密任何数据；后台服务与被控端提示窗不受影响。能改写本用户文件的人
//! 可以把它去掉。规则全部在这里执行（Dart 只负责显示），状态存在本用户配置目录下的
//! 独立文件里（`<APP_NAME>_applock.json`）；文件损坏时保持锁定。

use hbb_common::{log, serde_json, sodiumoxide::crypto::pwhash::argon2id13};
use serde_derive::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use zeroize::Zeroize;

/// Wrong passwords in a row before the lock engages.
pub const MAX_FAILS: u32 = 5;
/// How long the lock lasts once engaged, in seconds.
pub const LOCK_SECS: i64 = 600;
/// Shortest accepted password, in characters (not bytes).
pub const MIN_LEN: usize = 4;

/// Persisted lock state; an empty `hash` means no password is set.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// Argon2id hash string; empty when disabled, `"!"` for an unreadable file.
    #[serde(default)]
    pub hash: String,
    /// Consecutive wrong attempts since the last success or lock.
    #[serde(default)]
    pub fails: u32,
    /// Unix seconds until which every attempt is refused; 0 when not locked.
    #[serde(default)]
    pub locked_until: i64,
}

impl State {
    /// Whether a password is set.
    pub fn enabled(&self) -> bool {
        !self.hash.is_empty()
    }
}

/// Result of a verify/set/disable attempt, reported to Dart as JSON.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Outcome {
    /// The attempt succeeded.
    pub ok: bool,
    /// Attempts left before the lock engages (0 while locked).
    pub fails_left: u32,
    /// Seconds until the lock lifts; 0 when not locked.
    pub locked_remaining_secs: i64,
    /// "wrong" | "locked" | "too_short" | "hash_failed" | "save_failed"
    pub error: Option<&'static str>,
}

impl Outcome {
    /// JSON for Dart; `error` is `""` on success.
    pub fn to_json(&self) -> String {
        serde_json::json!({
            "ok": self.ok,
            "fails_left": self.fails_left,
            "locked_remaining_secs": self.locked_remaining_secs,
            "error": self.error.unwrap_or(""),
        })
        .to_string()
    }
}

/// Argon2id (interactive limits) hash of `pw` as a string without the
/// trailing NULs; None if hashing fails.
///
/// `pw` 的 Argon2id 散列字符串（已去掉末尾的 NUL）；失败时为 `None`，此时不得保存。
pub fn hash_password(pw: &[u8]) -> Option<String> {
    let _ = hbb_common::sodiumoxide::init();
    let hp = argon2id13::pwhash(
        pw,
        argon2id13::OPSLIMIT_INTERACTIVE,
        argon2id13::MEMLIMIT_INTERACTIVE,
    )
    .ok()?;
    let s = std::str::from_utf8(hp.as_ref()).ok()?;
    Some(s.trim_end_matches('\0').to_owned())
}

/// Whether `pw` matches `hash` (as made by [`hash_password`]). Empty,
/// oversized or malformed hashes (such as the `"!"` placeholder) never match.
///
/// `pw` 是否与 `hash` 相符。空的、过长的或格式不对的散列（例如占位的 `"!"`）一律不符。
pub fn verify_hash(hash: &str, pw: &[u8]) -> bool {
    let mut buf = [0u8; argon2id13::HASHEDPASSWORDBYTES];
    let b = hash.as_bytes();
    if b.is_empty() || b.len() >= buf.len() {
        return false;
    }
    buf[..b.len()].copy_from_slice(b);
    match argon2id13::HashedPassword::from_slice(&buf) {
        Some(hp) => argon2id13::pwhash_verify(&hp, pw),
        None => false,
    }
}

/// Remaining lock seconds. Clamps a lock pushed too far ahead by a clock
/// rollback, and clears an expired one.
///
/// 剩余的锁定秒数。系统时钟被往回调时，把锁定时长限制在 [`LOCK_SECS`] 以内；已过期的清掉。
pub fn locked_remaining(s: &mut State, now: i64) -> i64 {
    if s.locked_until - now > LOCK_SECS {
        s.locked_until = now + LOCK_SECS;
    }
    if s.locked_until > now {
        s.locked_until - now
    } else {
        s.locked_until = 0;
        0
    }
}

fn fails_left(s: &State) -> u32 {
    MAX_FAILS.saturating_sub(s.fails)
}

/// Checks `pw` against the stored hash, counting failures. Refuses without
/// touching the hash while locked.
///
/// 核对 `pw` 并累计失败次数。锁定期间直接拒绝，不核对密码，因此输对也没用。
pub fn check(s: &mut State, pw: &[u8], now: i64) -> Outcome {
    let remaining = locked_remaining(s, now);
    if remaining > 0 {
        return Outcome {
            ok: false,
            fails_left: 0,
            locked_remaining_secs: remaining,
            error: Some("locked"),
        };
    }
    if !s.enabled() {
        return Outcome {
            ok: true,
            fails_left: MAX_FAILS,
            ..Default::default()
        };
    }
    if verify_hash(&s.hash, pw) {
        s.fails = 0;
        s.locked_until = 0;
        return Outcome {
            ok: true,
            fails_left: MAX_FAILS,
            ..Default::default()
        };
    }
    s.fails += 1;
    if s.fails >= MAX_FAILS {
        s.fails = 0;
        s.locked_until = now + LOCK_SECS;
        return Outcome {
            ok: false,
            fails_left: 0,
            locked_remaining_secs: LOCK_SECS,
            error: Some("locked"),
        };
    }
    Outcome {
        ok: false,
        fails_left: fails_left(s),
        locked_remaining_secs: 0,
        error: Some("wrong"),
    }
}

/// Enables the lock or changes the password; needs `old` when enabled.
///
/// 启用或修改密码；已启用时必须给出旧密码，失败与验证共用同一个计数。
pub fn set(s: &mut State, old: &[u8], new: &str, now: i64) -> Outcome {
    let remaining = locked_remaining(s, now);
    if remaining > 0 {
        return check(s, old, now);
    }
    if new.chars().count() < MIN_LEN {
        return Outcome {
            ok: false,
            fails_left: fails_left(s),
            error: Some("too_short"),
            ..Default::default()
        };
    }
    if s.enabled() {
        let o = check(s, old, now);
        if !o.ok {
            return o;
        }
    }
    let Some(hash) = hash_password(new.as_bytes()) else {
        return Outcome {
            ok: false,
            fails_left: fails_left(s),
            error: Some("hash_failed"),
            ..Default::default()
        };
    };
    *s = State {
        hash,
        ..Default::default()
    };
    Outcome {
        ok: true,
        fails_left: MAX_FAILS,
        ..Default::default()
    }
}

/// Turns the lock off; needs the current password.
///
/// 关闭进入密码；必须给出当前密码。
pub fn disable(s: &mut State, old: &[u8], now: i64) -> Outcome {
    let o = check(s, old, now);
    if o.ok {
        *s = State::default();
    }
    o
}

/// Lock status for Dart: enabled, unlocked (this process, or no password),
/// remaining lock seconds and attempts left.
pub fn status_json(s: &mut State, now: i64, unlocked: bool) -> String {
    let remaining = locked_remaining(s, now);
    serde_json::json!({
        "enabled": s.enabled(),
        "unlocked": unlocked || !s.enabled(),
        "locked_remaining_secs": remaining,
        "fails_left": if remaining > 0 { 0 } else { fails_left(s) },
    })
    .to_string()
}

// ---- persistence -----------------------------------------------------------

/// A file that exists but cannot be read keeps the lock on (fail closed);
/// only a missing file means "no password".
///
/// 文件存在但读不出来时保持锁定；只有文件不存在才表示“没有密码”。
pub fn load_from(path: &Path) -> State {
    // Doc 29c C-18: say where the file is, so it can be removed by hand
    // (installation and operations manual 09); there is no way around it in
    // the GUI on purpose.
    let corrupt = |why: String| {
        log::error!(
            "qrd_app_lock: {} is unreadable ({why}); the app stays locked until it is repaired or removed",
            path.display()
        );
        corrupt_state()
    };
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| corrupt(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
        Err(e) => corrupt(e.to_string()),
    }
}

/// A state no password can match, so a damaged file keeps the GUI locked.
///
/// 损坏的文件视为任何密码都不匹配的状态，界面保持锁定。
fn corrupt_state() -> State {
    State {
        hash: "!".to_owned(),
        ..Default::default()
    }
}

/// Writes `s` atomically (temp file + rename, 0600 on unix); a disabled state
/// deletes the file instead. Returns false on any I/O error.
///
/// 原子写入（临时文件加改名，unix 上权限 0600）；关闭状态则删除文件。任何 I/O 错误都返回
/// `false`。
pub fn save_to(path: &Path, s: &State) -> bool {
    if !s.enabled() {
        return match std::fs::remove_file(path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
    }
    let Ok(text) = serde_json::to_string(s) else {
        return false;
    };
    // QRD (doc 29c C-14): per process, so two processes saving at once
    // do not write into one temp file.
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&tmp, text.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        log::error!("app lock: failed to save state: {e}");
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

// ---- process glue (used by flutter_ffi) -------------------------------------

static UNLOCKED: AtomicBool = AtomicBool::new(false);
static IO: Mutex<()> = Mutex::new(());

/// Own file rather than a LocalConfig key: every process stores its whole
/// LocalConfig copy, so a stale writer could silently drop the password.
fn state_path() -> PathBuf {
    let name = format!(
        "{}_applock.json",
        hbb_common::config::APP_NAME.read().unwrap()
    );
    hbb_common::config::Config::path(name)
}

fn now() -> i64 {
    hbb_common::get_time() / 1000
}

/// Loads the state, runs `f`, and saves if it changed, all under `IO`. A
/// successful outcome turns into `save_failed` if the change cannot be saved.
///
/// 在 `IO` 锁内读取状态、执行 `f`、有变化就保存。保存失败时，原本成功的结果改报 `save_failed`，
/// 免得界面以为已生效。
fn with_state<F: FnOnce(&mut State) -> Outcome>(f: F) -> Outcome {
    let _g = IO.lock().unwrap();
    let path = state_path();
    let mut s = load_from(&path);
    let before = s.clone();
    let mut o = f(&mut s);
    if s != before && !save_to(&path, &s) && o.ok {
        o = Outcome {
            ok: false,
            fails_left: fails_left(&s),
            error: Some("save_failed"),
            ..Default::default()
        };
    }
    o
}

/// Whether this user has an entry password set.
pub fn enabled() -> bool {
    let _g = IO.lock().unwrap();
    load_from(&state_path()).enabled()
}

/// Whether the GUI may proceed: unlocked in this process, or no password set.
pub fn is_unlocked() -> bool {
    UNLOCKED.load(Ordering::SeqCst) || !enabled()
}

/// [`status_json`] for the stored state.
pub fn status() -> String {
    let _g = IO.lock().unwrap();
    let mut s = load_from(&state_path());
    status_json(&mut s, now(), UNLOCKED.load(Ordering::SeqCst))
}

/// Checks `pw`, persists the failure count, and unlocks this process on
/// success. Returns [`Outcome`] JSON; `pw` is wiped.
///
/// 核对 `pw`，保存失败次数，成功则解锁本进程。返回 [`Outcome`] 的 JSON；`pw` 会被抹掉。
pub fn verify(mut pw: String) -> String {
    let o = with_state(|s| check(s, pw.as_bytes(), now()));
    pw.zeroize();
    if o.ok {
        UNLOCKED.store(true, Ordering::SeqCst);
    }
    o.to_json()
}

/// Enables the lock or changes the password (`old` is ignored when none is
/// set) and unlocks this process on success. Returns [`Outcome`] JSON; both
/// strings are wiped.
///
/// 启用或修改密码，成功后解锁本进程。返回 [`Outcome`] 的 JSON；两个字符串都会被抹掉。
pub fn set_password(mut old: String, mut new: String) -> String {
    let o = with_state(|s| set(s, old.as_bytes(), &new, now()));
    old.zeroize();
    new.zeroize();
    if o.ok {
        UNLOCKED.store(true, Ordering::SeqCst);
    }
    o.to_json()
}

/// Removes the password after checking `old`. Returns [`Outcome`] JSON; `old`
/// is wiped.
///
/// 核对 `old` 后去掉密码。返回 [`Outcome`] 的 JSON；`old` 会被抹掉。
pub fn disable_password(mut old: String) -> String {
    let o = with_state(|s| disable(s, old.as_bytes(), now()));
    old.zeroize();
    o.to_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_800_000_000;

    fn enabled_state(pw: &str) -> State {
        State {
            hash: hash_password(pw.as_bytes()).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn hash_verify_roundtrip() {
        let start = std::time::Instant::now();
        let h = hash_password(b"secret-1").unwrap();
        let took = start.elapsed();
        println!("argon2id13 interactive hash took {:?}", took);
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_hash(&h, b"secret-1"));
        assert!(!verify_hash(&h, b"secret-2"));
        assert!(!verify_hash("", b""));
        assert!(!verify_hash("!", b""));
        assert_ne!(h, hash_password(b"secret-1").unwrap(), "salted");
    }

    #[test]
    fn wrong_password_counts() {
        let mut s = enabled_state("abcd");
        let o = check(&mut s, b"nope", T0);
        assert!(!o.ok);
        assert_eq!(o.error, Some("wrong"));
        assert_eq!(o.fails_left, 4);
        assert_eq!(s.fails, 1);
        let o = check(&mut s, b"nope", T0 + 1);
        assert_eq!(o.fails_left, 3);
    }

    #[test]
    fn fifth_failure_locks_600s() {
        let mut s = enabled_state("abcd");
        for i in 0..4 {
            assert_eq!(check(&mut s, b"x", T0 + i).error, Some("wrong"));
        }
        let o = check(&mut s, b"x", T0 + 10);
        assert_eq!(o.error, Some("locked"));
        assert_eq!(o.locked_remaining_secs, LOCK_SECS);
        assert_eq!(s.fails, 0);
        assert_eq!(s.locked_until, T0 + 10 + LOCK_SECS);
    }

    #[test]
    fn locked_refuses_right_password() {
        let mut s = enabled_state("abcd");
        s.locked_until = T0 + 100;
        let o = check(&mut s, b"abcd", T0);
        assert!(!o.ok);
        assert_eq!(o.error, Some("locked"));
        assert_eq!(o.locked_remaining_secs, 100);
        assert_eq!(s.locked_until, T0 + 100);
    }

    #[test]
    fn unlock_after_expiry() {
        let mut s = enabled_state("abcd");
        s.locked_until = T0 + 100;
        assert!(check(&mut s, b"abcd", T0 + 100).ok);
        assert_eq!(s.locked_until, 0);
        s.locked_until = T0;
        let o = check(&mut s, b"bad", T0 + 1);
        assert_eq!(o.error, Some("wrong"));
        assert_eq!(o.fails_left, 4);
    }

    #[test]
    fn success_resets_counter() {
        let mut s = enabled_state("abcd");
        for i in 0..4 {
            check(&mut s, b"x", T0 + i);
        }
        assert_eq!(s.fails, 4);
        assert!(check(&mut s, b"abcd", T0 + 5).ok);
        assert_eq!(s.fails, 0);
        assert_eq!(check(&mut s, b"x", T0 + 6).fails_left, 4);
    }

    #[test]
    fn clock_rollback_clamped() {
        let mut s = enabled_state("abcd");
        s.locked_until = T0 + 100_000;
        assert_eq!(locked_remaining(&mut s, T0), LOCK_SECS);
        assert_eq!(s.locked_until, T0 + LOCK_SECS);
        let o = check(&mut s, b"abcd", T0 + 1);
        assert_eq!(o.locked_remaining_secs, LOCK_SECS - 1);
    }

    #[test]
    fn set_enables_and_requires_old_when_enabled() {
        let mut s = State::default();
        assert_eq!(set(&mut s, b"", "abc", T0).error, Some("too_short"));
        assert!(!s.enabled());
        assert!(set(&mut s, b"", "abcd", T0).ok);
        assert!(s.enabled());
        let o = set(&mut s, b"wrong", "efgh", T0);
        assert_eq!(o.error, Some("wrong"));
        assert!(verify_hash(&s.hash, b"abcd"));
        assert!(set(&mut s, b"abcd", "efgh", T0).ok);
        assert!(verify_hash(&s.hash, b"efgh"));
        assert!(!verify_hash(&s.hash, b"abcd"));
        // too_short is a typo, not a guess
        assert_eq!(set(&mut s, b"wrong", "ab", T0).error, Some("too_short"));
        assert_eq!(s.fails, 0);
        // character count, not bytes
        let mut s2 = State::default();
        assert_eq!(set(&mut s2, b"", "密码", T0).error, Some("too_short"));
        assert!(set(&mut s2, b"", "进入密码", T0).ok);
    }

    #[test]
    fn disable_requires_old() {
        let mut s = enabled_state("abcd");
        let o = disable(&mut s, b"nope", T0);
        assert_eq!(o.error, Some("wrong"));
        assert!(s.enabled());
        assert!(disable(&mut s, b"abcd", T0).ok);
        assert_eq!(s, State::default());
    }

    #[test]
    fn set_and_disable_failures_share_lockout() {
        let mut s = enabled_state("abcd");
        check(&mut s, b"x", T0);
        check(&mut s, b"x", T0);
        set(&mut s, b"x", "newpw", T0);
        disable(&mut s, b"x", T0);
        assert_eq!(s.fails, 4);
        let o = disable(&mut s, b"x", T0);
        assert_eq!(o.error, Some("locked"));
        // locked: even the right password is refused by set and disable
        assert_eq!(set(&mut s, b"abcd", "newpw", T0 + 1).error, Some("locked"));
        assert_eq!(disable(&mut s, b"abcd", T0 + 1).error, Some("locked"));
        assert!(s.enabled());
    }

    #[test]
    fn status_reports_lock() {
        let mut s = enabled_state("abcd");
        s.fails = 2;
        let v: serde_json::Value = serde_json::from_str(&status_json(&mut s, T0, false)).unwrap();
        assert_eq!(v["enabled"], true);
        assert_eq!(v["unlocked"], false);
        assert_eq!(v["fails_left"], 3);
        s.locked_until = T0 + 30;
        let v: serde_json::Value = serde_json::from_str(&status_json(&mut s, T0, false)).unwrap();
        assert_eq!(v["locked_remaining_secs"], 30);
        assert_eq!(v["fails_left"], 0);
        let mut d = State::default();
        let v: serde_json::Value = serde_json::from_str(&status_json(&mut d, T0, false)).unwrap();
        assert_eq!(v["unlocked"], true);
    }

    #[test]
    fn file_store_roundtrip_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("qrd_app_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("applock.json");
        assert_eq!(load_from(&path), State::default());
        let s = State {
            hash: "h".to_owned(),
            fails: 3,
            locked_until: T0,
        };
        assert!(save_to(&path, &s));
        assert_eq!(load_from(&path), s);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "garbage").unwrap();
        let c = load_from(&path);
        assert!(c.enabled());
        assert!(!check(&mut c.clone(), b"", T0).ok);
        assert!(save_to(&path, &State::default()));
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
