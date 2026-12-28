use crate::AlarmAuditType;
use hbb_common::get_time;
#[cfg(target_os = "windows")]
use hbb_common::tokio::sync::{Mutex as TokioMutex, OwnedMutexGuard};
#[cfg(target_os = "windows")]
use std::sync::Arc;
use std::{collections::HashMap, sync::Mutex};

/// Failures of one address or IPv6 prefix: (minute of the last failure, failures in that
/// minute, failures in all).
///
/// 一个地址或一段 IPv6 前缀的失败记录：（最近一次失败的分钟数，该分钟内的次数，总次数）。
pub(crate) type FailureEntry = (i32, i32, i32);

/// Failures in all before an address has to wait.
///
/// 同一地址累计失败超过这个数，就要等待。
pub(crate) const FAILURES_BEFORE_COOLDOWN: i32 = 30;
/// Failures within one clock minute before it has to wait for the next minute.
///
/// 同一分钟内失败超过这个数，要等到下一分钟。
const FAILURES_PER_MINUTE: i32 = 6;
/// The first wait; it doubles with every further failure, up to the maximum.
///
/// 第一次等待的分钟数；之后每错一次加倍，直到上限。
const COOLDOWN_BASE_MINUTES: i32 = 10;
const COOLDOWN_MAX_MINUTES: i32 = 4 * 60;
/// Without a failure for this long, the count starts over.
///
/// 这么久没有再失败，就从头计数。
const FAILURE_FORGET_MINUTES: i32 = 24 * 60;
/// With this many entries, those that are out of date are dropped.
///
/// 记录达到这么多时，清掉已过期的。
const SWEEP_ABOVE: usize = 10_000;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum LoginLimit {
    /// May try. / 可以尝试。
    Open,
    /// Too many failures in all; the proof is not even looked at for `minutes` more.
    /// `by_prefix`: because of the IPv6 prefix, not the address itself.
    ///
    /// 累计失败过多，还要等 `minutes` 分钟，期间不看任何证明。`by_prefix` 表示是 IPv6 前缀超限，
    /// 不是地址本身。
    Cooling { minutes: i32, by_prefix: bool },
    /// Too many failures in this minute. / 这一分钟内失败过多。
    NextMinute,
}

/// How long to wait after the last of `total` failures, when `limit` of them are free.
///
/// 允许 `limit` 次失败时，第 `total` 次失败之后要等多少分钟。
fn cooldown_minutes(total: i32, limit: i32) -> i32 {
    let over = total.saturating_sub(limit);
    if over <= 0 {
        return 0;
    }
    // 2^5 is already over the maximum. / 2^5 已超过上限。
    (COOLDOWN_BASE_MINUTES << (over - 1).min(5)).min(COOLDOWN_MAX_MINUTES)
}

/// Minutes left at minute `now`, 0 = may try. An entry knows only the minute of the last
/// failure, so one minute is added: the wait is never shorter than stated.
///
/// 在第 `now` 分钟时还要等多久，0 表示可以尝试。记录只精确到分钟，所以多加 1 分钟，实际等待不会
/// 比规定的短。
fn cooldown_left(entry: FailureEntry, limit: i32, now: i32) -> i32 {
    let wait = cooldown_minutes(entry.2, limit);
    if wait == 0 {
        return 0;
    }
    wait.saturating_add(1)
        .saturating_sub(now.saturating_sub(entry.0))
        .max(0)
}

/// The entry as it counts at minute `now`: forgotten after a quiet day. When the clock was set
/// back, the last failure counts as just now, so the wait starts over; otherwise the entry
/// would lock the address until the clock has caught up.
///
/// 在第 `now` 分钟时有效的记录：安静一天后作废。系统时间被调回时，把最近一次失败当作刚发生，
/// 重新等一遍；否则在时间追上之前会一直锁着。
fn current_entry(
    failures: &mut HashMap<String, FailureEntry>,
    key: &str,
    now: i32,
) -> FailureEntry {
    let Some(entry) = failures.get_mut(key) else {
        return (0, 0, 0);
    };
    if entry.0 > now {
        entry.0 = now;
    }
    if now.saturating_sub(entry.0) >= FAILURE_FORGET_MINUTES {
        failures.remove(key);
        return (0, 0, 0);
    }
    *entry
}

/// Whether `ip` may try again at minute `now`, and its own entry, which `update_failure` wants
/// back. `prefixes` are the IPv6 blocks it is in, each with its own limit. If several of them
/// are over the limit, the longest wait counts.
///
/// `ip` 在第 `now` 分钟能否再试，以及它自己的记录（之后交回 `update_failure`）。`prefixes` 是它
/// 所在的 IPv6 网段，各有上限；有几项超限时，按最长的等待算。
pub(crate) fn check_login_failures(
    failures: &mut HashMap<String, FailureEntry>,
    ip: &str,
    prefixes: &[(String, i32)],
    now: i32,
) -> (FailureEntry, LoginLimit) {
    let entry = current_entry(failures, ip, now);
    let own = cooldown_left(entry, FAILURES_BEFORE_COOLDOWN, now);
    let shared = prefixes
        .iter()
        .map(|(prefix, limit)| cooldown_left(current_entry(failures, prefix, now), *limit, now))
        .max()
        .unwrap_or(0);
    let limit = if own > 0 || shared > 0 {
        LoginLimit::Cooling {
            minutes: own.max(shared),
            by_prefix: shared > own,
        }
    } else if now == entry.0 && entry.1 > FAILURES_PER_MINUTE {
        LoginLimit::NextMinute
    } else {
        LoginLimit::Open
    };
    (entry, limit)
}

/// Counts one more failure of `key`. / 给 `key` 再记一次失败。
pub(crate) fn count_failure(failures: &mut HashMap<String, FailureEntry>, key: &str, now: i32) {
    // Otherwise an entry only goes away when the same address comes back.
    // 否则只有同一地址再来时，过期的记录才会被删掉。
    if failures.len() >= SWEEP_ABOVE {
        failures.retain(|_, e| now.saturating_sub(e.0) < FAILURE_FORGET_MINUTES);
    }
    let (minute, in_minute, total) = current_entry(failures, key, now);
    let in_minute = if minute == now { in_minute } else { 0 };
    failures.insert(
        key.to_owned(),
        (now, in_minute.saturating_add(1), total.saturating_add(1)),
    );
}

const OS_CREDENTIAL_LOGIN_TOTAL_IDLE_RESET_MS: i64 = 120 * 60 * 1_000;
const OS_CREDENTIAL_LOGIN_BACKOFF_BASE_SECONDS: i64 = 15;
const OS_CREDENTIAL_LOGIN_BACKOFF_MAX_SECONDS: i64 = 30 * 60;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum FailureScope {
    Default,
    TerminalOsLogin,
}

pub(crate) struct OsCredentialPolicyDecision {
    pub allowed: bool,
    pub login_error: Option<String>,
    pub audit: Option<AlarmAuditType>,
}

#[derive(Copy, Clone, Debug, Default)]
struct OsCredentialFailureState {
    total_failures: i32,
    backoff_until_ms: Option<i64>,
    last_failure_ms: Option<i64>,
}

lazy_static::lazy_static! {
    static ref OS_CREDENTIAL_LOGIN_FAILURE_STATE: Mutex<OsCredentialFailureState> =
        Mutex::new(OsCredentialFailureState::default());
}

#[cfg(target_os = "windows")]
lazy_static::lazy_static! {
    static ref OS_CREDENTIAL_LOGIN_MUTEX: Arc<TokioMutex<()>> = Arc::new(TokioMutex::new(()));
}

fn is_os_credential_scope(scope: FailureScope) -> bool {
    matches!(scope, FailureScope::TerminalOsLogin)
}

fn state_for_os_credential_scope(
    scope: FailureScope,
) -> Option<&'static Mutex<OsCredentialFailureState>> {
    if is_os_credential_scope(scope) {
        Some(&OS_CREDENTIAL_LOGIN_FAILURE_STATE)
    } else {
        None
    }
}

fn backoff_audit_type_for_scope(scope: FailureScope) -> Option<AlarmAuditType> {
    match scope {
        FailureScope::TerminalOsLogin => Some(AlarmAuditType::TerminalOsLoginBackoff),
        FailureScope::Default => None,
    }
}

/// Two free failures, then the wait doubles with each one, up to the maximum.
///
/// 前两次失败不等待，之后每次加倍，直到上限。
fn os_credential_login_backoff_seconds(total_failures: i32) -> i64 {
    if total_failures <= 2 {
        return 0;
    }
    let exp = (total_failures - 3).min(7);
    let seconds = OS_CREDENTIAL_LOGIN_BACKOFF_BASE_SECONDS * (1_i64 << exp);
    seconds.min(OS_CREDENTIAL_LOGIN_BACKOFF_MAX_SECONDS)
}

fn normalize_backoff(state: &mut OsCredentialFailureState, now_ms: i64) {
    if let Some(until_ms) = state.backoff_until_ms {
        if until_ms <= now_ms {
            state.backoff_until_ms = None;
        }
    }
}

/// Failures are forgotten after a quiet period.
///
/// 一段时间没有失败后清零。
fn reset_totals_on_idle(state: &mut OsCredentialFailureState, now_ms: i64) {
    if let Some(last_ms) = state.last_failure_ms {
        if now_ms.saturating_sub(last_ms) >= OS_CREDENTIAL_LOGIN_TOTAL_IDLE_RESET_MS {
            state.total_failures = 0;
            state.backoff_until_ms = None;
            state.last_failure_ms = None;
        }
    }
}

fn allow_decision() -> OsCredentialPolicyDecision {
    OsCredentialPolicyDecision {
        allowed: true,
        login_error: None,
        audit: None,
    }
}

fn block_decision(
    login_error: String,
    alarm_type: Option<AlarmAuditType>,
) -> OsCredentialPolicyDecision {
    OsCredentialPolicyDecision {
        allowed: false,
        login_error: Some(login_error),
        audit: alarm_type,
    }
}

pub(crate) fn evaluate_os_credential_policy(
    scope: FailureScope,
    now_ms: i64,
) -> OsCredentialPolicyDecision {
    if !is_os_credential_scope(scope) {
        return allow_decision();
    }
    let Some(state_mutex) = state_for_os_credential_scope(scope) else {
        return allow_decision();
    };
    let mut state = state_mutex.lock().unwrap();
    reset_totals_on_idle(&mut state, now_ms);
    normalize_backoff(&mut state, now_ms);

    if let Some(until_ms) = state.backoff_until_ms {
        let remaining_ms = (until_ms - now_ms).max(0);
        let remaining_seconds = ((remaining_ms + 999) / 1_000).max(1);
        let seconds_label = if remaining_seconds == 1 {
            "second"
        } else {
            "seconds"
        };
        block_decision(
            format!(
                "Please try again in {} {}.",
                remaining_seconds, seconds_label
            ),
            backoff_audit_type_for_scope(scope),
        )
    } else {
        allow_decision()
    }
}

pub(crate) fn record_os_credential_failure(scope: FailureScope) {
    if !is_os_credential_scope(scope) {
        return;
    }
    let Some(state_mutex) = state_for_os_credential_scope(scope) else {
        return;
    };
    let mut state = state_mutex.lock().unwrap();
    let now_ms = get_time();
    reset_totals_on_idle(&mut state, now_ms);
    normalize_backoff(&mut state, now_ms);
    state.total_failures = state.total_failures.saturating_add(1);
    state.last_failure_ms = Some(now_ms);
    let backoff_seconds = os_credential_login_backoff_seconds(state.total_failures);
    if backoff_seconds > 0 {
        state.backoff_until_ms = Some(now_ms + backoff_seconds * 1_000);
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn try_acquire_os_credential_login_gate() -> Result<OwnedMutexGuard<()>, ()> {
    OS_CREDENTIAL_LOGIN_MUTEX
        .clone()
        .try_lock_owned()
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: &str = "192.0.2.1";
    const HOUR: i32 = 60;

    /// Fails as fast as the limits allow, `n` times. Returns the minute of the last failure.
    fn fail(m: &mut HashMap<String, FailureEntry>, n: i32, mut now: i32) -> i32 {
        for _ in 0..n {
            while check_login_failures(m, IP, &[], now).1 != LoginLimit::Open {
                now += 1;
            }
            count_failure(m, IP, now);
        }
        now
    }

    fn left(m: &mut HashMap<String, FailureEntry>, now: i32) -> i32 {
        match check_login_failures(m, IP, &[], now).1 {
            LoginLimit::Cooling { minutes, .. } => minutes,
            _ => 0,
        }
    }

    /// Every try from another address, as a server under foreign control could make it look.
    #[test]
    fn qrd_browsers_are_counted_together() {
        let mut m = HashMap::new();
        let all = [("browsers".to_owned(), 100)];
        for n in 0..=100 {
            let ip = format!("203.0.113.{n}");
            let (_, limit) = check_login_failures(&mut m, &ip, &all, 1000 + n);
            assert_eq!(limit, LoginLimit::Open, "{n}");
            count_failure(&mut m, &ip, 1000 + n);
            count_failure(&mut m, "browsers", 1000 + n);
        }
        let (_, limit) = check_login_failures(&mut m, "198.51.100.1", &all, 1101);
        assert!(matches!(
            limit,
            LoginLimit::Cooling {
                by_prefix: true,
                ..
            }
        ));
        // Other controllers are not affected.
        let (_, limit) = check_login_failures(&mut m, "198.51.100.1", &[], 1101);
        assert_eq!(limit, LoginLimit::Open);
    }

    /// The defect: after 31 failures the address was refused before its password was looked
    /// at, with nothing that ever lowered the count.
    #[test]
    fn qrd_a_right_password_gets_in_again_after_the_wait() {
        let mut m = HashMap::new();
        let last = fail(&mut m, 31, 1_000_000);
        assert_eq!(left(&mut m, last), 11);
        assert_eq!(left(&mut m, last + 10), 1);
        let (entry, limit) = check_login_failures(&mut m, IP, &[], last + 11);
        assert_eq!(limit, LoginLimit::Open);
        // `update_failure` clears only addresses with an entry.
        assert_ne!(entry.0, 0);
    }

    #[test]
    fn qrd_the_wait_doubles_up_to_four_hours() {
        assert_eq!(cooldown_minutes(30, 30), 0);
        let waits: Vec<i32> = (31..39).map(|n| cooldown_minutes(n, 30)).collect();
        assert_eq!(waits, [10, 20, 40, 80, 160, 240, 240, 240]);
        assert_eq!(cooldown_minutes(i32::MAX, 30), 240);

        // One wrong try after each wait.
        let mut m = HashMap::new();
        let mut now = fail(&mut m, 31, 1_000_000);
        for expected in [20, 40, 80, 160, 240, 240] {
            now = fail(&mut m, 1, now);
            assert_eq!(left(&mut m, now), expected + 1);
        }
    }

    #[test]
    fn qrd_a_quiet_day_clears_the_count() {
        let mut m = HashMap::new();
        let last = fail(&mut m, 36, 1_000_000);
        // Not a minute earlier: the next failure still waits the maximum.
        let now = last + 24 * HOUR - 1;
        assert_eq!(check_login_failures(&mut m, IP, &[], now).0 .2, 36);
        assert_eq!(
            check_login_failures(&mut m, IP, &[], now + 1),
            ((0, 0, 0), LoginLimit::Open)
        );
        assert!(m.is_empty());
    }

    /// Guessing around the clock gets about 40 tries on the first day and 6 on later ones.
    /// Stopping for a day each time to get the free ones back gives about 31 a day.
    #[test]
    fn qrd_guesses_per_day_stay_few() {
        let mut m = HashMap::new();
        let start = 1_000_000;
        let mut per_day = vec![];
        for day in 0..3 {
            let mut n = 0;
            for now in start + day * 24 * HOUR..start + (day + 1) * 24 * HOUR {
                while check_login_failures(&mut m, IP, &[], now).1 == LoginLimit::Open {
                    count_failure(&mut m, IP, now);
                    n += 1;
                }
            }
            per_day.push(n);
        }
        assert!(per_day[0] <= 41, "{per_day:?}");
        assert!(per_day[1] <= 6 && per_day[2] <= 6, "{per_day:?}");

        // All free tries at once, then a quiet day, for 30 days.
        let mut m = HashMap::new();
        let (mut n, mut now) = (0, start);
        while now < start + 30 * 24 * HOUR {
            now = fail(&mut m, 31, now) + 24 * HOUR;
            n += 31;
        }
        assert!(n <= 31 * 30, "{n} in 30 days");
    }

    #[test]
    fn qrd_only_old_entries_are_swept() {
        let mut m = HashMap::new();
        for n in 0..SWEEP_ABOVE {
            count_failure(&mut m, &n.to_string(), if n < 5 { 2_000 } else { 100 });
        }
        count_failure(&mut m, "new", 100 + FAILURE_FORGET_MINUTES);
        assert_eq!(m.len(), 6);
        assert!(m.contains_key("0") && m.contains_key("new"));
    }

    #[test]
    fn qrd_six_a_minute_still_holds() {
        let mut m = HashMap::new();
        for _ in 0..7 {
            assert_eq!(
                check_login_failures(&mut m, IP, &[], 500).1,
                LoginLimit::Open
            );
            count_failure(&mut m, IP, 500);
        }
        assert_eq!(
            check_login_failures(&mut m, IP, &[], 500).1,
            LoginLimit::NextMinute
        );
        assert_eq!(
            check_login_failures(&mut m, IP, &[], 501).1,
            LoginLimit::Open
        );
    }

    #[test]
    fn qrd_ipv6_prefixes_wait_too() {
        let mut m = HashMap::new();
        let prefixes = [("p64".to_owned(), 60), ("p48".to_owned(), 100)];
        // Many addresses of one block: none of them is over its own limit.
        for _ in 0..61 {
            count_failure(&mut m, "p64", 500);
            count_failure(&mut m, "p48", 500);
        }
        assert_eq!(
            check_login_failures(&mut m, IP, &prefixes, 500).1,
            LoginLimit::Cooling {
                minutes: 11,
                by_prefix: true
            }
        );
        assert_eq!(
            check_login_failures(&mut m, IP, &prefixes, 511).1,
            LoginLimit::Open
        );
        // The longest wait counts.
        for _ in 0..32 {
            count_failure(&mut m, IP, 505);
        }
        assert_eq!(
            check_login_failures(&mut m, IP, &prefixes, 505).1,
            LoginLimit::Cooling {
                minutes: 21,
                by_prefix: false
            }
        );
    }

    #[test]
    fn qrd_a_clock_set_back_neither_frees_nor_locks_for_good() {
        let mut m = HashMap::new();
        let last = fail(&mut m, 31, 1_000_000);
        let now = last - 30 * 24 * HOUR;
        assert_eq!(left(&mut m, now), 11);
        assert_eq!(left(&mut m, now + 5), 6);
        assert_eq!(left(&mut m, now + 11), 0);
        assert_eq!(m[IP].2, 31);
    }

    static TEST_MUTEX: Mutex<()> = Mutex::new(());

    fn clear_os_credential_failure_state(scope: FailureScope) {
        if let Some(state_mutex) = state_for_os_credential_scope(scope) {
            *state_mutex.lock().unwrap() = OsCredentialFailureState::default();
        }
    }

    #[test]
    fn os_credential_policy_prioritizes_backoff() {
        let _guard = TEST_MUTEX.lock().unwrap();
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
        let now_ms = get_time();
        for _ in 0..3 {
            record_os_credential_failure(FailureScope::TerminalOsLogin);
        }
        let decision = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, now_ms);
        assert!(!decision.allowed);
        assert!(decision.login_error.is_some());
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
    }

    #[test]
    fn os_credential_policy_idle_window_resets_total_counter() {
        let _guard = TEST_MUTEX.lock().unwrap();
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
        for _ in 0..13 {
            record_os_credential_failure(FailureScope::TerminalOsLogin);
        }
        let blocked = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, get_time());
        assert!(!blocked.allowed);

        let after_failures_ms = get_time();
        let after_idle_ms = after_failures_ms + OS_CREDENTIAL_LOGIN_TOTAL_IDLE_RESET_MS + 1_000;
        let allowed = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, after_idle_ms);
        assert!(allowed.allowed);
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
    }

    #[test]
    fn os_credential_policy_audits_every_backoff_block() {
        let _guard = TEST_MUTEX.lock().unwrap();
        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);

        for _ in 0..3 {
            record_os_credential_failure(FailureScope::TerminalOsLogin);
        }
        let now_ms = get_time();
        let first = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, now_ms);
        let second = evaluate_os_credential_policy(FailureScope::TerminalOsLogin, now_ms + 1_000);
        assert!(!first.allowed);
        assert!(!second.allowed);
        assert!(first.audit.is_some());
        assert!(second.audit.is_some());

        clear_os_credential_failure_state(FailureScope::TerminalOsLogin);
    }
}
