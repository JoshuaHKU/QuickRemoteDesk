//! Whether a power request is carried out (doc 72 §7.3 to §7.5). Pure: the caller gathers the
//! facts anew for every request, so what a `Query` was told says nothing about the next one.
//!
//! 是否执行一个电源请求（文档 72 §7.3 至 §7.5）。纯函数：调用者对每个请求都重新收集事实，因此
//! `Query` 通过不代表后面的请求也通过。

use super::error;
use hbb_common::message_proto::qrd_power::Action;

/// Input at the computer within this time means that somebody may be using it.
pub const IN_USE_SECS: u64 = 5 * 60;

/// Who asks, and what this device allows.
#[derive(Clone, Debug)]
pub struct Asker {
    /// The server's word and the device's signature on the challenge both hold.
    pub same_account: bool,
    /// The signature on this very request holds.
    pub signed: bool,
    /// The server's word is not too old (`VALID_FOR`).
    pub in_time: bool,
    pub encryption: u32,
    /// A browser, a LAN connection without the server, or a session taken over from another
    /// process: none of them can ask for this.
    pub other_way_in: bool,
}

#[derive(Clone, Debug)]
pub struct Settings {
    /// Installed with its service, so that it can be done at all.
    pub supported: bool,
    pub switch: bool,
    pub two_factor: bool,
    pub click_only: bool,
}

/// The state of the computer.
#[derive(Clone, Debug, Default)]
pub struct Now {
    pub sessions: usize,
    /// Those of them that `force` was not said about: they came after the request.
    pub new_sessions: usize,
    /// None: not known, which counts as yes.
    pub logged_in: Option<bool>,
    /// None: not known, which counts as just now.
    pub idle_secs: Option<u64>,
    pub updating: bool,
    pub boot_id: String,
}

/// Refuses whoever is not a device of this account, or did not sign this request. Says no more
/// than that, whatever this device's settings are.
///
/// 拒绝不是本账号的设备，以及没有对本请求签名的。除此之外什么都不透露，不论本机怎样设置。
pub fn asker(a: &Asker) -> Result<(), &'static str> {
    let ok = a.same_account
        && a.signed
        && a.in_time
        && a.encryption >= hbb_common::tcp::QRD_ENC_VERSION
        && !a.other_way_in;
    ok.then_some(()).ok_or(error::NOT_SAME_ACCOUNT)
}

/// Nobody is asked at the computer, so devices that rely on a person's answer cannot be used.
///
/// 电脑前没有人被询问，所以依赖人来确认的设备不能用这个功能。
pub fn settings(s: &Settings) -> Result<(), &'static str> {
    if !s.supported {
        Err(error::UNSUPPORTED)
    } else if !s.switch {
        Err(error::OFF)
    } else if s.two_factor {
        Err(error::TWO_FACTOR)
    } else if s.click_only {
        Err(error::CLICK_ONLY)
    } else {
        Ok(())
    }
}

/// Only for a restart or shutdown. `force`: the user was told about it and asked again.
///
/// 只用于重启和关机。`force` 表示控制端已把情况告诉用户并再次问过。
pub fn now(n: &Now, action: Action, force: bool, expect_boot: &str) -> Result<(), &'static str> {
    if !matches!(action, Action::Restart | Action::Shutdown) {
        return Ok(());
    }
    if expect_boot != n.boot_id {
        Err(error::STALE_BOOT)
    } else if n.updating {
        Err(error::UPDATING)
    } else if n.new_sessions > 0 {
        Err(error::BUSY_SESSION)
    } else if force {
        Ok(())
    } else if n.sessions > 0 {
        Err(error::BUSY_SESSION)
    } else if n.logged_in != Some(false) && n.idle_secs.unwrap_or(0) < IN_USE_SECS {
        Err(error::BUSY_USER)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Asker {
        Asker {
            same_account: true,
            signed: true,
            in_time: true,
            encryption: 2,
            other_way_in: false,
        }
    }

    #[test]
    fn qrd_power_only_a_signed_device_of_the_account() {
        assert_eq!(asker(&good()), Ok(()));
        let changes: [fn(&mut Asker); 6] = [
            |a| a.same_account = false,
            |a| a.signed = false,
            |a| a.in_time = false,
            |a| a.encryption = 1,
            |a| a.encryption = 0,
            |a| a.other_way_in = true,
        ];
        for change in changes {
            let mut a = good();
            change(&mut a);
            assert_eq!(asker(&a), Err("not_same_account"), "{a:?}");
        }
    }

    #[test]
    fn qrd_power_settings_that_refuse() {
        let ok = Settings {
            supported: true,
            switch: true,
            two_factor: false,
            click_only: false,
        };
        assert_eq!(settings(&ok), Ok(()));
        let with = |change: fn(&mut Settings)| {
            let mut s = ok.clone();
            change(&mut s);
            settings(&s).unwrap_err()
        };
        assert_eq!(with(|s| s.switch = false), "off");
        assert_eq!(with(|s| s.two_factor = true), "two_factor");
        assert_eq!(with(|s| s.click_only = true), "click_only");
        assert_eq!(with(|s| s.supported = false), "unsupported");
    }

    #[test]
    fn qrd_power_somebody_uses_the_computer() {
        use Action::*;
        let free = Now {
            sessions: 0,
            new_sessions: 0,
            logged_in: Some(true),
            idle_secs: Some(IN_USE_SECS),
            updating: false,
            boot_id: "b".into(),
        };
        assert_eq!(now(&free, Restart, false, "b"), Ok(()));
        assert_eq!(now(&free, Shutdown, false, "a"), Err("stale_boot"));
        assert_eq!(now(&free, Shutdown, true, ""), Err("stale_boot"));
        let busy = |change: fn(&mut Now)| {
            let mut n = free.clone();
            change(&mut n);
            assert_eq!(now(&n, Query, false, ""), Ok(()));
            assert_eq!(now(&n, Cancel, false, ""), Ok(()));
            (
                now(&n, Shutdown, false, "b").err(),
                now(&n, Restart, true, "b").err(),
            )
        };
        assert_eq!(busy(|n| n.sessions = 1), (Some("busy_session"), None));
        assert_eq!(busy(|n| n.idle_secs = Some(299)), (Some("busy_user"), None));
        // Not known counts as in use, for the input as for the login.
        assert_eq!(busy(|n| n.idle_secs = None), (Some("busy_user"), None));
        assert_eq!(
            busy(|n| (n.logged_in, n.idle_secs) = (None, None)),
            (Some("busy_user"), None)
        );
        assert_eq!(
            busy(|n| (n.logged_in, n.idle_secs) = (Some(false), None)),
            (None, None)
        );
        // Not even with `force`.
        assert_eq!(
            busy(|n| (n.sessions, n.new_sessions) = (2, 1)),
            (Some("busy_session"), Some("busy_session"))
        );
        assert_eq!(
            busy(|n| n.updating = true),
            (Some("updating"), Some("updating"))
        );
        // Neither side knows the boot: left to the challenge and the request id.
        let mut n = free.clone();
        n.boot_id.clear();
        assert_eq!(now(&n, Restart, false, ""), Ok(()));
    }
}
