//! Restart and shut down a device of the same account without a session (doc 72 §7).
//!
//! - this file: the signed texts and the limits;
//! - `gate`: whether a request is carried out, without any system call;
//! - `jobs`: the countdown, one at a time, that the user at the computer can stop;
//! - `switch`: the switch, kept outside the configuration;
//! - `exec`: the only place that really restarts or shuts down. Test builds do not contain it;
//! - `notice`: the countdown on the screen of the computer;
//! - `facts`: what the controller is told about the computer;
//! - `online`, `controller`: the controlling side, asking and then watching.
//!
//! The connection's part is `server/qrd_power_login.rs`. Such a connection never becomes
//! authorized: no picture, input or files, and no recent session.
//!
//! 不开会话就重启、关闭同账号的设备（文档 72 §7）。
//!
//! - 本文件：签名的文本与各种上限；
//! - `gate`：是否执行一个请求，不含任何系统调用；
//! - `jobs`：倒计时，同一时刻只有一个，电脑前的人可以取消；
//! - `switch`：开关，保存在普通配置之外；
//! - `exec`：唯一真正重启或关机的地方，测试编译里没有它；
//! - `notice`：本机屏幕上的倒计时提示；
//! - `facts`：告诉控制端的本机情况；
//! - `online`、`controller`：控制端一侧，先发请求再观察。
//!
//! 连接一侧在 `server/qrd_power_login.rs`。这种连接始终不授权：没有画面、键鼠和文件，也不产生最近会话。

pub mod controller;
pub mod exec;
pub mod facts;
pub mod gate;
pub mod jobs;
pub mod notice;
pub mod online;
pub mod switch;

use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    message_proto::{qrd_power::Action, QrdPower, QrdPowerResult},
    sodiumoxide::crypto::{hash::sha256, sign},
};
use std::time::Duration;

/// `Hash.qrd_caps`: this device knows `QrdPower`.
pub const CAP_POWER: u32 = 1;
/// The first build that has the bit; the menu goes by it before a connection is made.
pub const SINCE_BUILD: i64 = 82;
/// Requests on one connection.
pub const MAX_REQUESTS: u32 = 6;
/// The server's word that the controller belongs to the account counts this long, and so does
/// the connection.
///
/// 服务端关于“同账号”的证明只在这段时间内有效，连接也只保留这么久。
pub const VALID_FOR: Duration = Duration::from_secs(180);

/// The longest countdown, in seconds.
pub const MAX_COUNTDOWN: u32 = 30;

/// `QrdPowerResult.local_idle_secs` of a host that cannot tell.
pub const IDLE_UNKNOWN: u32 = u32::MAX;

/// The short codes in `QrdPowerResult.error`. The controller turns them into sentences.
pub mod error {
    pub const OFF: &str = "off";
    pub const TWO_FACTOR: &str = "two_factor";
    pub const CLICK_ONLY: &str = "click_only";
    pub const NOT_SAME_ACCOUNT: &str = "not_same_account";
    pub const BUSY_SESSION: &str = "busy_session";
    pub const BUSY_USER: &str = "busy_user";
    pub const STALE_BOOT: &str = "stale_boot";
    pub const UPDATING: &str = "updating";
    pub const IN_PROGRESS: &str = "in_progress";
    /// To a cancel: it is being carried out.
    pub const TOO_LATE: &str = "too_late";
    pub const UNSUPPORTED: &str = "unsupported";
    pub const SYSTEM: &str = "system";
}

fn action_name(a: Action) -> &'static str {
    match a {
        Action::Query => "query",
        Action::Restart => "restart",
        Action::Shutdown => "shutdown",
        Action::Cancel => "cancel",
    }
}

/// What the controller's device key signs. Every field that changes what happens is in it, and
/// the challenge of this one connection, so it is worth nothing anywhere else. None: an action
/// this version does not know, or a field with a line break, which could pass for another one.
///
/// 控制端设备密钥签名的内容。凡是影响结果的字段都在里面，还有本连接的挑战，因此拿到别处没有用。
/// 动作不认识，或字段里有换行（可能被当成别的字段）时返回 None。
pub fn request_text(from: &str, target: &str, challenge: &str, p: &QrdPower) -> Option<Vec<u8>> {
    let action = action_name(p.action.enum_value().ok()?);
    let fields = [from, target, challenge, &p.expect_boot_id];
    if fields.iter().any(|f| f.contains(char::is_control)) {
        return None;
    }
    Some(
        format!(
            "QRDP1\n{action}\n{}\n{from}\n{target}\n{challenge}\n{}\n{}\n{}\n{}",
            STANDARD.encode(&p.request_id),
            p.time,
            p.force as u8,
            p.expect_boot_id,
            p.auth_restart.is_some() as u8,
        )
        .into_bytes(),
    )
}

/// What the host's device key signs: the challenge, and every field but `sig`, by number.
///
/// 被控端设备密钥签名的内容：挑战，以及除 `sig` 外的每个字段，按编号排列。
pub fn result_text(target: &str, challenge: &str, r: &QrdPowerResult) -> Option<Vec<u8>> {
    let fields = [target, challenge, &r.error, &r.boot_id];
    if fields.iter().any(|f| f.contains(char::is_control)) {
        return None;
    }
    Some(
        format!(
            "QRDQ1\n{target}\n{challenge}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            STANDARD.encode(&r.request_id),
            r.status.value(),
            r.error,
            r.countdown_secs,
            r.sessions,
            r.disk_encrypted.value(),
            r.can_wake.value(),
            r.boot_id,
            r.local_idle_secs,
            r.logged_in.value(),
            r.safe_restart as u8,
            r.uptime_secs,
        )
        .into_bytes(),
    )
}

pub fn sign_text(sk: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    let sk = sign::SecretKey::from_slice(sk)?;
    Some(sign::sign_detached(text, &sk).to_bytes().to_vec())
}

/// `pk` must come from the ID server's signed word, never from the other side itself.
///
/// `pk` 必须来自 ID 服务器签名的内容，绝不能取自对方自己的说法。
pub fn text_ok(pk: &[u8], sig: &[u8], text: Option<Vec<u8>>) -> bool {
    let (Some(pk), Ok(sig), Some(text)) = (
        sign::PublicKey::from_slice(pk),
        sign::Signature::from_bytes(sig),
        text,
    ) else {
        return false;
    };
    sign::verify_detached(&sig, &text, &pk)
}

/// This boot as others may see it: it tells one boot from another, but neither shows the value
/// itself nor links two devices. Empty when it is not known.
///
/// 可以给别人看的开机编号：能分清两次开机，但看不出原值，也不能把两台设备联系起来。不知道时为空。
pub fn wire_boot_id(device: &str, raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return String::new();
    };
    let hash = sha256::hash(format!("QRDBOOT{device}{raw}").as_bytes()).0;
    hash[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// `wire_boot_id` of this device.
pub fn boot_id_here() -> String {
    wire_boot_id(
        &hbb_common::config::Config::get_id(),
        crate::qrd_boot::boot_id().as_deref(),
    )
}

/// Overwrites the login name and password that came with a restart.
pub fn wipe(p: &mut QrdPower) {
    use zeroize::Zeroize;
    if let Some(a) = p.auth_restart.as_mut() {
        a.username.zeroize();
        a.password.zeroize();
    }
}

/// Two ends of a connection in this process, for tests.
#[cfg(test)]
pub mod testing {
    use hbb_common::{
        sodiumoxide::crypto::secretbox,
        tcp::Encrypt,
        tokio::{self, net::TcpListener},
        Stream,
    };

    /// The host's and the controller's end; `encryption`: 0 to 2.
    pub async fn streams(encryption: u32) -> (Stream, Stream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (c, s) = tokio::join!(tokio::net::TcpStream::connect(addr), l.accept());
        let mut host = Stream::from(s.unwrap().0, addr);
        let mut controller = Stream::from(c.unwrap(), addr);
        let key = secretbox::gen_key();
        for (stream, side) in [(&mut host, false), (&mut controller, true)] {
            match encryption {
                0 => {}
                1 => stream.set_key(key.clone()),
                _ => stream.set_encrypt(Encrypt::new_v2(key.clone(), &[b"test"], side).unwrap()),
            }
        }
        (host, controller)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::message_proto::{
        option_message::BoolOption, qrd_power_result::Status, QrdAuthRestart,
    };

    fn request() -> QrdPower {
        QrdPower {
            action: Action::Restart.into(),
            request_id: vec![7; 16].into(),
            time: 1_700_000_000,
            expect_boot_id: "0011223344556677".into(),
            ..Default::default()
        }
    }

    #[test]
    fn qrd_power_request_text_is_fixed() {
        let text = request_text("111111111", "222222222", "chal", &request()).unwrap();
        assert_eq!(
            String::from_utf8(text).unwrap(),
            "QRDP1\nrestart\nBwcHBwcHBwcHBwcHBwcHBw==\n111111111\n222222222\nchal\n1700000000\n0\n0011223344556677\n0"
        );
    }

    #[test]
    fn qrd_power_every_request_field_is_signed() {
        let (pk, sk) = sign::gen_keypair();
        let p = request();
        let text = |f: &str, t: &str, c: &str, p: &QrdPower| request_text(f, t, c, p);
        let sig = sign_text(&sk.0, &text("1", "2", "c", &p).unwrap()).unwrap();
        assert!(text_ok(&pk.0, &sig, text("1", "2", "c", &p)));
        assert!(!text_ok(&pk.0, &sig, text("3", "2", "c", &p)));
        assert!(!text_ok(&pk.0, &sig, text("1", "3", "c", &p)));
        assert!(!text_ok(&pk.0, &sig, text("1", "2", "d", &p)));
        let changes: [fn(&mut QrdPower); 7] = [
            |p| p.action = Action::Shutdown.into(),
            |p| p.request_id = vec![8; 16].into(),
            |p| p.time += 1,
            |p| p.force = true,
            |p| p.expect_boot_id = "x".into(),
            |p| p.auth_restart = Some(QrdAuthRestart::new()).into(),
            |p| p.expect_boot_id = "0011223344556677\n1".into(),
        ];
        for change in changes {
            let mut other = p.clone();
            change(&mut other);
            assert!(
                !text_ok(&pk.0, &sig, text("1", "2", "c", &other)),
                "{other:?}"
            );
        }
        let mut unknown = p.clone();
        unknown.action = hbb_common::protobuf::EnumOrUnknown::from_i32(99);
        assert!(text("1", "2", "c", &unknown).is_none());
        let (other, _) = sign::gen_keypair();
        assert!(!text_ok(&other.0, &sig, text("1", "2", "c", &p)));
        assert!(!text_ok(&pk.0, &[], text("1", "2", "c", &p)));
    }

    #[test]
    fn qrd_power_every_result_field_is_signed() {
        let r = QrdPowerResult {
            request_id: vec![7; 16].into(),
            status: Status::Info.into(),
            boot_id: "ab".into(),
            ..Default::default()
        };
        let text = result_text("2", "c", &r).unwrap();
        assert_eq!(
            String::from_utf8(text.clone()).unwrap(),
            "QRDQ1\n2\nc\nBwcHBwcHBwcHBwcHBwcHBw==\n1\n\n0\n0\n0\n0\nab\n0\n0\n0\n0"
        );
        let changes: [fn(&mut QrdPowerResult); 12] = [
            |r| r.request_id = vec![8].into(),
            |r| r.status = Status::Accepted.into(),
            |r| r.error = "off".into(),
            |r| r.countdown_secs = 1,
            |r| r.sessions = 1,
            |r| r.disk_encrypted = BoolOption::Yes.into(),
            |r| r.can_wake = BoolOption::Yes.into(),
            |r| r.boot_id = "cd".into(),
            |r| r.local_idle_secs = 1,
            |r| r.logged_in = BoolOption::No.into(),
            |r| r.safe_restart = true,
            |r| r.uptime_secs = 1,
        ];
        for change in changes {
            let mut other = r.clone();
            change(&mut other);
            assert_ne!(result_text("2", "c", &other).unwrap(), text, "{other:?}");
        }
        assert_ne!(result_text("3", "c", &r).unwrap(), text);
        assert_ne!(result_text("2", "d", &r).unwrap(), text);
    }

    #[test]
    fn qrd_power_boot_id_for_others() {
        let a = wire_boot_id("111111111", Some("x"));
        assert_eq!(a.len(), 16);
        assert_eq!(a, wire_boot_id("111111111", Some("x")));
        assert_ne!(a, wire_boot_id("111111111", Some("y")));
        assert_ne!(a, wire_boot_id("222222222", Some("x")));
        assert_eq!(wire_boot_id("111111111", None), "");
    }
}
