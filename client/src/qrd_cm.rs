//! 被控端提示窗（CM）用到的纯逻辑。
//!
//! - “正在使用”指示：服务进程（`server/connection.rs`）在处理某个连接的鼠标、
//!   键盘、剪贴板、文件消息时调用 [`ActivityThrottle::note`]，每秒最多向 CM 发一次
//!   `ipc::Data::QrdInputActivity`；CM 在 2 秒内没收到同类活动就熄灭指示
//!   （熄灭在 Flutter 侧做，见 `flutter/lib/models/qrd_cm_activity.dart`）。只走本机 IPC。
//! - 认证方式：[`auth_kind`] 把服务进程已有的鉴权记录换成 CM 显示用的字符串。
//! - 权限改动写访问记录：[`QRD_ALARM_PERM_CHANGE`] 与 [`perm_change_info`]。

use std::time::{Duration, Instant};

/// 鼠标（含触控、指针设备事件）。
pub const ACT_MOUSE: u8 = 1;
/// 键盘。
pub const ACT_KEYBOARD: u8 = 2;
/// 文本 / 图片剪贴板。
pub const ACT_CLIPBOARD: u8 = 4;
/// 文件：文件传输、文件复制粘贴。
pub const ACT_FILE: u8 = 8;
/// 对方的 AI 助手正在操作（文档 38 B.7）；操作期间每秒发一次，CM 据此显示或撤掉标记。
pub const ACT_AGENT: u8 = 16;
/// 所有活动类型。
pub const ACT_ALL: u8 = ACT_MOUSE | ACT_KEYBOARD | ACT_CLIPBOARD | ACT_FILE | ACT_AGENT;

/// 两次发给 CM 的最短间隔。
pub const ACTIVITY_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// 每个连接一个：把高频的输入事件合并成每秒最多一条 IPC 消息。
#[derive(Debug, Default, Clone)]
pub struct ActivityThrottle {
    pending: u8,
    last_sent: Option<Instant>,
}

impl ActivityThrottle {
    /// 记下一次活动。距上次发送已满 1 秒就立即返回要发的位集，否则先攒着，
    /// 由 [`Self::flush`]（服务进程的每秒定时器）或下一次活动带出去。
    pub fn note(&mut self, kinds: u8, now: Instant) -> Option<u8> {
        self.pending |= kinds & ACT_ALL;
        self.flush(now)
    }

    /// 有攒着的活动且距上次发送已满 1 秒时返回它并清空。
    pub fn flush(&mut self, now: Instant) -> Option<u8> {
        if self.pending == 0 {
            return None;
        }
        let due = match self.last_sent {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= ACTIVITY_MIN_INTERVAL,
        };
        if !due {
            return None;
        }
        let k = self.pending;
        self.pending = 0;
        self.last_sent = Some(now);
        Some(k)
    }
}

/// CM 显示用的认证方式：`same_account` / `password`（固定密码）/ `otp`（临时密码）/
/// `approve`（被控端点了接受）/ `switch_sides`；还没授权或无法归类时为空。
///
/// `primary` 是 `connection.rs` 里 `ConnAuditPrimaryAuth` 的数值：
/// 0 无、1 点击接受、2 临时密码、3 固定密码、4 切换控制方向。
/// 同账号免密时鉴权链不经过密码校验，`primary` 保持 0，所以同账号要先判断；
/// 但若被控端设了“点击接受”，同账号也走接受流程（`primary` = 1），这时如实显示“接受”。
pub fn auth_kind(authorized: bool, same_account: bool, primary: i64) -> &'static str {
    if !authorized {
        return "";
    }
    match primary {
        1 => "approve",
        2 => "otp",
        3 => "password",
        4 => "switch_sides",
        _ if same_account => "same_account",
        _ => "",
    }
}

/// 审计告警类型码 `perm_change`。服务端的告警类型是整数；沿用
/// 1001–1004 之后的私有段。服务端对未知类型码按通用告警入库（名称显示为“安全告警”）。
pub const QRD_ALARM_PERM_CHANGE: i64 = 1005;
/// 对方的 AI 助手开始 / 结束操作本机（文档 38 B.7）。
pub const QRD_ALARM_AGENT: i64 = 1007;

/// CM 里的权限名是否值得记一笔（与 `ipc::Data::SwitchPermission` 的 name 对应）。
pub fn is_audited_permission(name: &str) -> bool {
    matches!(
        name,
        "keyboard"
            | "clipboard"
            | "audio"
            | "file"
            | "restart"
            | "recording"
            | "block_input"
            | "privacy_mode"
    )
}

/// `perm_change` 告警的 info 字段（服务端原样存成字符串）。
pub fn perm_change_info(
    peer_id: &str,
    peer_name: &str,
    ip: &str,
    perm: &str,
    enabled: bool,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "perm_change",
        "id": peer_id,
        "name": peer_name,
        "ip": ip,
        "perm": perm,
        "enabled": enabled,
        "by": "cm",
    })
}

/// The avatar of a peer as the connection manager may show it (doc 43, FL-02).
/// The peer writes this field itself and a URL is fetched as soon as it is
/// shown, so: nothing before the connection is authorized, and then only an
/// embedded image of a sane size or a URL on our own account server.
pub fn peer_avatar(avatar: &str, authorized: bool, api_server: &str) -> String {
    const MAX_EMBEDDED: usize = 512 * 1024;
    let avatar = avatar.trim();
    let own_url = || {
        let origin = |s: &str| {
            let u = url::Url::parse(s).ok()?;
            (matches!(u.scheme(), "http" | "https") && u.has_host()).then(|| u.origin())
        };
        matches!((origin(avatar), origin(api_server)), (Some(a), Some(b)) if a == b)
    };
    let ok = authorized
        && if avatar.starts_with("data:image/") {
            avatar.len() <= MAX_EMBEDDED
        } else {
            own_url()
        };
    if ok {
        avatar.to_owned()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn avatar_only_after_authorization_and_from_our_server() {
        use super::peer_avatar as f;
        let api = "https://s.example.net:41120";
        let own = "https://s.example.net:41120/avatar/1";
        let img = "data:image/png;base64,AAAA";
        assert_eq!(f(own, true, api), own);
        assert_eq!(f(img, true, api), img);
        for a in [own, img] {
            assert_eq!(f(a, false, api), "");
        }
        for a in [
            "http://192.0.2.1/x",
            "https://s.example.net/avatar/1",
            "http://s.example.net:41120/avatar/1",
            "https://s.example.net:41120@192.0.2.1/x",
            "file:///etc/hosts",
            "",
        ] {
            assert_eq!(f(a, true, api), "", "{a}");
        }
        assert_eq!(f("http://192.0.2.1/x", true, ""), "");
        assert_eq!(
            f(
                &format!("data:image/png;base64,{}", "A".repeat(600_000)),
                true,
                api
            ),
            ""
        );
    }

    use super::*;

    #[test]
    fn qrd_activity_first_event_is_sent_at_once() {
        let mut t = ActivityThrottle::default();
        let now = Instant::now();
        assert_eq!(t.note(ACT_MOUSE, now), Some(ACT_MOUSE));
    }

    #[test]
    fn qrd_activity_at_most_once_per_second() {
        let mut t = ActivityThrottle::default();
        let t0 = Instant::now();
        assert_eq!(t.note(ACT_MOUSE, t0), Some(ACT_MOUSE));
        // 1 秒内的活动先攒着并合并。
        assert_eq!(t.note(ACT_KEYBOARD, t0 + Duration::from_millis(300)), None);
        assert_eq!(t.note(ACT_MOUSE, t0 + Duration::from_millis(600)), None);
        assert_eq!(t.flush(t0 + Duration::from_millis(900)), None);
        // 满 1 秒由定时器带出，两种活动合在一条里。
        assert_eq!(
            t.flush(t0 + Duration::from_millis(1000)),
            Some(ACT_MOUSE | ACT_KEYBOARD)
        );
        // 带出后清空。
        assert_eq!(t.flush(t0 + Duration::from_millis(2500)), None);
    }

    #[test]
    fn qrd_activity_idle_then_event_is_immediate() {
        let mut t = ActivityThrottle::default();
        let t0 = Instant::now();
        assert!(t.note(ACT_FILE, t0).is_some());
        assert_eq!(
            t.note(ACT_CLIPBOARD, t0 + Duration::from_secs(5)),
            Some(ACT_CLIPBOARD)
        );
    }

    #[test]
    fn qrd_activity_ignores_unknown_bits() {
        let mut t = ActivityThrottle::default();
        assert_eq!(t.note(0xE0, Instant::now()), None);
        assert_eq!(t.note(0xE0 | ACT_FILE, Instant::now()), Some(ACT_FILE));
    }

    #[test]
    fn qrd_auth_kind_mapping() {
        assert_eq!(auth_kind(false, true, 0), "");
        assert_eq!(auth_kind(true, true, 0), "same_account");
        assert_eq!(auth_kind(true, false, 0), "");
        assert_eq!(auth_kind(true, false, 1), "approve");
        // 设了“点击接受”时同账号也要点接受：如实显示接受。
        assert_eq!(auth_kind(true, true, 1), "approve");
        assert_eq!(auth_kind(true, false, 2), "otp");
        assert_eq!(auth_kind(true, false, 3), "password");
        assert_eq!(auth_kind(true, false, 4), "switch_sides");
    }

    #[test]
    fn qrd_perm_change_info_shape() {
        assert!(is_audited_permission("keyboard"));
        assert!(is_audited_permission("privacy_mode"));
        assert!(!is_audited_permission("whatever"));
        let v = perm_change_info("123", "Bob", "10.0.0.1", "file", false);
        assert_eq!(v["kind"], "perm_change");
        assert_eq!(v["perm"], "file");
        assert_eq!(v["enabled"], false);
    }
}
