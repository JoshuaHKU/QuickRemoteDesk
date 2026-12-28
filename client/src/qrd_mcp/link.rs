//! What a session tells the hub (doc 38 B): kept in its `LoginConfigHandler`, because the
//! threads that know these things must not wait for the hub.
//!
//! 会话告诉 `hub` 的事（用户的键鼠、对端剪贴板、对端是否允许 AI）都存在会话自己的
//! `LoginConfigHandler` 里：知道这些事的线程不能停下来等 `hub`。

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const STOP_KEY_HELD: Duration = Duration::from_secs(1);
const KEY_REPEAT_GAP: Duration = Duration::from_millis(60);
/// A hand resting on the mouse is not the user taking over.
const MOUSE_SLACK: i32 = 12;

/// The host's side of it, from `platform_additions`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Host {
    /// `None`: a version that knows nothing of AI assistants.
    pub allows: Option<bool>,
    pub login_screen: bool,
    /// It says when it skips a paste.
    pub tells_paste: bool,
}

impl Host {
    /// What is missing in an update stays as it was.
    fn update(self, platform_additions: &str) -> Self {
        let v: serde_json::Value = serde_json::from_str(platform_additions).unwrap_or_default();
        Self {
            allows: v["qrd_agent"].as_i64().map(|v| v != 0).or(self.allows),
            login_screen: v["qrd_login_screen"].as_bool().unwrap_or(self.login_screen),
            tells_paste: v["qrd_paste_told"]
                .as_i64()
                .map_or(self.tells_paste, |v| v != 0),
        }
    }
}

#[derive(Default)]
struct Inner {
    host: Host,
    device: String,
    user_at: Option<Instant>,
    anchor: Option<(i32, i32)>,
    esc_since: Option<Instant>,
    esc_up: Option<Instant>,
    clipboard: Option<String>,
    /// The paste that is waited for, and what became of it.
    paste: Option<(u32, Option<Pasted>)>,
}

/// What became of a paste.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pasted {
    Done,
    /// The host left it out: its clipboard was not written in time.
    Skipped,
    /// It did not say.
    Unknown,
}

/// The `qrd_seq` of our probes; those of `qrd_diag` count up from 1.
const PASTE_SEQ: u32 = 1 << 31;

#[derive(Default)]
pub struct Link {
    on: AtomicBool,
    /// The question is open: keys typed for another program must not reach the host when its
    /// window comes to the front.
    asking: AtomicBool,
    inner: Mutex<Inner>,
}

impl Link {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An AI operates the session. Sent to the host with every login while it does.
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    pub fn asking(&self) -> bool {
        self.asking.load(Ordering::Relaxed)
    }

    /// While the question is open the session window holds keys back: what was typed for
    /// another program must not reach the host.
    ///
    /// 询问框打开期间，会话窗口不转发按键，免得本来打给别的程序的字发到被控端。
    pub fn set_asking(&self, asking: bool) {
        self.asking.store(asking, Ordering::SeqCst);
    }

    /// Starts from nothing each time: input, Esc and clipboard of before do not count.
    ///
    /// 每次开启或关闭都从头开始：之前的键鼠动作、Esc 状态和剪贴板内容都清掉。
    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
        let mut i = self.inner();
        *i = Inner {
            host: i.host,
            device: std::mem::take(&mut i.device),
            ..Default::default()
        };
    }

    /// With the login, where nothing of an earlier connection counts.
    pub fn set_host(&self, platform_additions: &str) {
        self.inner().host = Host::default().update(platform_additions);
    }

    pub fn update_host(&self, platform_additions: &str) {
        let mut i = self.inner();
        i.host = i.host.update(platform_additions);
    }

    pub fn host(&self) -> Host {
        self.inner().host
    }

    pub fn set_device(&self, fingerprint: &str) {
        self.inner().device = fingerprint.to_owned();
    }

    pub fn device(&self) -> String {
        self.inner().device.clone()
    }

    /// The user's own mouse in the session window.
    pub fn user_mouse(&self, is_move: bool, x: i32, y: i32) {
        if !self.is_on() {
            return;
        }
        let mut i = self.inner();
        if is_move {
            let (ax, ay) = *i.anchor.get_or_insert((x, y));
            if (x - ax).abs().max((y - ay).abs()) < MOUSE_SLACK {
                return;
            }
            i.anchor = Some((x, y));
        }
        i.user_at = Some(Instant::now());
    }

    pub fn user_key(&self) {
        if self.is_on() {
            self.inner().user_at = Some(Instant::now());
        }
    }

    pub fn escape(&self, down: bool) {
        if self.is_on() {
            let mut i = self.inner();
            let up = i.esc_up.take();
            if !down {
                i.esc_up = up.or(Some(Instant::now()));
            } else if i.esc_since.is_none() || up.is_some_and(|t| t.elapsed() >= KEY_REPEAT_GAP) {
                i.esc_since = Some(Instant::now());
            }
        }
    }

    /// Text that was copied on the host.
    pub fn peer_clipboard(&self, text: String) {
        if self.is_on() {
            self.inner().clipboard = Some(text);
        }
    }

    pub fn clipboard(&self) -> Option<String> {
        self.inner().clipboard.clone()
    }

    /// When the user last did something, and whether Esc has been held to stop the AI.
    ///
    /// 用户最近一次操作的时间，以及是否按住 Esc 要求停止 AI。
    pub fn user(&self) -> (Option<Instant>, bool) {
        let i = self.inner();
        (
            i.user_at,
            i.esc_since.is_some_and(|t| t.elapsed() >= STOP_KEY_HELD)
                && !i.esc_up.is_some_and(|t| t.elapsed() >= KEY_REPEAT_GAP),
        )
    }
}

impl Link {
    /// A paste is about to be sent. The mouse event that follows it is to carry the result.
    pub fn paste_starts(&self) -> u32 {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let seq = PASTE_SEQ | NEXT.fetch_add(1, Ordering::Relaxed);
        self.inner().paste = Some((seq, None));
        seq
    }

    /// The host did the mouse event with `seq`, and so everything before it.
    pub fn input_done(&self, seq: u32) {
        if let Some((s, result @ None)) = &mut self.inner().paste {
            if *s == seq {
                *result = Some(Pasted::Done);
            }
        }
    }

    pub fn paste_skipped(&self) {
        if let Some((_, result @ None)) = &mut self.inner().paste {
            *result = Some(Pasted::Skipped);
        }
    }

    pub async fn pasted(&self, seq: u32, limit: Duration) -> Pasted {
        let started = Instant::now();
        while started.elapsed() < limit {
            match self.inner().paste {
                Some((s, None)) if s == seq => {}
                Some((s, Some(result))) if s == seq => return result,
                // The approval ended.
                _ => break,
            }
            hbb_common::tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Pasted::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;

    #[tokio::test]
    async fn qrd_mcp_link_paste() {
        let l = Link::default();
        let short = Duration::from_millis(50);
        // The user's own paste, or nobody's.
        l.paste_skipped();
        let seq = l.paste_starts();
        l.input_done(3);
        assert_eq!(l.pasted(seq, short).await, Pasted::Unknown);
        l.input_done(seq);
        assert_eq!(l.pasted(seq, short).await, Pasted::Done);

        // The host says that it skipped it, and then answers the probe.
        let second = l.paste_starts();
        assert_ne!(seq, second);
        l.input_done(seq);
        l.paste_skipped();
        l.input_done(second);
        assert_eq!(l.pasted(second, short).await, Pasted::Skipped);

        let third = l.paste_starts();
        l.set_on(false);
        assert_eq!(
            l.pasted(third, Duration::from_secs(60)).await,
            Pasted::Unknown
        );
    }

    #[test]
    fn qrd_mcp_link_host() {
        let h = |s: &str| Host::default().update(s);
        assert_eq!(h(""), Host::default());
        assert_eq!(h(r#"{"is_wayland":true}"#).allows, None);
        assert_eq!(h(r#"{"qrd_agent":0}"#).allows, Some(false));
        let v = h(r#"{"qrd_agent":1,"qrd_login_screen":true}"#);
        assert!(v.allows == Some(true) && v.login_screen);
        assert_eq!(v.update("{}"), v);
        assert!(!v.update(r#"{"qrd_login_screen":false}"#).login_screen);
        // Older hosts do not say.
        assert!(!v.tells_paste && h(r#"{"qrd_paste_told":1}"#).update("{}").tells_paste);
    }

    #[test]
    fn qrd_mcp_link_user() {
        let l = Link::default();
        l.user_key();
        l.peer_clipboard("before".to_owned());
        l.set_device("key");
        l.set_on(true);
        // Nothing from before the approval.
        assert_eq!((l.user().0, l.clipboard()), (None, None));
        assert_eq!(l.device(), "key");
        l.user_mouse(true, 100, 100);
        l.user_mouse(true, 105, 95);
        assert_eq!(l.user().0, None);
        l.user_mouse(true, 130, 95);
        assert!(l.user().0.is_some());
        l.escape(true);
        assert!(!l.user().1);
        l.inner().esc_since = Some(Instant::now() - STOP_KEY_HELD);
        // Key repeat does not start it anew.
        l.escape(true);
        assert!(l.user().1);
        // X11 repeats a held key as release and press.
        l.escape(false);
        l.escape(true);
        assert!(l.user().1);
        l.escape(false);
        l.inner().esc_up = Some(Instant::now() - KEY_REPEAT_GAP);
        assert!(!l.user().1);
        // A new press later starts anew.
        l.escape(true);
        assert!(!l.user().1);
        l.peer_clipboard("x".to_owned());
        l.set_on(false);
        assert_eq!(l.clipboard(), None);
    }
}
