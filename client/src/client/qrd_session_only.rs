//! What a click in the session's toolbar means for this session only (doc 75b §4.4): watching
//! without control, and "disconnect and ask for a lock". Nothing here is saved, and nothing here
//! can give more than the host allows: the host checks its own permissions for each message.
//!
//! 会话工具栏上只管本次会话的动作（文档 75b §4.4）：仅观看，以及“断开并请求锁屏”。这里的状态都
//! 不存盘，也不能放宽被控端给的权限：每条消息被控端都会自己检查。

use super::*;
use crate::ui_session_interface::{InvokeUiSession, Session};

fn bool_option(on: bool) -> hbb_common::protobuf::EnumOrUnknown<BoolOption> {
    if on {
        BoolOption::Yes.into()
    } else {
        BoolOption::No.into()
    }
}

fn option_message(option: OptionMessage) -> Message {
    let mut misc = Misc::new();
    misc.set_option(option);
    let mut msg = Message::new();
    msg.set_misc(misc);
    msg
}

/// Asks the host to lock its screen when this connection ends. Goes out right before the
/// session is closed, whatever was saved.
///
/// 请被控端在这条连接结束时锁屏；紧接着就断开，与保存的选项无关。
pub(crate) fn lock_request() -> Message {
    option_message(OptionMessage {
        lock_after_session_end: BoolOption::Yes.into(),
        ..Default::default()
    })
}

impl LoginConfigHandler {
    /// A new session that is only to watch. The window says so before it starts the connection,
    /// since the saved OS password and the clipboard go out as soon as the host has let us in.
    /// For a session that connects again, see `ConnRequest`.
    ///
    /// 新会话只要观看。界面在开始连接之前告诉这里，因为对方一放行，保存的系统密码和剪贴板就会发出。
    /// 已有会话重新连接时见 `ConnRequest`。
    pub fn qrd_start_watching(&mut self) {
        if self.conn_type == ConnType::DEFAULT_CONN {
            self.qrd_view_only_once = Some(true);
        }
    }

    /// The host has let us in. A session that was watching then gets no automatic OS password
    /// any more, not even after a reconnect with control: the user did not ask for the host to be
    /// unlocked. A new request to connect starts afresh.
    ///
    /// 对方已放行。此时在仅观看的会话，以后都不再自动发系统密码，恢复控制后重连也不发：用户并没有
    /// 要求解锁对方。重新发起连接时重新计算。
    pub(crate) fn qrd_note_watching(&mut self) {
        if self.qrd_view_only() {
            self.qrd_no_auto_login = true;
        }
    }

    /// Whether this session only watches: the choice made for this session goes before the
    /// saved option. Everything that asks "view only?" on this side has to ask here.
    ///
    /// 本次会话是否仅观看：本次的选择优先于保存的选项。本端凡是要判断“仅观看”的，都要问这里。
    pub fn qrd_view_only(&self) -> bool {
        self.qrd_view_only_once.unwrap_or(self.config.view_only.v)
    }

    /// Whether the saved "lock after I disconnect" is in force. The saved "view only" turns it
    /// off, as ever; watching for this session only does not.
    ///
    /// 保存的“断开后锁屏”是否生效：保存的“仅观看”照旧使它失效，只管本次的仅观看不影响它。
    pub(super) fn qrd_lock_wanted(&self) -> bool {
        self.config.lock_after_session_end.v && !(self.config.view_only.v && self.qrd_view_only())
    }

    /// Watch only, or take control, for this session; the saved option stays as it is. Returns
    /// what the host has to be told, or None when nothing changes.
    ///
    /// The host is told in both directions: with the saved option on, it was asked at login to
    /// refuse our input and has to be asked to take it again.
    ///
    /// 只在本次会话里改为仅观看或恢复控制，保存的选项不变。返回要告诉被控端的消息；没有变化时为
    /// None。两个方向都要告诉它：保存的选项开着时，登录时已请它拒收我们的输入，要再请它收下。
    pub fn qrd_set_view_only_once(&mut self, on: bool) -> Option<Message> {
        if on == self.qrd_view_only() {
            return None;
        }
        self.qrd_view_only_once = (on != self.config.view_only.v).then_some(on);
        let c = &self.config;
        let mut option = OptionMessage {
            disable_keyboard: bool_option(on),
            disable_clipboard: bool_option(on || c.disable_clipboard.v),
            show_remote_cursor: bool_option(on || c.show_remote_cursor.v),
            enable_file_transfer: bool_option(!on && c.enable_file_copy_paste.v),
            lock_after_session_end: bool_option(self.qrd_lock_wanted()),
            ..Default::default()
        };
        if c.show_my_cursor.v {
            option.show_my_cursor = bool_option(on);
        }
        #[cfg(feature = "unix-file-copy-paste")]
        if on {
            crate::clipboard::try_empty_clipboard_files(crate::clipboard::ClipboardSide::Client, 0);
        }
        Some(option_message(option))
    }
}

/// The switches a session goes by, by their names in `toggle_option`.
const SWITCHES: [&str; 14] = [
    "show-remote-cursor",
    "follow-remote-cursor",
    "follow-remote-window",
    "disable-audio",
    "disable-clipboard",
    "lock-after-session-end",
    keys::OPTION_TERMINAL_PERSISTENT,
    "privacy-mode",
    keys::OPTION_ENABLE_FILE_COPY_PASTE,
    "show-quality-monitor",
    "allow_swap_key",
    "view-only",
    "show-my-cursor",
    QRD_KEEP_RESOLUTION,
];

fn field<'a>(c: &'a mut PeerConfig, name: &str) -> Option<&'a mut bool> {
    Some(match name {
        "show-remote-cursor" => &mut c.show_remote_cursor.v,
        "follow-remote-cursor" => &mut c.follow_remote_cursor.v,
        "follow-remote-window" => &mut c.follow_remote_window.v,
        "disable-audio" => &mut c.disable_audio.v,
        "disable-clipboard" => &mut c.disable_clipboard.v,
        "lock-after-session-end" => &mut c.lock_after_session_end.v,
        keys::OPTION_TERMINAL_PERSISTENT => &mut c.terminal_persistent.v,
        "privacy-mode" => &mut c.privacy_mode.v,
        keys::OPTION_ENABLE_FILE_COPY_PASTE => &mut c.enable_file_copy_paste.v,
        "show-quality-monitor" => &mut c.show_quality_monitor.v,
        "allow_swap_key" => &mut c.allow_swap_key.v,
        "view-only" => &mut c.view_only.v,
        "show-my-cursor" => &mut c.show_my_cursor.v,
        _ => return None,
    })
}

fn switch(c: &mut PeerConfig, name: &str) -> bool {
    match field(c, name) {
        Some(v) => *v,
        None => c.options.get(name).is_some_and(|v| !v.is_empty()),
    }
}

/// A switch without a field of its own is an option, there or not.
pub(super) fn set_switch(c: &mut PeerConfig, name: &str, on: bool) {
    if let Some(v) = field(c, name) {
        *v = on;
    } else if on {
        c.options.insert(name.to_owned(), "Y".to_owned());
    } else {
        c.options.remove(name);
    }
}

/// Nothing for a name that is no switch, such as "block-input".
pub(super) fn copy_switch(from: &mut PeerConfig, to: &mut PeerConfig, name: &str) {
    if SWITCHES.contains(&name) {
        set_switch(to, name, switch(from, name));
    }
}

/// What the host was told, and what this session goes by, stays when the rest is read anew.
///
/// 重新读取其他内容时，已告诉被控端的、本会话正在遵守的开关保持不变。
pub(super) fn keep_switches(mut mine: PeerConfig, config: &mut PeerConfig) {
    for name in SWITCHES {
        copy_switch(&mut mine, config, name);
    }
}

impl LoginConfigHandler {
    /// Changes one setting: in the file as it is now, and in this session. Nothing else that
    /// another session has saved gets into this one, whose host would not know of it.
    ///
    /// 只改一项设置：改在最新的文件里，也改在本会话里。别的会话保存的其他内容不会进入本会话，因为被控端并
    /// 不知道那些变化。
    pub(super) fn qrd_save_one(&mut self, change: impl Fn(&mut PeerConfig)) {
        let mut config = self.load_config();
        change(&mut config);
        config.store(&self.id);
        change(&mut self.config);
    }
}

impl<T: InvokeUiSession> Session<T> {
    /// Why the host cannot be asked to lock now, as a translation key; empty when it can. Being
    /// connected is not enough: before the login is through, the host ignores the request but not
    /// the end of the connection. `peer_info` comes with the login, and goes before a reconnect.
    ///
    /// 现在不能请对方锁屏的原因（译文键）；可以时为空。只看“已连上”不够：登录完成之前，被控端不理会
    /// 这个请求，却照样断开。`peer_info` 随登录成功而来，重连之前清掉。
    pub fn qrd_lock_refusal(&self) -> &'static str {
        if !*self.server_keyboard_enabled.read().unwrap() {
            "qrd_lock_no_perm"
        } else if self.qrd_conn_state() != "connected"
            || self.lc.read().unwrap().peer_info.is_none()
        {
            "qrd_lock_no_link"
        } else {
            ""
        }
    }

    /// See [`LoginConfigHandler::qrd_set_view_only_once`].
    pub fn qrd_set_view_only_once(&self, on: bool) {
        let msg = self.lc.write().unwrap().qrd_set_view_only_once(on);
        if let Some(msg) = msg {
            self.send(Data::Message(msg));
        }
    }

    /// Ends the whole session and asks the host to lock its screen. False when that request could
    /// not be sent or would be refused; the session is left alone then. True only says that it
    /// went out: whether the host locked is not known.
    ///
    /// The order matters: the host handles the messages of a connection one after the other, and
    /// has to know about the lock before it reads that the connection ends.
    ///
    /// 断开整个会话并请被控端锁屏。请求发不出去或会被拒绝时返回 false，会话保持原样。返回 true 只
    /// 表示已发出，对方是否锁上并不知道。次序不能变：被控端按次序处理同一条连接上的消息，必须先
    /// 知道要锁屏，再读到连接结束。
    pub fn qrd_disconnect_and_lock(&self) -> bool {
        if !self.is_default() || !self.qrd_lock_refusal().is_empty() {
            return false;
        }
        self.send(Data::Message(lock_request()));
        self.send(Data::Close);
        true
    }
}

#[cfg(all(test, feature = "flutter"))]
mod tests {
    use super::*;
    use crate::flutter::FlutterHandler;
    use hbb_common::tokio::sync::mpsc;

    /// The device's file goes when the test ends.
    struct Id(&'static str);
    impl Drop for Id {
        fn drop(&mut self) {
            PeerConfig::remove(self.0);
        }
    }

    /// A session that is up, for a device saved with `set`, and what it sends.
    fn session(
        id: &str,
        set: impl Fn(&mut PeerConfig),
    ) -> (Session<FlutterHandler>, mpsc::UnboundedReceiver<Data>) {
        let mut config = PeerConfig::load(id);
        // With something from the user, or a list of devices that another test loads meanwhile
        // (the diagnostic package does) removes the file: this one was never logged in to.
        config.options.insert("alias".into(), "x".into());
        set(&mut config);
        config.store(id);
        let s = Session::<FlutterHandler>::default();
        s.lc.write().unwrap().initialize(
            id.into(),
            ConnType::DEFAULT_CONN,
            None,
            false,
            None,
            None,
            None,
        );
        *s.server_keyboard_enabled.write().unwrap() = true;
        *s.server_clipboard_enabled.write().unwrap() = true;
        s.connection_round_state.lock().unwrap().set_connected();
        s.lc.write().unwrap().peer_info = Some(PeerInfo::new());
        let (tx, rx) = mpsc::unbounded_channel();
        *s.sender.write().unwrap() = Some(tx);
        (s, rx)
    }

    fn option(data: Option<Data>) -> OptionMessage {
        let Some(Data::Message(msg)) = data else {
            panic!("no message");
        };
        assert!(msg.has_misc() && msg.misc().has_option());
        msg.misc().option().clone()
    }

    fn saved(id: &str) -> (bool, bool) {
        let c = PeerConfig::load(id);
        (c.view_only.v, c.lock_after_session_end.v)
    }

    const YES: BoolOption = BoolOption::Yes;
    const NO: BoolOption = BoolOption::No;

    #[test]
    fn qrd_lock_is_asked_for_before_the_end_and_not_saved() {
        // With the saved option off and on; on, it must not be flipped to off.
        for (id, lock) in [("qrd-test-lock-1", false), ("qrd-test-lock-2", true)] {
            let id = Id(id);
            let (s, mut rx) = session(id.0, |c| c.lock_after_session_end.v = lock);
            assert!(s.qrd_disconnect_and_lock());
            let o = option(rx.try_recv().ok());
            assert_eq!(o.lock_after_session_end, YES.into());
            // Nothing but the lock is asked for.
            assert_eq!(option_message(o), lock_request());
            assert!(matches!(rx.try_recv(), Ok(Data::Close)));
            assert!(rx.try_recv().is_err());
            assert_eq!(saved(id.0), (false, lock));
            assert_eq!(s.lc.read().unwrap().lock_after_session_end.v, lock);
        }
    }

    #[test]
    fn qrd_lock_is_not_asked_for_when_it_cannot_work() {
        let id = Id("qrd-test-lock-3");
        let (s, mut rx) = session(id.0, |_| {});
        *s.server_keyboard_enabled.write().unwrap() = false;
        assert!(!s.qrd_disconnect_and_lock());
        *s.server_keyboard_enabled.write().unwrap() = true;
        s.connection_round_state.lock().unwrap().new_round();
        assert!(!s.qrd_disconnect_and_lock());
        s.connection_round_state.lock().unwrap().set_connected();
        s.lc.write().unwrap().conn_type = ConnType::VIEW_CAMERA;
        assert!(!s.qrd_disconnect_and_lock());
        assert!(rx.try_recv().is_err());
        // Only watching by choice does not matter.
        s.lc.write().unwrap().conn_type = ConnType::DEFAULT_CONN;
        s.qrd_set_view_only_once(true);
        rx.try_recv().unwrap();
        assert!(s.qrd_disconnect_and_lock());
    }

    #[test]
    fn qrd_view_only_once_is_not_saved() {
        let id = Id("qrd-test-view-1");
        let (s, mut rx) = session(id.0, |c| c.lock_after_session_end.v = true);
        s.qrd_set_view_only_once(true);
        let o = option(rx.try_recv().ok());
        assert_eq!(o.disable_keyboard, YES.into());
        assert_eq!(o.disable_clipboard, YES.into());
        assert_eq!(o.enable_file_transfer, NO.into());
        // Watching does not cancel the lock the user has set for every disconnect.
        assert_eq!(o.lock_after_session_end, YES.into());
        assert!(s.get_toggle_option("view-only".into()));
        assert!(!s.is_text_clipboard_required());
        assert_eq!(saved(id.0), (false, true));
        // Something else being saved meanwhile does not take it along.
        s.lc.write().unwrap().save_view_style("adaptive".into());
        assert!(s.get_toggle_option("view-only".into()));
        assert_eq!(saved(id.0), (false, true));
        // A reconnect of this session keeps it ...
        let lc = s.lc.read().unwrap();
        let login = lc.get_option_message(true).unwrap();
        assert_eq!(login.disable_keyboard, YES.into());
        assert_eq!(login.lock_after_session_end, YES.into());
        drop(lc);
        // ... the same choice again says nothing ...
        s.qrd_set_view_only_once(true);
        assert!(rx.try_recv().is_err());
        // ... and a new request to connect starts from what is saved.
        s.lc.write().unwrap().qrd_apply_request(Default::default());
        assert!(!s.get_toggle_option("view-only".into()));
    }

    #[test]
    fn qrd_control_once_with_view_only_saved() {
        let id = Id("qrd-test-view-2");
        let (s, mut rx) = session(id.0, |c| {
            c.view_only.v = true;
            c.lock_after_session_end.v = true;
        });
        let login = s.lc.read().unwrap().get_option_message(true).unwrap();
        assert_eq!(login.disable_keyboard, YES.into());
        assert_ne!(login.lock_after_session_end, YES.into());
        s.qrd_set_view_only_once(false);
        let o = option(rx.try_recv().ok());
        assert_eq!(o.disable_keyboard, NO.into());
        assert_eq!(o.lock_after_session_end, YES.into());
        assert!(!s.get_toggle_option("view-only".into()));
        assert_eq!(saved(id.0), (true, true));
        let login = s.lc.read().unwrap().get_option_message(true).unwrap();
        assert_ne!(login.disable_keyboard, YES.into());
        // Back again: as saved.
        s.qrd_set_view_only_once(true);
        let o = option(rx.try_recv().ok());
        assert_eq!(o.disable_keyboard, YES.into());
        assert_eq!(o.lock_after_session_end, NO.into());
        assert_eq!(saved(id.0), (true, true));
    }

    #[test]
    fn qrd_the_menu_tick_saves_what_it_shows() {
        // The tick shows the state in force, and a click makes the other one the saved one.
        for (id, was, once) in [
            ("qrd-test-view-3", true, false),
            ("qrd-test-view-4", false, true),
            ("qrd-test-view-5", false, false),
        ] {
            let id = Id(id);
            let (s, mut rx) = session(id.0, |c| c.view_only.v = was);
            s.qrd_set_view_only_once(once);
            rx.try_recv().ok();
            s.toggle_option("view-only".into());
            assert_eq!(saved(id.0).0, !once);
            assert_eq!(s.get_toggle_option("view-only".into()), !once);
            let o = option(rx.try_recv().ok());
            let want = if once { NO } else { YES };
            assert_eq!(o.disable_keyboard, want.into());
        }
    }

    const PASSWORD: &str = "not-a-real-password";

    fn auto_login(c: &mut PeerConfig) {
        c.lock_after_session_end.v = true;
        for (k, v) in [("auto-login", "Y"), ("os-password", PASSWORD)] {
            c.options.insert(k.to_owned(), v.to_owned());
        }
    }

    fn password(s: &Session<FlutterHandler>) -> String {
        s.lc.read().unwrap().should_auto_login()
    }

    /// A session writes the one thing that was clicked, not the settings as they were when it began.
    #[test]
    fn qrd_a_toggle_keeps_what_was_changed_elsewhere() {
        let id = Id("qrd-test-toggle-1");
        let (s, _rx) = session(id.0, |_| {});
        let mut c = PeerConfig::load(id.0);
        c.view_style = "adaptive".into();
        c.options.insert("other".into(), "new".into());
        c.options.insert("set-meanwhile".into(), "Y".into());
        c.store(id.0);
        s.toggle_option("clicked".into());
        let c = PeerConfig::load(id.0);
        assert_eq!(c.view_style, "adaptive");
        assert_eq!(c.options["other"], "new");
        assert_eq!(c.options["clicked"], "Y");
        assert!(s.get_toggle_option("clicked".into()));
        s.toggle_option("clicked".into());
        assert!(!s.get_toggle_option("clicked".into()));
        let c = PeerConfig::load(id.0);
        assert!(!c.options.contains_key("clicked"));
        assert_eq!(c.options["set-meanwhile"], "Y");
    }

    /// What the session shows is what a click turns round, also if the file says otherwise.
    #[test]
    fn qrd_a_toggle_is_the_opposite_of_what_is_shown() {
        let id = Id("qrd-test-toggle-2");
        let (s, _rx) = session(id.0, |_| {});
        let mut c = PeerConfig::load(id.0);
        c.options.insert("clicked".into(), "Y".into());
        c.store(id.0);
        assert!(!s.get_toggle_option("clicked".into()));
        s.toggle_option("clicked".into());
        assert!(s.get_toggle_option("clicked".into()));
        assert_eq!(PeerConfig::load(id.0).options["clicked"], "Y");
    }

    /// The switches of a session are those its host was told. Another session that saves the
    /// opposite changes nothing here, whatever is saved here next.
    #[test]
    fn qrd_what_another_session_saves_does_not_change_this_one() {
        type Act = fn(&Session<FlutterHandler>);
        let acts: [(&str, Act); 8] = [
            ("generic", |s| s.toggle_option("clicked".into())),
            ("named", |s| s.toggle_option("show-quality-monitor".into())),
            ("option", |s| s.set_option("k".into(), "v".into())),
            ("style", |s| {
                s.lc.write().unwrap().save_view_style("adaptive".into())
            }),
            ("failures", |s| s.lc.write().unwrap().set_direct_failure(1)),
            ("whole", |s| s.save_config(s.load_config())),
            ("told", |s| {
                s.lc.write().unwrap().qrd_privacy_told(true, None)
            }),
            ("login", |s| {
                s.lc.write().unwrap().handle_peer_info(&PeerInfo::new())
            }),
        ];
        let id = Id("qrd-test-other-1");
        for (what, act) in acts {
            for name in SWITCHES {
                if what == "named" && name == "show-quality-monitor" {
                    continue;
                }
                PeerConfig::remove(id.0);
                let (s, _rx) = session(id.0, |c| set_switch(c, name, true));
                let mut other = PeerConfig::load(id.0);
                set_switch(&mut other, name, false);
                other.store(id.0);
                act(&s);
                assert!(s.get_toggle_option(name.into()), "{what}: {name}");
                let now = switch(&mut PeerConfig::load(id.0), name);
                let told = what == "told" && name == "privacy-mode";
                assert_eq!(now, told, "{what}: {name}");
                let lc = s.lc.read().unwrap();
                let login = lc.get_option_message(true).unwrap();
                match name {
                    "view-only" => assert_eq!(login.disable_keyboard, YES.into(), "{what}"),
                    "disable-clipboard" => {
                        assert_eq!(login.disable_clipboard, YES.into(), "{what}")
                    }
                    _ => {}
                }
            }
        }
    }

    /// Every switch: a click turns round what is shown, and saves that.
    #[test]
    fn qrd_each_switch_is_turned_round_and_saved() {
        let id = Id("qrd-test-switch-1");
        // The host says when its privacy mode has changed; a click only asks for it.
        for name in SWITCHES.into_iter().filter(|n| *n != "privacy-mode") {
            PeerConfig::remove(id.0);
            let (s, _rx) = session(id.0, |_| {});
            for _ in 0..2 {
                let want = !s.get_toggle_option(name.into());
                // The file says already what the click is to give.
                let mut c = PeerConfig::load(id.0);
                set_switch(&mut c, name, want);
                c.store(id.0);
                s.toggle_option(name.into());
                assert_eq!(s.get_toggle_option(name.into()), want, "{name}");
                let now = switch(&mut PeerConfig::load(id.0), name);
                assert_eq!(now, want, "{name}");
            }
        }
    }

    /// A click only asks for the host's privacy mode. What another session has saved meanwhile
    /// stays until the host has answered this one.
    #[test]
    fn qrd_asking_for_privacy_saves_nothing() {
        let id = Id("qrd-test-switch-2");
        for on in [false, true] {
            let (s, mut rx) = session(id.0, |c| c.privacy_mode.v = on);
            let mut other = PeerConfig::load(id.0);
            other.privacy_mode.v = !on;
            other.store(id.0);
            s.toggle_option("privacy-mode".into());
            let want = if on { NO } else { YES };
            assert_eq!(option(rx.try_recv().ok()).privacy_mode, want.into());
            assert_eq!(s.get_toggle_option("privacy-mode".into()), on);
            assert_eq!(PeerConfig::load(id.0).privacy_mode.v, !on);
            for told in [on, !on] {
                s.lc.write().unwrap().qrd_privacy_told(told, None);
                assert_eq!(s.get_toggle_option("privacy-mode".into()), told);
                assert_eq!(PeerConfig::load(id.0).privacy_mode.v, told);
            }
        }
    }

    #[test]
    fn qrd_connecting_to_watch_sends_neither_password_nor_clipboard() {
        // Asked for on the device's card, or saved.
        for (id, asked) in [("qrd-test-watch-1", true), ("qrd-test-watch-2", false)] {
            let id = Id(id);
            let (s, _rx) = session(id.0, |c| {
                auto_login(c);
                c.view_only.v = !asked;
            });
            if asked {
                s.lc.write().unwrap().qrd_start_watching();
            }
            // Known before the login goes out, and long before the window hears of the host.
            let login = s.lc.read().unwrap().get_option_message(true).unwrap();
            assert_eq!(login.disable_keyboard, YES.into());
            assert_eq!(login.disable_clipboard, YES.into());
            assert_eq!(password(&s), "");
            assert!(!s.get_permission_config().is_text_clipboard_required());
            assert_eq!(saved(id.0).0, !asked);
        }
        // Without either, as ever.
        let id = Id("qrd-test-watch-3");
        let (s, _rx) = session(id.0, auto_login);
        assert_eq!(password(&s), PASSWORD);
        assert!(s.get_permission_config().is_text_clipboard_required());
    }

    #[test]
    fn qrd_the_wish_to_watch_counts_once() {
        let id = Id("qrd-test-watch-4");
        let (s, _rx) = session(id.0, auto_login);
        // "Watch" in a tab whose session is over, then an ordinary "Connect" there.
        let watch = serde_json::from_str(r#"{"viewOnly":true}"#).unwrap();
        s.lc.write().unwrap().qrd_apply_request(watch);
        assert!(s.get_toggle_option("view-only".into()));
        assert_eq!(password(&s), "");
        s.lc.write().unwrap().qrd_apply_request(Default::default());
        assert!(!s.get_toggle_option("view-only".into()));
        assert_eq!(password(&s), PASSWORD);
        assert!(!saved(id.0).0);
        // Not for file transfer and the like.
        s.lc.write().unwrap().conn_type = ConnType::FILE_TRANSFER;
        s.lc.write().unwrap().qrd_start_watching();
        assert!(!s.get_toggle_option("view-only".into()));
    }

    #[test]
    fn qrd_no_lock_is_asked_for_before_the_login() {
        let id = Id("qrd-test-lock-4");
        let (s, mut rx) = session(id.0, |_| {});
        // Up, but the host still waits for a password or for somebody to accept.
        s.lc.write().unwrap().peer_info = None;
        assert!(!s.qrd_disconnect_and_lock());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn qrd_the_password_is_not_sent_later_either() {
        let id = Id("qrd-test-watch-5");
        let (s, mut rx) = session(id.0, auto_login);
        s.lc.write().unwrap().qrd_start_watching();
        s.lc.write().unwrap().qrd_note_watching();
        // Control, and a reconnect with it.
        s.qrd_set_view_only_once(false);
        assert_eq!(option(rx.try_recv().ok()).disable_keyboard, NO.into());
        assert_eq!(password(&s), "");
        assert!(s.get_permission_config().is_text_clipboard_required());
        s.lc.write().unwrap().qrd_apply_request(Default::default());
        assert_eq!(password(&s), PASSWORD);
    }
}
