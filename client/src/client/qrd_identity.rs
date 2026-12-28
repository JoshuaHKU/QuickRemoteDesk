//! Doc 72 §2: tells when a device the user has connected to before now has another key.
//!
//! The ID server says which key a device has, so a server that lies, or somebody who registered the
//! device's ID with a key of his own, can put another machine in its place. After each encrypted
//! login the key is noted with the device ([`PeerConfig::qrd_set_known_key`]); a later connection
//! where it differs, or cannot be verified any more, is held until the user has agreed. Nothing is
//! sent before that, and after it nothing that proves a password or an account by itself: the user
//! has to type the password ([`Identity::untrusted`]).
//!
//! Whoever answers can say "logged in" to any password, so a login proves nothing about him. What
//! protects the user is that agreeing to a new key forgets every secret saved for the device
//! ([`LoginConfigHandler::qrd_wipe_saved`]): from then on only what the user enters and saves for the
//! new key goes out by itself. The new key is noted only after a login with a typed password, or if
//! the user has compared its fingerprint with the one the device shows ([`Answer::Checked`], for
//! devices that take no password); until then each session asks again.
//!
//! The first connection trusts whatever key it finds. Direct connections by address have no ID that
//! a server vouches for, and the encrypted LAN port has pins of its own (`qrd_lan`).
//!
//! 文档 72 §2：以前连过的设备如今换了密钥时，告诉用户。
//!
//! 设备的公钥由 ID 服务器说了算，所以服务器说谎，或有人用自己的密钥登记了这个编号，都能让另一台机器顶替
//! 它。每次加密登录成功后，把公钥记在该设备名下；以后再连时若公钥不同，或者不再能核实，就先停下来等用户同意。
//! 在此之前什么都不发；同意之后也不自动发任何能证明密码或账号的内容，必须由用户手工输入密码。
//!
//! 对方可以对任何密码回答“登录成功”，所以登录成功并不能证明它是谁。真正保护用户的是：同意新公钥时，忘掉为该
//! 设备保存的一切机密（[`LoginConfigHandler::qrd_wipe_saved`]），此后自动发出的只有用户为新公钥重新输入并
//! 保存的内容。只有用手工输入的密码登录成功后，或用户核对过设备上显示的指纹（[`Answer::Checked`]，用于不收
//! 密码的设备），才记下新公钥，在此之前每个会话都会再问。
//!
//! 首次连接见到什么公钥就信任什么。按地址直连没有服务器担保的编号；局域网加密端口有自己的绑定记录
//! （`qrd_lan`）。

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    /// The key is the known one, there is none to compare with, or this kind of connection has none.
    ///
    /// 公钥与记录相同，或没有记录可比，或这种连接本来就没有。
    #[default]
    Expected,
    /// The server names another key than last time.
    Changed,
    /// It cannot be told whose key it is: the server gave none, or the connection is not encrypted.
    ///
    /// 无法确认是谁的公钥：服务器没有给出，或连接没有加密。
    Unverified,
}

/// What the user says about a device whose key is not the known one.
///
/// 设备公钥与记录不同时，用户的回答。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Disconnect,
    /// Go on, and ask again next time unless a typed password logs in.
    ///
    /// 继续；除非用手工输入的密码登录成功，下次再问。
    GoOn,
    /// Go on, and the key is the device's: the user has compared the fingerprint.
    ///
    /// 继续，并且用户核对过指纹，这就是该设备的公钥。
    Checked,
}

impl Answer {
    /// As the window sends it. Anything unknown is a "no".
    pub fn parse(s: &str) -> Self {
        match s {
            "Y" => Self::GoOn,
            "checked" => Self::Checked,
            _ => Self::Disconnect,
        }
    }
}

/// What is known about the device at the other end of one connection.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identity {
    state: State,
    /// The server that vouches for the key, and the key: noted after the login. Only on an encrypted
    /// connection, whose handshake the owner of the key has signed.
    ///
    /// 担保公钥的服务器和公钥本身，登录后写入记录。只有加密的连接才有：它的握手由公钥的主人签过名。
    to_note: Option<(String, String)>,
    secured: bool,
    /// The last login sent on this connection carries a password the user typed for it.
    ///
    /// 本连接上最后一次发出的登录，带的是用户为它手工输入的密码。
    typed: bool,
    /// The user has compared the fingerprint of this key ([`Answer::Checked`]).
    ///
    /// 用户核对过这个公钥的指纹（[`Answer::Checked`]）。
    checked: bool,
    noted: bool,
}

impl Identity {
    /// The user has to type the password; nothing saved is sent, nor the account's proof.
    ///
    /// 必须由用户输入密码；保存的一切和账号证明都不发送。
    pub fn untrusted(&self) -> bool {
        self.state != State::Expected
    }

    /// Whether a password the user typed went out with the login, and has not been refused.
    pub fn set_typed(&mut self, typed: bool) {
        self.typed = typed;
    }

    pub(super) fn typed(&self) -> bool {
        self.typed
    }

    /// Once logged in: whether what the device says and what the user saves may be kept for later
    /// connections. A new key counts only over an encrypted connection, and with a typed password or
    /// a fingerprint the user has compared.
    ///
    /// 登录成功后：设备说的内容和用户要保存的内容，能否留给以后的连接。新公钥只有在加密连接上、并且用手工输入的
    /// 密码登录或由用户核对过指纹，才算数。
    fn settled(&self) -> bool {
        match self.state {
            State::Expected => true,
            State::Changed => (self.typed || self.checked) && self.to_note.is_some(),
            State::Unverified => false,
        }
    }

    /// `known`: the record. `pk`: the key the server signed for this ID. `secured`: whether the
    /// connection is encrypted; a handshake that falls back to plaintext returns the key all the same.
    ///
    /// `known` 是记录；`pk` 是服务器为该编号签名的公钥；`secured` 是连接是否已加密，握手退回明文时也会
    /// 返回公钥，所以两者都要看。
    fn judge(server: &str, known: Option<&str>, pk: Option<&[u8]>, secured: bool) -> Self {
        let now = pk
            .filter(|pk| pk.len() == sign::PUBLICKEYBYTES)
            .map(hex_digest);
        let state = match (known, &now) {
            (None, _) => State::Expected,
            (Some(known), Some(now)) if known != now => State::Changed,
            (Some(_), Some(_)) if secured => State::Expected,
            (Some(_), _) => State::Unverified,
        };
        Self {
            state,
            to_note: now.filter(|_| secured).map(|k| (server.to_owned(), k)),
            secured,
            ..Default::default()
        }
    }

    #[cfg(test)]
    pub fn changed_for_test(to_note: Option<(String, String)>) -> Self {
        Self {
            state: State::Changed,
            secured: to_note.is_some(),
            to_note,
            ..Default::default()
        }
    }
}

fn hex_digest(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// How records name the server with the key `key`; `None` if that is no key.
fn server_name(key: &str) -> Option<String> {
    get_rs_pk(key).map(|pk| hex_digest(&pk.0)[..32].to_owned())
}

#[cfg(test)]
thread_local! {
    /// What the next [`check`] on this thread finds: the tests connect by address.
    pub static FOUND: std::cell::RefCell<Option<Identity>> = const { std::cell::RefCell::new(None) };
}

fn find(
    interface: &impl Interface,
    server_key: &str,
    pk: Option<&[u8]>,
    secured: bool,
) -> Identity {
    #[cfg(test)]
    if let Some(found) = FOUND.with(|f| f.borrow().clone()) {
        return found;
    }
    let direct = crate::common::is_direct_ip_access(&interface.get_id());
    let lc = interface.get_lch();
    let lc = lc.read().unwrap();
    let nothing_to_compare = Identity {
        secured,
        ..Default::default()
    };
    if direct || lc.qrd_lan.is_some() {
        return nothing_to_compare;
    }
    let key = match lc.other_server.as_ref() {
        Some((_, _, key)) => key,
        None => server_key,
    };
    let Some(server) = server_name(key) else {
        return nothing_to_compare;
    };
    match PeerConfig::qrd_known_key(&lc.id, &server) {
        Ok(known) => Identity::judge(&server, known.as_deref(), pk, secured),
        Err(err) => {
            log::error!("cannot read the known key of {}: {err}", lc.id);
            Identity {
                state: State::Unverified,
                secured,
                ..Default::default()
            }
        }
    }
}

/// How the device's key compares with the one noted for it. For a restart or shutdown (doc 72
/// §7.3): there nobody is asked, and nothing is sent unless it is [`State::Expected`].
///
/// 设备的公钥与记录相比如何。用于重启和关机（文档 72 §7.3）：那里不询问用户，只要不是
/// [`State::Expected`] 就什么都不发。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn compare(
    interface: &impl Interface,
    server_key: &str,
    pk: Option<&[u8]>,
    secured: bool,
) -> State {
    find(interface, server_key, pk, secured).state
}

/// Right after the handshake, before anything else is sent or read: compares the device's key with
/// the one noted, and asks the user if it is not the same. `None`: disconnect. Closing the window or
/// the session counts as "no"; where there is no window, nobody can say "yes". What it returns must
/// be in `LoginConfigHandler::qrd_identity` before the login.
///
/// 紧接在握手之后、收发任何内容之前调用：核对设备公钥与记录，不同就询问用户。返回 `None` 表示断开。关闭窗口
/// 或会话按“否”处理；没有窗口时谁也无法回答“是”。返回值必须在登录之前放进
/// `LoginConfigHandler::qrd_identity`。
pub async fn check(
    interface: &impl Interface,
    receiver: &mut UnboundedReceiver<Data>,
    server_key: &str,
    pk: Option<&[u8]>,
    secured: bool,
) -> Option<Identity> {
    let lc = interface.get_lch();
    lc.write().unwrap().qrd_follow_wipe();
    let mut found = find(interface, server_key, pk, secured);
    if !found.untrusted() {
        return Some(found);
    }
    let id = interface.get_id();
    // Whoever operates the session for the user was let in for the other device.
    // 替用户操作会话的 AI，当初得到的许可是针对原来那台设备的。
    lc.read().unwrap().qrd_agent.set_device("");
    let key = found.to_note.as_ref().map(|(_, k)| k.clone());
    // Once per session and key, else each port of a tunnel asks again, and so does a connection the
    // device gave up while the user was checking. The password still has to be typed.
    // 每个会话对同一公钥只问一次，否则隧道的每个端口、以及用户核对期间被对方断开的连接，都要再问一遍。
    // 密码仍然必须手工输入。
    let agreed = lc.read().unwrap().qrd_identity_agreed.clone();
    let agreed = agreed.filter(|(k, _)| Some(k) == key.as_ref());
    if let Some((_, checked)) = agreed {
        found.checked = checked;
    } else {
        log::warn!(
            "the key of {id} is not the one known ({:?}): asking",
            found.state
        );
        interface.msgbox(
            MSG_TYPE,
            "qrd_key_changed_title",
            match found.state {
                State::Changed => "qrd_key_changed_tip",
                _ => "qrd_key_unverified_tip",
            },
            // Only a key whose owner has signed the handshake can be compared and kept.
            // 只有签过本次握手的公钥，才能拿来核对并记住。
            &pk.filter(|_| key.is_some())
                .map(|pk| crate::common::pk_to_fingerprint(pk.to_vec()))
                .unwrap_or_default(),
        );
        let answer = loop {
            match receiver.recv().await {
                Some(Data::QrdIdentityAnswer(answer)) => break answer,
                None | Some(Data::Close) | Some(Data::RejectInsecureConnection) => {
                    break Answer::Disconnect
                }
                // Also passwords typed before, for the device as it was.
                // 包括之前为原来那台设备输入的密码。
                Some(_) => {}
            }
        };
        log::info!("the key of {id}: {answer:?}");
        if answer == Answer::Disconnect {
            return None;
        }
        found.checked = answer == Answer::Checked && key.is_some();
        // Not when agreed to before: what is there now was entered for the new key.
        // 之前已同意过的不再清除：现在有的都是为新公钥输入的。
        let mut lc = lc.write().unwrap();
        let proven = key.is_some();
        lc.qrd_identity_agreed = key.map(|k| (k, found.checked));
        lc.qrd_forget_secrets();
        // Without encryption nobody has shown to have the new key, so what is saved stays, unused.
        // 没有加密时，对方并没有证明自己持有新公钥：保存的内容留着，但这次不用。
        if found.state == State::Changed && proven {
            lc.qrd_wipe_saved();
        }
    }
    Some(found)
}

/// Whether a login refused for `err` may still go through with the password it carried. Any other
/// refusal means that a login after it is somebody at the device letting us in.
///
/// 因 `err` 被拒的登录，是否仍可能凭它带的密码通过。其他情况下，之后若登录成功，就是有人在对方设备上点了接受。
pub fn password_stands(err: &str) -> bool {
    [
        REQUIRE_2FA,
        LOGIN_MSG_2FA_WRONG,
        LOGIN_MSG_DESKTOP_SESSION_NOT_READY,
        LOGIN_MSG_DESKTOP_XSESSION_FAILED,
    ]
    .contains(&err)
}

/// Not one that starts a new attempt by itself (`check_if_retry`).
pub const MSG_TYPE: &str = "qrd-identity-nocancel";

/// Set when a device's key was changed with the user's consent; another value each time.
///
/// The passwords in address books and preset ones were made for the device as it was, and are never
/// used for it by themselves again; a password saved after the change is.
///
/// 用户同意设备换公钥时写入，每次的值都不同。
///
/// 地址簿里的和预设的密码是给原来那台设备的，此后不再自动用于它；换公钥之后保存的密码照常使用。
const WIPED: &str = "qrd-key-changed";

/// What `PeerConfig::options` holds that logs in, or carries on something begun, at the device.
///
/// `PeerConfig::options` 里能用来登录设备、或接续其上已有内容的项。
const SECRETS: [&str; 8] = [
    "os-username",
    "os-password",
    "auto-login",
    "rdp_username",
    "rdp_password",
    // Skips the two-step code.
    "trust-this-device",
    "terminal-service-id",
    "terminal-admin-service-id",
];

/// What the device says about itself while it may be another one: only this session goes by it.
///
/// 设备可能是别人顶替时，它对自己的描述只在本会话里有效。
#[derive(Default)]
pub(super) struct Told {
    info: Option<PeerInfoSerde>,
    /// The one that fits its system.
    pub(super) keyboard: Option<String>,
    /// On or off, and how.
    privacy: Option<(bool, Option<String>)>,
}

impl Told {
    pub(super) fn apply(&self, config: &mut PeerConfig) {
        if let Some(info) = &self.info {
            config.info = info.clone();
        }
        if let Some(mode) = &self.keyboard {
            config.keyboard_mode = mode.clone();
        }
        if let Some((on, how)) = &self.privacy {
            config.privacy_mode.v = *on;
            if let Some(how) = how {
                let key = "privacy-mode-impl-key".to_owned();
                config.options.insert(key, how.clone());
            }
        }
    }
}

fn wiped(config: &PeerConfig) -> String {
    config.options.get(WIPED).cloned().unwrap_or_default()
}

impl LoginConfigHandler {
    /// The config was read from the file.
    pub(super) fn qrd_config_loaded(&mut self) {
        self.qrd_wiped = wiped(&self.config);
        self.qrd_told = Default::default();
    }

    /// Before a connection: if another session has accepted a new key since, what this one holds in
    /// memory is for the device as it was.
    ///
    /// 连接之前：如果别的会话在此期间接受了新公钥，本会话内存里的内容就是给原来那台设备的。
    fn qrd_follow_wipe(&mut self) {
        if self.id.is_empty() {
            return;
        }
        let config = self.load_config();
        if wiped(&config) != self.qrd_wiped {
            self.qrd_forget_secrets();
            self.remember = !config.password.is_empty();
            self.qrd_unread = config.qrd_unread;
            self.config = config;
            self.qrd_config_loaded();
        }
    }

    /// Forgets, on disk too, all that was saved for the device as it was.
    ///
    /// 连同磁盘上的一起，忘掉为原来那台设备保存的一切机密。
    fn qrd_wipe_saved(&mut self) {
        let mut config = self.load_config();
        config.password.clear();
        config.options.retain(|k, _| !SECRETS.contains(&&k[..]));
        let mark = format!("{:016x}", rand::random::<u64>());
        config.options.insert(WIPED.to_owned(), mark);
        self.remember = false;
        self.save_config(config);
        self.qrd_config_loaded();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        crate::qrd_fv_unlock::forget(&self.id);
    }

    /// Whether passwords from an address book or preset ones may be used, see [`WIPED`].
    pub(super) fn qrd_may_use_books(&self) -> bool {
        self.qrd_wiped.is_empty()
    }

    /// Which change of the device's key this session has followed; another value after each.
    ///
    /// 本会话已经跟上设备的哪一次换公钥，每换一次值都不同。
    pub fn qrd_key_change(&self) -> &str {
        &self.qrd_wiped
    }

    /// Whether what this connection brings may be stored with the device. Not if the key is still in
    /// doubt, nor if another session has accepted a newer one meanwhile.
    ///
    /// 本次连接带来的内容能否存到该设备名下。公钥还存疑时不行；别的会话在此期间接受了更新的公钥时也不行。
    pub(super) fn qrd_may_store(&self) -> bool {
        self.qrd_identity.settled() && wiped(&self.load_config()) == self.qrd_wiped
    }

    /// Whether to believe the device about how to unlock it later: the user will type the password of
    /// its system there (`qrd_fv_unlock`).
    ///
    /// 设备说的“以后怎样解锁它”能否相信：用户会在那里输入它的系统密码（`qrd_fv_unlock`）。
    pub fn qrd_may_store_unlock(&self) -> bool {
        self.qrd_identity.secured && self.qrd_may_store()
    }

    /// After the login of a device that is not to be stored: `config` counts for this session only.
    pub(super) fn qrd_only_told(&mut self, config: PeerConfig) {
        self.qrd_told.info = Some(config.info);
        self.qrd_told.keyboard = Some(config.keyboard_mode);
        // Its time shows in the list of recent devices.
        self.save_config(self.load_config());
    }

    /// The device has switched its privacy mode on or off.
    pub fn qrd_privacy_told(&mut self, on: bool, how: Option<String>) {
        let told = Told {
            privacy: Some((on, how)),
            ..Default::default()
        };
        if self.qrd_may_store() {
            self.qrd_save_one(|c| told.apply(c));
        } else {
            self.qrd_told.privacy = told.privacy;
            self.qrd_told.apply(&mut self.config);
        }
    }

    /// The device names a terminal session to come back to.
    pub fn qrd_terminal_told(&mut self, service_id: String) {
        if self.qrd_may_store() {
            self.set_option(self.get_key_terminal_service_id().to_owned(), service_id);
        }
    }

    /// Everything this session would log in with unasked.
    ///
    /// 本会话不经询问就会用来登录的一切。
    fn qrd_forget_secrets(&mut self) {
        self.password = Default::default();
        self.password_source = Default::default();
        self.shared_password = None;
        self.qrd_request_password = None;
        self.qrd_handover = None;
        self.switch_uuid = None;
        self.qrd_password_prompt_at = None;
        self.qrd_preset_void = true;
    }

    /// Takes out of a login what a machine in the device's place could use at the device itself.
    ///
    /// 从登录消息里去掉顶替者能拿去登录真设备的内容。
    pub(super) fn qrd_bare_login(&self, lr: &mut LoginRequest) {
        if self.qrd_identity.untrusted() {
            lr.qrd_same_sig.clear();
            lr.qrd_handover.clear();
            // Skips the two-step code.
            lr.hwid.clear();
            // Names a recent session, which needs no password.
            lr.session_id = rand::random();
        }
    }

    /// The device let us in. Its key is noted if that may be ([`Self::qrd_may_store`]), and once per
    /// connection: it may tell about itself again much later, when another session has noted a newer
    /// key.
    ///
    /// 设备已让我们登录。条件允许时（[`Self::qrd_may_store`]）记下它的公钥，每条连接只记一次：设备很久以后还
    /// 可能再发一次自己的信息，那时别的会话也许已经记下更新的公钥。
    pub(super) fn qrd_note_identity(&mut self) {
        if self.qrd_identity.noted || !self.qrd_may_store() {
            return;
        }
        if let Some((server, key)) = &self.qrd_identity.to_note {
            PeerConfig::qrd_set_known_key(&self.id, server, key);
            self.qrd_identity.noted = true;
        }
    }
}

#[cfg(test)]
mod qrd_identity_tests {
    use super::*;
    use hbb_common::tokio::sync::mpsc::unbounded_channel;

    const K1: &[u8] = &[1; 32];
    const K2: &[u8] = &[2; 32];

    fn state(known: Option<&[u8]>, pk: Option<&[u8]>, secured: bool) -> State {
        let known = known.map(hex_digest);
        Identity::judge("s", known.as_deref(), pk, secured).state
    }

    #[test]
    fn what_counts_as_another_device() {
        // Never seen: trusted, encrypted or not (that has a question of its own).
        for secured in [true, false] {
            assert_eq!(state(None, Some(K1), secured), State::Expected);
            assert_eq!(state(None, None, secured), State::Expected);
        }
        assert_eq!(state(Some(K1), Some(K1), true), State::Expected);
        assert_eq!(state(Some(K1), Some(K2), true), State::Changed);
        assert_eq!(state(Some(K1), Some(K2), false), State::Changed);
        // The device signed with another key than the server says, no key at all, a broken one.
        assert_eq!(state(Some(K1), Some(K1), false), State::Unverified);
        assert_eq!(state(Some(K1), None, false), State::Unverified);
        assert_eq!(state(Some(K1), Some(&[]), true), State::Unverified);
    }

    #[test]
    fn only_an_encrypted_connection_is_noted() {
        let note = |pk, secured| Identity::judge("s", None, pk, secured).to_note;
        assert_eq!(note(Some(K1), true), Some(("s".into(), hex_digest(K1))));
        assert_eq!(note(Some(K1), false), None);
        assert_eq!(note(None, false), None);
    }

    fn key(b: u8) -> String {
        crate::encode64([b; 32])
    }

    /// Records what the window would show; everything a login sends goes to `peer`.
    #[derive(Clone)]
    struct Ui {
        lc: Arc<RwLock<LoginConfigHandler>>,
        shown: Arc<Mutex<Vec<(String, String)>>>,
        fingerprint: Arc<Mutex<String>>,
    }

    impl Ui {
        fn new(id: &str) -> Self {
            let lc = LoginConfigHandler {
                id: id.to_owned(),
                ..Default::default()
            };
            Self {
                lc: Arc::new(RwLock::new(lc)),
                shown: Default::default(),
                fingerprint: Default::default(),
            }
        }

        fn shown(&self) -> Vec<(String, String)> {
            std::mem::take(&mut self.shown.lock().unwrap())
        }

        /// One connection up to the login; `answers`: what the user does.
        async fn check(
            &self,
            server: &str,
            pk: Option<&[u8]>,
            secured: bool,
            answers: Vec<Data>,
        ) -> Option<Identity> {
            let (tx, mut rx) = unbounded_channel();
            for a in answers {
                tx.send(a).ok();
            }
            drop(tx);
            let found = check(self, &mut rx, server, pk, secured).await;
            if let Some(found) = &found {
                self.lc.write().unwrap().qrd_identity = found.clone();
            }
            found
        }

        fn log_in(&self) {
            let mut pi = PeerInfo::new();
            pi.version = "1.4.9".into();
            pi.platform = "Linux".into();
            self.lc.write().unwrap().handle_peer_info(&pi);
        }

        /// The login sent for a device's greeting.
        async fn greeted(&self) -> LoginRequest {
            let (mut far, mut near) = pair().await;
            let hash = Hash {
                salt: "salt".into(),
                challenge: "challenge".into(),
                ..Default::default()
            };
            handle_hash(self.lc.clone(), "preset", hash, self, &mut near).await;
            login(&mut far).await
        }

        async fn typed(&self, password: &str) -> LoginRequest {
            let (mut far, mut near) = pair().await;
            let (u, p) = (String::new(), String::new());
            handle_login_from_ui(self.lc.clone(), u, p, password.into(), true, &mut near).await;
            login(&mut far).await
        }
    }

    async fn pair() -> (Stream, Stream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let near = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (far, _) = l.accept().await.unwrap();
        (Stream::from(far, addr), Stream::from(near, addr))
    }

    async fn login(far: &mut Stream) -> LoginRequest {
        let b = far.next().await.unwrap().unwrap();
        match Message::parse_from_bytes(&b).unwrap().union {
            Some(message::Union::LoginRequest(lr)) => lr,
            m => panic!("{m:?}"),
        }
    }

    #[async_trait]
    impl Interface for Ui {
        fn send(&self, _: Data) {}
        fn msgbox(&self, kind: &str, _: &str, text: &str, link: &str) {
            *self.fingerprint.lock().unwrap() = link.to_owned();
            let mut shown = self.shown.lock().unwrap();
            shown.push((kind.to_owned(), text.to_owned()));
        }
        fn handle_login_error(&self, _: &str) -> bool {
            true
        }
        fn handle_peer_info(&self, _: PeerInfo) {}
        fn set_multiple_windows_session(&self, _: Vec<WindowsSession>) {}
        async fn handle_hash(&self, _: &str, _: Hash, _: &mut Stream) {}
        async fn handle_login_from_ui(
            &self,
            _: String,
            _: String,
            _: String,
            _: bool,
            _: &mut Stream,
        ) {
        }
        async fn handle_test_delay(&self, _: TestDelay, _: &mut Stream) {}
        fn get_lch(&self) -> Arc<RwLock<LoginConfigHandler>> {
            self.lc.clone()
        }
    }

    /// The device's file goes when the test ends.
    struct Id(&'static str);
    impl Drop for Id {
        fn drop(&mut self) {
            PeerConfig::remove(self.0);
        }
    }

    const YES: fn() -> Vec<Data> = || vec![Data::QrdIdentityAnswer(Answer::GoOn)];

    #[tokio::test]
    async fn a_new_key_is_only_taken_after_a_login() {
        let id = Id("qrd-test-identity-1");
        let (s1, s2) = (key(9), key(8));
        let ui = Ui::new(id.0);
        // First time: nothing asked. The login fails: nothing noted.
        assert!(!ui
            .check(&s1, Some(K1), true, vec![])
            .await
            .unwrap()
            .untrusted());
        assert!(!ui
            .check(&s1, Some(K2), true, vec![])
            .await
            .unwrap()
            .untrusted());
        ui.check(&s1, Some(K1), true, vec![]).await.unwrap();
        ui.log_in();
        assert!(!ui
            .check(&s1, Some(K1), true, vec![])
            .await
            .unwrap()
            .untrusted());
        assert!(ui.shown().is_empty());
        // Another server has a record of its own.
        assert!(!ui
            .check(&s2, Some(K2), true, vec![])
            .await
            .unwrap()
            .untrusted());
        ui.log_in();
        assert!(ui.shown().is_empty());

        // Another key: asked; accepted, but the login does not work out.
        assert!(ui
            .check(&s1, Some(K2), true, YES())
            .await
            .unwrap()
            .untrusted());
        let changed = (MSG_TYPE.to_owned(), "qrd_key_changed_tip".to_owned());
        assert_eq!(ui.shown(), [changed.clone()]);
        // Agreed for this session, but still not trusted; another session asks.
        assert!(ui
            .check(&s1, Some(K2), true, vec![])
            .await
            .unwrap()
            .untrusted());
        assert!(ui.shown().is_empty());
        let other = Ui::new(id.0);
        assert!(other.check(&s1, Some(K2), true, vec![]).await.is_none());
        assert_eq!(other.shown(), [changed]);
        // Somebody at the device lets it in: not known by that.
        ui.log_in();
        assert!(ui.check(&s1, Some(K2), true, vec![]).await.is_some());
        assert!(ui.shown().is_empty());
        assert!(other.check(&s1, Some(K2), true, vec![]).await.is_none());
        // Nor by a password it refused, with an "accept" afterwards.
        ui.typed("wrong").await;
        handle_login_error(ui.lc.clone(), LOGIN_MSG_PASSWORD_WRONG, &ui);
        ui.shown();
        ui.log_in();
        assert!(other.check(&s1, Some(K2), true, vec![]).await.is_none());
        // It takes a typed one: known from now on, and the first one is the stranger.
        ui.typed("typed").await;
        handle_login_error(ui.lc.clone(), REQUIRE_2FA, &ui);
        ui.shown();
        ui.log_in();
        let again = Ui::new(id.0);
        assert!(!again
            .check(&s1, Some(K2), true, vec![])
            .await
            .unwrap()
            .untrusted());
        assert!(again.check(&s1, Some(K1), true, vec![]).await.is_none());
        // The other server's record is as it was.
        assert!(!again
            .check(&s2, Some(K2), true, vec![])
            .await
            .unwrap()
            .untrusted());
    }

    #[tokio::test]
    async fn no_key_or_no_encryption_is_asked_about_and_never_noted() {
        let id = Id("qrd-test-identity-2");
        let s = key(9);
        let ui = Ui::new(id.0);
        ui.check(&s, Some(K1), true, vec![]).await.unwrap();
        ui.log_in();
        for (pk, secured) in [(None, false), (Some(K1), false)] {
            let tip = (MSG_TYPE.to_owned(), "qrd_key_unverified_tip".to_owned());
            assert!(ui.check(&s, pk, secured, vec![]).await.is_none());
            assert_eq!(ui.shown(), [tip.clone()]);
            assert!(ui.check(&s, pk, secured, YES()).await.unwrap().untrusted());
            ui.log_in();
            // Each time, as there is no key that was agreed to.
            assert_eq!(ui.shown(), [tip.clone()]);
            assert!(ui.check(&s, pk, secured, vec![]).await.is_none());
            assert_eq!(ui.shown(), [tip]);
        }
        assert!(!ui
            .check(&s, Some(K1), true, vec![])
            .await
            .unwrap()
            .untrusted());
    }

    #[tokio::test]
    async fn only_the_answer_to_this_question_counts() {
        let id = Id("qrd-test-identity-3");
        let s = key(9);
        let ui = Ui::new(id.0);
        ui.check(&s, Some(K1), true, vec![]).await.unwrap();
        ui.log_in();
        let login = || Data::Login((String::new(), String::new(), "pw".into(), true));
        for no in [
            vec![],
            vec![Data::ContinueInsecureConnection, login()],
            vec![Data::Close, Data::QrdIdentityAnswer(Answer::GoOn)],
            vec![
                Data::RejectInsecureConnection,
                Data::QrdIdentityAnswer(Answer::GoOn),
            ],
            vec![
                Data::QrdIdentityAnswer(Answer::Disconnect),
                Data::QrdIdentityAnswer(Answer::GoOn),
            ],
        ] {
            assert!(ui.check(&s, Some(K2), true, no).await.is_none());
        }
        assert!(!check_if_retry(MSG_TYPE, "Connection Error", "", true));
    }

    /// By address there is no ID the server vouches for; the LAN port has its own pins.
    #[tokio::test]
    async fn direct_connections_are_left_alone() {
        for id in ["192.0.2.7", "[2001:db8::7]:21118", "pc.example.com:21118"] {
            let ui = Ui::new(id);
            let found = ui.check(&key(9), None, false, vec![]).await.unwrap();
            assert!(!found.untrusted() && found.to_note.is_none());
        }
    }

    #[tokio::test]
    async fn an_untrusted_device_gets_only_what_is_typed() {
        let id = Id("qrd-test-identity-4");
        let s = key(9);
        let ui = Ui::new(id.0);
        ui.check(&s, Some(K1), true, vec![]).await.unwrap();
        let fill = || {
            let mut lc = ui.lc.write().unwrap();
            lc.password = vec![5; 32];
            lc.shared_password = Some("shared".into());
            lc.qrd_request_password = Some("request".into());
            lc.qrd_handover = Some((vec![6; 32], Instant::now()));
            lc.config.password = vec![7; 32];
            lc.session_id = 77;
            for (k, v) in [
                ("os-username", "u"),
                ("os-password", "p"),
                ("trust-this-device", "Y"),
                ("auto-login", "Y"),
                ("lock-after-session-end", "Y"),
            ] {
                lc.config.options.insert(k.to_owned(), v.to_owned());
            }
            lc.config.lock_after_session_end.v = true;
        };
        fill();
        let lr = ui.greeted().await;
        assert!(!lr.password.is_empty() && !lr.qrd_handover.is_empty());
        assert_eq!(lr.session_id, 77);
        assert_eq!(ui.lc.read().unwrap().should_auto_login(), "p");
        ui.lc.write().unwrap().remember = true;
        ui.log_in();

        fill();
        assert!(ui.check(&s, Some(K2), true, YES()).await.is_some());
        ui.shown();
        // Set by something that ran meanwhile, such as another port of the same tunnel.
        fill();
        let bare = |lr: &LoginRequest| {
            lr.qrd_same_sig.is_empty()
                && lr.qrd_handover.is_empty()
                && lr.hwid.is_empty()
                && lr.session_id != 77
                && lr.os_login.username.is_empty()
                && lr.os_login.password.is_empty()
        };
        let lr = ui.greeted().await;
        assert!(bare(&lr) && lr.password.is_empty());
        let asked = ("input-password".to_owned(), String::new());
        assert_eq!(ui.shown(), [asked]);
        // "OK" without typing sends no saved password either.
        let lr = ui.typed("").await;
        assert!(bare(&lr) && lr.password.is_empty());
        let lr = ui.typed("typed").await;
        assert!(bare(&lr) && !lr.password.is_empty());
        assert_eq!(ui.lc.read().unwrap().should_auto_login(), "");
    }

    const SAVED: [(&str, &str); 8] = [
        ("os-username", "old-user"),
        ("os-password", "old-secret"),
        ("auto-login", "Y"),
        ("trust-this-device", "Y"),
        ("rdp_username", "old-rdp"),
        ("rdp_password", "old-rdp-secret"),
        ("terminal-service-id", "old-terminal"),
        ("terminal-admin-service-id", "old-admin"),
    ];

    impl Ui {
        /// A session opened anew, as from the list of devices.
        fn open(id: &str) -> Self {
            let ui = Self::new(id);
            let mut lc = ui.lc.write().unwrap();
            lc.initialize(id.into(), Default::default(), None, false, None, None, None);
            drop(lc);
            ui
        }

        /// Known by `K1`, with everything saved for it that can be.
        async fn known(id: &str, server: &str) -> Self {
            PeerConfig::remove(id);
            let ui = Self::new(id);
            ui.check(server, Some(K1), true, vec![]).await.unwrap();
            ui.log_in();
            let mut config = PeerConfig::load(id);
            config.password = vec![7; 32];
            config.lock_after_session_end.v = true;
            for (k, v) in SAVED {
                config.options.insert(k.to_owned(), v.to_owned());
            }
            config.store(id);
            Self::open(id)
        }

        fn log_in_as(&self, host: &str) {
            let mut pi = PeerInfo::new();
            pi.version = "1.4.9".into();
            pi.platform = "Linux".into();
            pi.hostname = host.into();
            self.lc.write().unwrap().handle_peer_info(&pi);
        }
    }

    /// Nothing that was saved for the device as it was.
    fn nothing_old(lr: &LoginRequest, lc: &LoginConfigHandler) -> bool {
        lr.os_login.username.is_empty()
            && lr.os_login.password.is_empty()
            && lr.hwid.is_empty()
            && lc.should_auto_login().is_empty()
            && SAVED.iter().all(|(k, _)| lc.get_option(k).is_empty())
    }

    /// What goes out by itself on the connection after the one where the user agreed to a new key.
    /// The device may say "logged in" to anything.
    #[tokio::test]
    async fn the_connection_after_a_new_key_sends_nothing_old() {
        let s = key(9);
        // The proof made of the password `kept`, as the device would check it.
        let proof = |kept: &[u8]| -> Vec<u8> {
            Sha256::new()
                .chain_update(kept)
                .chain_update("challenge")
                .finalize()
                .to_vec()
        };
        let typed = Sha256::new()
            .chain_update("typed")
            .chain_update("salt")
            .finalize()
            .to_vec();

        // As long as the key is the same, all of it goes: the test looks at the right places.
        let id = Id("qrd-test-identity-5");
        let ui = Ui::known(id.0, &s).await;
        ui.check(&s, Some(K1), true, vec![]).await.unwrap();
        let (mut far, mut near) = pair().await;
        let hash = Hash {
            salt: "salt".into(),
            challenge: "challenge".into(),
            ..Default::default()
        };
        handle_hash(ui.lc.clone(), "", hash.clone(), &ui, &mut near).await;
        let lr = login(&mut far).await;
        assert_eq!(lr.password[..], proof(&[7; 32])[..]);
        assert_eq!(lr.os_login.password, "old-secret");
        assert_eq!(lr.hwid, crate::get_hwid());
        assert_eq!(ui.lc.read().unwrap().should_auto_login(), "old-secret");

        // `None`: let in without a password. Else typed, and whether to save it.
        for remember in [None, Some(false), Some(true)] {
            let ui = Ui::known(id.0, &s).await;
            // Opened before the change, connects after it.
            let late = Ui::open(id.0);
            late.lc.write().unwrap().password = vec![7; 32];
            assert!(ui.check(&s, Some(K2), true, YES()).await.is_some());
            assert_eq!(PeerConfig::load(id.0).password, [0u8; 0]);
            ui.greeted().await;
            if let Some(remember) = remember {
                let (_far, mut near) = pair().await;
                let (u, p) = (String::new(), String::new());
                handle_login_from_ui(ui.lc.clone(), u, p, "typed".into(), remember, &mut near)
                    .await;
            }
            ui.log_in_as("new-host");
            let noted = remember.is_some();
            let host = PeerConfig::load(id.0).info.hostname;
            assert_eq!(host == "new-host", noted);

            for (again, by) in [(Ui::open(id.0), "opened"), (late, "opened before")] {
                // Also not from an address book.
                again.lc.write().unwrap().shared_password = Some("old-shared".into());
                let asked = again.check(&s, Some(K2), true, vec![]).await.is_none();
                assert_eq!(asked, !noted, "{by}");
                if asked {
                    assert!(again.check(&s, Some(K2), true, YES()).await.is_some());
                }
                let (mut far, mut near) = pair().await;
                handle_hash(again.lc.clone(), "", hash.clone(), &again, &mut near).await;
                let lr = login(&mut far).await;
                assert!(nothing_old(&lr, &again.lc.read().unwrap()), "{by}");
                if remember == Some(true) {
                    assert_eq!(lr.password[..], proof(&typed)[..], "{by}");
                } else {
                    assert!(lr.password.is_empty(), "{by}");
                }
            }
        }

        // What is saved after the change goes out as usual.
        let ui = Ui::open(id.0);
        ui.check(&s, Some(K2), true, vec![]).await.unwrap();
        let mut lc = ui.lc.write().unwrap();
        lc.set_option("os-password".into(), "new-secret".into());
        drop(lc);
        let again = Ui::open(id.0);
        again.check(&s, Some(K2), true, vec![]).await.unwrap();
        assert_eq!(again.greeted().await.os_login.password, "new-secret");
    }

    /// A device that takes no password: the new key is known once the user has compared it. What was
    /// saved for the old one is gone all the same.
    #[tokio::test]
    async fn a_compared_key_is_kept_without_a_password() {
        let id = Id("qrd-test-identity-9");
        let s = key(9);
        for answer in [Answer::GoOn, Answer::Checked] {
            let ui = Ui::known(id.0, &s).await;
            let answers = vec![Data::QrdIdentityAnswer(answer)];
            ui.check(&s, Some(K2), true, answers).await.unwrap();
            // As the device shows its own.
            let shown = ui.fingerprint.lock().unwrap().clone();
            assert_eq!(shown, crate::common::pk_to_fingerprint(K2.to_vec()));
            // The login fails, and the next connection of the session asks nothing.
            assert!(Ui::open(id.0)
                .check(&s, Some(K2), true, vec![])
                .await
                .is_none());
            assert!(ui.check(&s, Some(K2), true, vec![]).await.is_some());
            assert!(ui.greeted().await.password.is_empty());
            handle_login_error(ui.lc.clone(), LOGIN_MSG_NO_PASSWORD_ACCESS, &ui);
            ui.log_in();
            let again = Ui::open(id.0);
            let found = again.check(&s, Some(K2), true, vec![]).await;
            assert_eq!(found.is_some(), answer == Answer::Checked);
            assert!(again.lc.read().unwrap().config.password.is_empty());
            assert!(SAVED
                .iter()
                .all(|(k, _)| again.lc.read().unwrap().get_option(k).is_empty()));
        }
        // Not where there is no encryption, whatever the window says.
        let ui = Ui::known(id.0, &s).await;
        let checked = || vec![Data::QrdIdentityAnswer(Answer::Checked)];
        ui.check(&s, Some(K2), false, checked()).await.unwrap();
        assert!(ui.fingerprint.lock().unwrap().is_empty());
        ui.log_in();
        assert!(Ui::open(id.0)
            .check(&s, Some(K2), true, vec![])
            .await
            .is_none());
        assert_eq!(Answer::parse("checked"), Answer::Checked);
        assert_eq!(Answer::parse("Y"), Answer::GoOn);
        assert_eq!(Answer::parse("N"), Answer::Disconnect);
    }

    /// Another key without encryption: nothing saved goes out, and nothing is lost.
    #[tokio::test]
    async fn an_unproven_key_takes_nothing_away() {
        let id = Id("qrd-test-identity-10");
        let s = key(9);
        let ui = Ui::known(id.0, &s).await;
        let before = PeerConfig::load(id.0);
        ui.check(&s, Some(K2), false, YES()).await.unwrap();
        let lr = ui.greeted().await;
        assert!(lr.password.is_empty() && lr.os_login.password.is_empty() && lr.hwid.is_empty());
        ui.typed("typed").await;
        ui.log_in();
        assert_eq!(PeerConfig::load(id.0), before);
        // The known device again.
        let ui = Ui::open(id.0);
        assert!(ui.check(&s, Some(K1), true, vec![]).await.is_some());
        assert_eq!(ui.greeted().await.os_login.password, "old-secret");
    }

    /// The file could not be read when the window was opened, so "remember" was off. The user types
    /// the password; the saved one and all else stay, also after a reconnect.
    #[tokio::test]
    async fn a_password_that_could_not_be_read_is_not_forgotten() {
        let id = Id("qrd-test-identity-12");
        let s = key(9);
        drop(Ui::known(id.0, &s).await);
        let unread = super::super::qrd_relay_only_tests::while_unreadable(id.0, || Ui::open(id.0));
        for ui in [&unread, &unread, &Ui::open(id.0)] {
            ui.check(&s, Some(K1), true, vec![]).await.unwrap();
            ui.lc.write().unwrap().remember = false;
            ui.typed("typed").await;
            ui.lc.write().unwrap().remember = false;
            ui.log_in_as("new-name");
            let now = PeerConfig::load(id.0);
            // Without "remember" in a window that did read the file, it is forgotten as ever.
            let kept = std::ptr::eq(ui, &unread);
            assert_eq!(now.password, if kept { vec![7; 32] } else { vec![] });
            assert_eq!(now.info.hostname, "new-name");
            assert_eq!(now.options["rdp_username"], "old-rdp");
        }
    }

    /// The password a window was opened with (`--password`) was for the device as it was.
    #[tokio::test]
    async fn a_preset_password_does_not_outlive_the_key() {
        let id = Id("qrd-test-identity-11");
        let s = key(9);
        // No saved password: only the preset one is left to send.
        let old = Ui::known(id.0, &s).await;
        old.lc.write().unwrap().config.password.clear();
        old.check(&s, Some(K1), true, vec![]).await.unwrap();
        assert!(!old.greeted().await.password.is_empty());
        let new = Ui::open(id.0);
        new.check(&s, Some(K2), true, YES()).await.unwrap();
        new.typed("typed").await;
        new.lc.write().unwrap().remember = false;
        new.log_in();
        // Known by now, so nothing is asked.
        let found = old.check(&s, Some(K2), true, vec![]).await.unwrap();
        assert!(!found.untrusted());
        assert!(old.greeted().await.password.is_empty());
        // One given for the new key works.
        let fresh = Ui::open(id.0);
        fresh.check(&s, Some(K2), true, vec![]).await.unwrap();
        assert!(!fresh.greeted().await.password.is_empty());
    }

    /// While the key is in doubt nothing the device says is kept, and what is saved for the known
    /// device stays.
    #[tokio::test]
    async fn an_unverified_device_changes_nothing_on_disk() {
        let id = Id("qrd-test-identity-6");
        let s = key(9);
        for typed in [false, true] {
            let ui = Ui::known(id.0, &s).await;
            let before = PeerConfig::load(id.0);
            assert!(ui.check(&s, Some(K1), false, YES()).await.is_some());
            if typed {
                ui.typed("typed").await;
            }
            assert!(!ui.lc.read().unwrap().qrd_may_store_unlock());
            ui.log_in_as("elsewhere");
            let mut lc = ui.lc.write().unwrap();
            lc.qrd_privacy_told(true, Some("impl".into()));
            lc.qrd_terminal_told("theirs".into());
            // The session itself goes by what it was told, also after something else was saved.
            lc.save_view_style("adaptive".into());
            assert_eq!(lc.info.hostname, "elsewhere");
            assert!(lc.privacy_mode.v && lc.get_option("privacy-mode-impl-key") == "impl");
            drop(lc);
            let mut after = PeerConfig::load(id.0);
            after.view_style = before.view_style.clone();
            assert_eq!(after, before);
        }
        // The known device again: everything is kept, but the unlock data only when encrypted.
        let ui = Ui::open(id.0);
        ui.check(&s, Some(K1), true, vec![]).await.unwrap();
        ui.log_in_as("new-name");
        assert!(ui.lc.read().unwrap().qrd_may_store_unlock());
        ui.lc.write().unwrap().qrd_terminal_told("t".into());
        let config = PeerConfig::load(id.0);
        assert_eq!(config.info.hostname, "new-name");
        assert_eq!(config.options["terminal-service-id"], "t");
        let first = Id("qrd-test-identity-7");
        let ui = Ui::open(first.0);
        ui.check(&s, None, false, vec![]).await.unwrap();
        ui.log_in();
        assert!(!ui.lc.read().unwrap().qrd_may_store_unlock());
    }

    /// The real device is still connected while another session accepts a new key: its old password
    /// does not come back.
    #[tokio::test]
    async fn an_older_session_does_not_bring_old_secrets_back() {
        let id = Id("qrd-test-identity-8");
        let s = key(9);
        let old = Ui::known(id.0, &s).await;
        old.check(&s, Some(K1), true, vec![]).await.unwrap();
        old.greeted().await;
        let token = old.lc.read().unwrap().get_conn_token();
        let new = Ui::open(id.0);
        new.check(&s, Some(K2), true, YES()).await.unwrap();
        old.log_in_as("old");
        assert!(!old.lc.read().unwrap().qrd_may_store_unlock());
        let config = PeerConfig::load(id.0);
        assert!(config.password.is_empty() && config.info.hostname != "old");
        // Nor by opening another window from it.
        let window = Ui::new(id.0);
        let mut lc = window.lc.write().unwrap();
        lc.initialize(
            id.0.into(),
            Default::default(),
            None,
            false,
            None,
            None,
            token,
        );
        assert!(lc.password.is_empty());
    }
}
