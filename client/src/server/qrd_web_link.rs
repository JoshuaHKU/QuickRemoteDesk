//! What a browser's session with the screen and its file connection have in common (doc 71 §6.5).
//!
//! The file connection has no rights of its own. It gets in with a token from the session with the
//! screen, and lives only as long as that session does and may operate this computer. So both hold a
//! [`Link`]: the session writes down there what it may do, and the file connection ends as soon as that
//! is not enough any more.
//!
//! 浏览器的画面会话与它的文件连接共用的部分（文档 71 §6.5）。
//!
//! 文件连接自己没有任何权限：凭画面会话给的令牌进来，画面会话还在、并且能操作本机，它才存在。因此两边共持
//! 一个 [`Link`]：画面会话把自己的权限写在里面，一旦不够，文件连接立即结束。

use crate::{ipc::Data, qrd_web_files::error};
use hbb_common::{
    rand::{self, RngCore},
    sodiumoxide::crypto::hash::sha256,
    tokio::{sync::watch, time::Instant},
};
use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

/// Between asking for a token and the file connection.
const TOKEN_LIVES: Duration = Duration::from_secs(60);
const TOKEN_LEN: usize = 32;
/// The name of the permission in the connection window (doc 71 §6.3).
pub(super) const PERMISSION: &str = "web_files";

/// What the session with the screen may do at this moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rights {
    /// Both switches of this device: files from browsers, and files at all.
    pub switched_on: bool,
    /// Not taken away in the connection window.
    pub permitted: bool,
    /// May use keyboard and mouse. Who may only watch must not get round that with files.
    /// 能用键盘鼠标。只能看的会话，不能靠传文件绕过限制。
    pub keyboard: bool,
}

impl Rights {
    /// Why no files may go, or `None`.
    pub fn refusal(&self) -> Option<&'static str> {
        if !self.switched_on || !self.permitted {
            Some(error::OFF)
        } else if !self.keyboard {
            Some(error::VIEW_ONLY)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct State {
    rights: Rights,
    /// The session with the screen is over.
    ended: bool,
    /// The file connection, the last one that got in. 0: none.
    files: i32,
    /// Taken away in the connection window, but the session has not come to it yet: files, keyboard. It may
    /// be stuck in sending to a page that does not read. Counted, since each will be handled later.
    ///
    /// 连接窗口已收回、画面会话还没处理到的次数：传文件、键盘。它可能正卡在给不读数据的网页发送。用计数，因为之
    /// 后每一次都会处理到。
    taken: Taken,
}

#[derive(Clone, Copy, Debug, Default)]
struct Taken {
    files: u32,
    keyboard: u32,
}

impl State {
    fn refusal(&self) -> Option<&'static str> {
        if self.taken.files > 0 {
            return Some(error::OFF);
        }
        let watching = self.taken.keyboard > 0;
        let why = self.rights.refusal();
        why.or(watching.then_some(error::VIEW_ONLY))
    }
}

pub(super) struct Link {
    /// The session with the screen.
    session: i32,
    account: String,
    state: watch::Sender<State>,
}

impl Link {
    fn change(&self, f: impl FnOnce(&mut State)) {
        self.state.send_modify(f);
    }

    /// Takes the right to files away from the whole session: somebody at this computer or in the
    /// console ended the file connection, and the page must not just open the next one.
    ///
    /// 收回整个会话的传文件权限：本机或管理台有人断开了文件连接，网页不能马上再开一条。
    pub fn revoke(&self) {
        self.change(|s| s.rights.permitted = false);
    }

    /// Why the file connection `id` has to end, or `None`.
    pub fn over(&self, id: i32) -> Option<&'static str> {
        let s = *self.state.borrow();
        if s.ended {
            Some("the session with the screen has ended")
        } else if s.files != id {
            Some("another file connection has taken over")
        } else {
            s.refusal()
        }
    }

    /// Why nothing about files may be done for this session, or `None`.
    pub fn refusal(&self) -> Option<&'static str> {
        let s = *self.state.borrow();
        s.ended.then_some(error::LOST).or(s.refusal())
    }

    /// Makes `id` the file connection of this session; the one before it ends.
    pub fn attach(self: &Arc<Self>, id: i32) {
        self.change(|s| s.files = id);
        register(id, self);
    }

    pub fn session(&self) -> i32 {
        self.session
    }

    /// The session with the screen is ended, whether it knows that yet or not.
    pub fn end(&self) {
        self.change(|s| s.ended = true);
    }

    /// For waiting until something may have changed.
    pub fn watch(&self) -> Watch {
        Watch(self.state.subscribe())
    }
}

pub(super) struct Watch(watch::Receiver<State>);

impl Watch {
    /// Safe to give up at any time.
    pub async fn changed(&mut self) {
        // An error means that the session's side is gone, which `Owner` has said before.
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The link as the session with the screen holds it. When this goes, however that comes about, the
/// file connection ends.
///
/// 画面会话持有的一端。不论因何释放，文件连接都随之结束。
pub(super) struct Owner(Arc<Link>);

impl Owner {
    pub fn new(session: i32, account: &str, rights: Rights) -> Self {
        let (state, _) = watch::channel(State {
            rights,
            ended: false,
            files: 0,
            taken: Default::default(),
        });
        let link = Arc::new(Link {
            session,
            account: account.to_owned(),
            state,
        });
        register(session, &link);
        Self(link)
    }

    /// Why no files may go, or `None`.
    pub fn refusal(&self) -> Option<&'static str> {
        self.0.refusal()
    }

    pub fn rights(&self) -> Rights {
        self.0.state.borrow().rights
    }

    /// What the session finds out itself. Not `permitted`: the file connection's side may take that away
    /// at any moment, and must not be overruled by what was read before.
    ///
    /// 会话自己查得的两项。不含 `permitted`：文件连接一侧随时可能收回它，不能被先前读到的旧值盖掉。
    pub fn set(&self, switched_on: bool, keyboard: bool) {
        let now = self.rights();
        if (now.switched_on, now.keyboard) != (switched_on, keyboard) {
            self.0.change(|s| {
                s.rights.switched_on = switched_on;
                s.rights.keyboard = keyboard;
            });
        }
    }

    /// Taken away or given back in the connection window.
    pub fn permit(&self, on: bool) {
        self.0.change(|s| {
            s.rights.permitted = on;
            if !on {
                s.taken.files = s.taken.files.saturating_sub(1);
            }
        });
    }

    /// The session has come to what the window said about the keyboard. `set` follows.
    pub fn keyboard_taken(&self) {
        self.0.change(|s| {
            s.rights.keyboard = false;
            s.taken.keyboard = s.taken.keyboard.saturating_sub(1);
        });
    }

    /// Now, not only when the session is torn down, which may take a while.
    pub fn end(&self) {
        self.0.end();
    }

    /// For the task that looks whether the screen is locked before it gives a token.
    pub fn weak(&self) -> Weak<Link> {
        Arc::downgrade(&self.0)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.end();
    }
}

/// The links by the number of a connection, either of the two.
static LINKS: Mutex<Vec<(i32, Weak<Link>)>> = Mutex::new(Vec::new());

fn register(id: i32, link: &Arc<Link>) {
    let mut all = LINKS.lock().unwrap();
    all.retain(|l| l.0 != id && l.1.strong_count() > 0);
    all.push((id, Arc::downgrade(link)));
}

/// What was clicked in the connection window about connection `id`, before that connection hears of it: it
/// may be stuck for seconds in sending to a page that does not read. Only takes away; whatever gives rights
/// back takes the ordinary way.
///
/// 连接窗口里对连接 `id` 的操作，在该连接自己收到之前先生效：它可能正卡在给不读数据的网页发送，要等好几秒。这里只
/// 收回权限；还回的一律走平常的路。
pub(super) fn on_window(id: i32, data: &Data) {
    let files = match data {
        Data::Close => None,
        Data::SwitchPermission {
            name,
            enabled: false,
        } if name == PERMISSION => Some(true),
        Data::SwitchPermission {
            name,
            enabled: false,
        } if name == "keyboard" => Some(false),
        _ => return,
    };
    let link = {
        let all = LINKS.lock().unwrap();
        let link = all.iter().find(|l| l.0 == id);
        match link.and_then(|l| l.1.upgrade()) {
            Some(l) => l,
            None => return,
        }
    };
    match files {
        None if id == link.session => link.end(),
        None => link.revoke(),
        // A file connection has no permissions of its own in the window.
        Some(_) if id != link.session => {}
        Some(true) => link.change(|s| s.taken.files += 1),
        Some(false) => link.change(|s| s.taken.keyboard += 1),
    }
}

struct Token {
    /// Whoever reads this process's memory later finds nothing to log in with.
    hash: sha256::Digest,
    until: Instant,
    link: Weak<Link>,
}

static TOKENS: Mutex<Vec<Token>> = Mutex::new(Vec::new());

/// A token for one file connection; the one before it is worthless from now on. `None` if the session
/// has ended or lost its rights meanwhile.
///
/// 给一条文件连接用的令牌，此前那个随即作废。会话已结束或已失去权限时返回 `None`。
pub(super) fn token_for(link: &Weak<Link>) -> Option<Vec<u8>> {
    let link = link.upgrade()?;
    let s = *link.state.borrow();
    (!s.ended && s.refusal().is_none()).then(|| issue(&TOKENS, &link, Instant::now()))
}

fn issue(all: &Mutex<Vec<Token>>, link: &Arc<Link>, now: Instant) -> Vec<u8> {
    let mut token = vec![0; TOKEN_LEN];
    rand::rngs::OsRng.fill_bytes(&mut token);
    let mut all = all.lock().unwrap();
    all.retain(|t| t.until > now && !Weak::ptr_eq(&t.link, &Arc::downgrade(link)));
    all.push(Token {
        hash: sha256::hash(&token),
        until: now + TOKEN_LIVES,
        link: Arc::downgrade(link),
    });
    token
}

/// Takes a token out, whatever comes of it: there is no second try. `account` is the one of the ticket
/// that this connection signed for.
///
/// 取出令牌；不论后面成不成，它都作废，没有第二次。`account` 取自本连接签过名的票据。
pub(super) fn redeem(token: &[u8], account: &str) -> Result<Arc<Link>, &'static str> {
    redeem_from(&TOKENS, token, account, Instant::now())
}

fn redeem_from(
    all: &Mutex<Vec<Token>>,
    token: &[u8],
    account: &str,
    now: Instant,
) -> Result<Arc<Link>, &'static str> {
    if token.len() != TOKEN_LEN {
        return Err("no token");
    }
    let hash = sha256::hash(token);
    let token = {
        let mut all = all.lock().unwrap();
        let at = all.iter().position(|t| t.hash == hash);
        all.swap_remove(at.ok_or("unknown token, or one that was used")?)
    };
    if token.until <= now {
        return Err("the token has expired");
    }
    let link = token.link.upgrade().ok_or("its session has ended")?;
    if link.account != account {
        return Err("the token belongs to another account");
    }
    let s = *link.state.borrow();
    if s.ended {
        return Err("its session has ended");
    }
    match s.refusal() {
        Some(why) => Err(why),
        None => Ok(link),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use hbb_common::tokio;

    pub const ALL: Rights = Rights {
        switched_on: true,
        permitted: true,
        keyboard: true,
    };

    fn set(owner: &Owner, r: Rights) {
        owner.set(r.switched_on, r.keyboard);
        owner.permit(r.permitted);
    }

    #[test]
    fn qrd_web_files_rights() {
        assert_eq!(ALL.refusal(), None);
        for (r, why) in [
            (
                Rights {
                    switched_on: false,
                    ..ALL
                },
                error::OFF,
            ),
            (
                Rights {
                    permitted: false,
                    ..ALL
                },
                error::OFF,
            ),
            (
                Rights {
                    keyboard: false,
                    ..ALL
                },
                error::VIEW_ONLY,
            ),
        ] {
            assert_eq!(r.refusal(), Some(why));
        }
    }

    #[test]
    fn qrd_web_files_token_works_once() {
        let all = Mutex::new(vec![]);
        let now = Instant::now();
        let owner = Owner::new(-1, "alice", ALL);
        let get = |t: &[u8], account: &str, now| redeem_from(&all, t, account, now).err();

        assert!(get(&[], "alice", now).is_some());
        assert!(get(&[0; TOKEN_LEN], "alice", now).is_some());
        let t = issue(&all, &owner.0, now);
        assert_eq!(get(&t, "alice", now), None);
        assert!(get(&t, "alice", now).is_some(), "a second time");
        // Tried by somebody else, it is gone as well.
        let t = issue(&all, &owner.0, now);
        assert!(get(&t, "bob", now).is_some());
        assert!(get(&t, "alice", now).is_some());
        // 60 seconds, not one more.
        let t = issue(&all, &owner.0, now);
        assert_eq!(
            get(&t, "alice", now + TOKEN_LIVES - Duration::from_millis(1)),
            None
        );
        let t = issue(&all, &owner.0, now);
        assert!(get(&t, "alice", now + TOKEN_LIVES).is_some());
        // Only the last one of a session.
        let (a, b) = (issue(&all, &owner.0, now), issue(&all, &owner.0, now));
        assert!(get(&a, "alice", now).is_some());
        assert_eq!(get(&b, "alice", now), None);
        // Of another session they stay.
        let other = Owner::new(-1, "alice", ALL);
        let (a, b) = (issue(&all, &owner.0, now), issue(&all, &other.0, now));
        assert_eq!((get(&a, "alice", now), get(&b, "alice", now)), (None, None));
        assert!(all.lock().unwrap().is_empty());
    }

    #[test]
    fn qrd_web_files_token_needs_the_session_and_its_rights() {
        let all = Mutex::new(vec![]);
        let now = Instant::now();
        let get = |t: &[u8]| redeem_from(&all, t, "alice", now).err();
        let owner = Owner::new(-1, "alice", ALL);
        for r in [
            Rights {
                switched_on: false,
                ..ALL
            },
            Rights {
                permitted: false,
                ..ALL
            },
            Rights {
                keyboard: false,
                ..ALL
            },
        ] {
            let t = issue(&all, &owner.0, now);
            set(&owner, r);
            assert_eq!(get(&t), r.refusal());
            assert!(token_for(&owner.weak()).is_none());
            set(&owner, ALL);
            assert!(get(&t).is_some(), "used up nevertheless");
        }
        let t = issue(&all, &owner.0, now);
        owner.end();
        assert!(get(&t).is_some());
        assert!(token_for(&owner.weak()).is_none());
        let owner = Owner::new(-1, "alice", ALL);
        let t = issue(&all, &owner.0, now);
        let weak = owner.weak();
        drop(owner);
        assert!(get(&t).is_some());
        assert!(token_for(&weak).is_none());
    }

    #[test]
    fn qrd_web_files_token_once_among_threads() {
        for _ in 0..50 {
            let all = Arc::new(Mutex::new(vec![]));
            let owner = Owner::new(-1, "alice", ALL);
            let t = issue(&all, &owner.0, Instant::now());
            let start = Arc::new(std::sync::Barrier::new(4));
            let tries: Vec<_> = (0..4)
                .map(|_| {
                    let (all, t, start) = (all.clone(), t.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        redeem_from(&all, &t, "alice", Instant::now()).is_ok()
                    })
                })
                .collect();
            let good = tries.into_iter().map(|t| t.join().unwrap());
            assert_eq!(good.filter(|ok| *ok).count(), 1);
        }
    }

    #[tokio::test]
    async fn qrd_web_files_connection_ends_with_its_reasons() {
        let owner = Owner::new(-1, "alice", ALL);
        let link = owner.0.clone();
        link.attach(7);
        assert_eq!(link.over(7), None);
        assert!(link.over(6).is_some());
        link.attach(8);
        assert!(link.over(7).is_some(), "replaced");

        let mut watch = link.watch();
        owner.set(true, false);
        hbb_common::timeout(1000, watch.changed()).await.unwrap();
        assert_eq!(link.over(8), Some(error::VIEW_ONLY));
        owner.set(true, true);
        link.revoke();
        assert_eq!(link.over(8), Some(error::OFF));
        // The session learns of it, and does not undo it unasked.
        assert!(!owner.rights().permitted);
        owner.set(false, true);
        owner.set(true, true);
        assert_eq!(link.over(8), Some(error::OFF));
        owner.permit(true);
        assert_eq!(link.over(8), None);
        let mut watch = link.watch();
        drop(owner);
        hbb_common::timeout(1000, watch.changed()).await.unwrap();
        assert!(link.over(8).is_some());
    }

    /// Before the session itself comes to it, and never given back by what it still believes.
    #[test]
    fn qrd_web_files_what_the_window_takes_away_is_gone_at_once() {
        let switch = |name: &str, enabled| Data::SwitchPermission {
            name: name.to_owned(),
            enabled,
        };
        let (screen, files) = (-101, -102);
        let owner = Owner::new(screen, "alice", ALL);
        let link = owner.0.clone();
        link.attach(files);
        for (name, why) in [(PERMISSION, error::OFF), ("keyboard", error::VIEW_ONLY)] {
            // Off, on and off again, all of it waiting for the session.
            for on in [false, true, false] {
                on_window(screen, &switch(name, on));
                owner.set(true, true);
                assert_eq!(link.over(files), Some(why));
                assert!(token_for(&owner.weak()).is_none());
            }
            for on in [false, true, false, true] {
                assert_eq!(link.over(files), Some(why));
                match (name, on) {
                    (PERMISSION, _) => owner.permit(on),
                    (_, false) => owner.keyboard_taken(),
                    (_, true) => owner.set(true, true),
                }
            }
            assert_eq!(link.over(files), None, "{name}");
        }
        // Nothing to do with files, or with this session.
        on_window(screen, &switch("clipboard", false));
        on_window(-103, &Data::Close);
        assert_eq!(link.over(files), None);
        on_window(files, &Data::Close);
        assert_eq!(owner.refusal(), Some(error::OFF));
        owner.permit(true);
        assert_eq!(link.over(files), None);
        on_window(screen, &Data::Close);
        assert!(link.over(files).is_some());
        owner.permit(true);
        assert!(link.over(files).is_some());
    }
}
