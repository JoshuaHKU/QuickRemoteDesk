//! Doc 72 §6.4 from both ends: the client's own state machine (its source file, compiled here)
//! talks to the real registration code. A device is reinstalled, waits, and gets its ID back in
//! each of the ways there are, without ever being told to take another one.
//!
//! 设计 72 §6.4 的两端对接：直接编译客户端的状态机源文件，与真正的登记代码对话。设备重装后等待放行，再经每一种
//! 途径拿回编号，全程不得要求它换编号。

use super::*;
use client::{server_of, Deadline, Host, Next, NEW_ID_AFTER};

#[allow(dead_code)]
#[path = "../../../../client/src/qrd_reg_state.rs"]
mod client;

/// A machine with the client on it. Its clock can run ahead of ours.
struct Machine {
    id: &'static str,
    uuid: Vec<u8>,
    keys: (Vec<u8>, Vec<u8>),
    ip: &'static str,
    now: Instant,
    /// In the memory of the program.
    host: Host,
    /// On disk.
    stored: String,
    port: u16,
    srv: sign::PublicKey,
}

impl Machine {
    fn new(id: &'static str, uuid: &[u8], ip: &'static str, srv: sign::PublicKey) -> Self {
        let (pk, sk) = sign::gen_keypair();
        Self {
            id,
            uuid: uuid.to_vec(),
            keys: (sk.0.to_vec(), pk.0.to_vec()),
            ip,
            now: Instant::now(),
            host: Host::default(),
            stored: String::new(),
            port: 1000,
            srv,
        }
    }

    fn pk(&self) -> &[u8] {
        &self.keys.1
    }

    /// The program or the computer starts again.
    fn restart(&mut self) {
        self.host = Host::default();
    }

    /// Registers after `secs`, answering challenges, as `rendezvous_mediator` does.
    async fn register(&mut self, rs: &mut RendezvousServer, secs: u64) -> Next {
        self.now += Duration::from_secs(secs);
        self.host.new_connection();
        self.port += 1;
        let from: SocketAddr = format!("{}:{}", self.ip, self.port).parse().unwrap();
        let mut before = None;
        for _ in 0..6 {
            let mut rk = RegisterPk {
                id: self.id.to_owned(),
                uuid: self.uuid.clone().into(),
                pk: self.pk().to_vec().into(),
                ..Default::default()
            };
            let sent = self.host.fill(
                &mut rk,
                before.take(),
                false,
                &self.keys,
                None,
                Some(&self.srv.0),
                self.now,
            );
            // Minutes pass for the machine, not for the server.
            reset_rate(rs, self.id).await;
            IP_BLOCKER.lock().await.remove(self.ip);
            let mut no_room = false;
            let r = rs.register_pk(rk, from, Caller::Loop, &mut no_room).await;
            let (answer, nonce) = r.unwrap();
            assert_eq!(nonce, sent.nonce);
            let challenge = rs.challenge_for(answer, from, self.id);
            self.host.resume(&self.stored, self.id, &self.keys.1);
            let next = if no_room {
                self.host.no_room(&sent, &challenge, self.now)
            } else {
                self.host
                    .answered(&sent, answer, &challenge, self.id, &self.keys.1, self.now)
            };
            match next {
                Next::Again => continue,
                Next::TakeNewId => panic!("told to take a new ID"),
                Next::Pending => {
                    let server = server_of("example.test", self.host.server_pk());
                    let pk = self.keys.1.clone();
                    let (stored, up) =
                        self.host
                            .wait_on(&self.stored, &server, self.id, &pk, self.now);
                    assert!(!up, "a new ID after the time was up");
                    self.stored = stored;
                }
                Next::Registered => self.stored.clear(),
                _ => {}
            }
            return next;
        }
        panic!("asked for a proof without end");
    }

    /// Seconds waited so far, as stored.
    fn waited(&self) -> u64 {
        let server = server_of("example.test", self.host.server_pk());
        NEW_ID_AFTER - Deadline::from(&self.stored, self.id, self.pk(), &server).left(0)
    }
}

/// The server on `change`, and `id` registered there, protected, by the machine before the
/// reinstall; then the same machine after it, waiting, with another uuid and address.
async fn waiting_machine(id: &'static str) -> (tempfile::TempDir, RendezvousServer, Machine) {
    let (dir, mut rs, srv) = keyed_server().await;
    rs.pm.proofs.set_change(true);
    let mut old = Machine::new(id, b"uuid-1", "198.51.100.90", srv);
    assert_eq!(old.register(&mut rs, 0).await, Next::Registered);
    assert!(rs.pm.proofs.is_proven(id, old.pk()));
    tcp_gone(&rs, id).await;
    let mut m = Machine::new(id, b"uuid-2", "198.51.100.91", srv);
    for n in 0..3 {
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        assert_eq!(waiting(&rs).await, 1, "{n}");
    }
    assert_eq!(m.waited(), 130);
    (dir, rs, m)
}

/// Has the ID, and keeps it after a restart.
async fn has_the_id(rs: &mut RendezvousServer, mut m: Machine) {
    assert_eq!(m.register(rs, 65).await, Next::Registered);
    assert_eq!(row(rs, m.id).await.unwrap(), m.pk());
    assert!(rs.pm.proofs.is_proven(m.id, m.pk()));
    m.restart();
    assert_eq!(m.register(rs, 65).await, Next::Registered);
}

#[hbb_common::tokio::test]
async fn released_by_the_administrator() {
    for restart in [false, true] {
        let (_d, mut rs, mut m) = waiting_machine("310000801").await;
        if restart {
            m.restart();
        }
        crate::rekey::release(&rs.pm, m.id, m.pk(), None, "192.0.2.1")
            .await
            .unwrap();
        has_the_id(&mut rs, m).await;
    }
}

#[hbb_common::tokio::test]
async fn released_by_the_account() {
    use crate::api_tests::{add_user, post_json, Env, PW};
    let _e = Env::lock();
    crate::cluster::set_test_peer(false);
    let (_d, mut rs, mut m) = waiting_machine("310000802").await;
    let db = rs.pm.db.clone();
    add_user(&db, "alice", PW, false).await;
    exec(&rs, "update peer set user = (select guid from user)").await;
    let limits = Arc::new(crate::ratelimit::Limits::default());
    let sk = rs.inner.sk.clone();
    let qrd =
        crate::qrd::QrdState::new(db.clone(), rs.pm.clone(), sk.clone(), limits.clone()).await;
    let app = crate::api::router(crate::api::ApiState::new(db, sk, limits), qrd);
    let sign_in = serde_json::json!({"username": "alice", "password": PW, "id": m.id});
    let (_, v) = post_json(&app, "/api/login", &sign_in, "127.0.0.1", &[]).await;
    let token = v["access_token"].as_str().unwrap().to_owned();
    // As the client's `qrd_api::rekey` does.
    let auth = format!("Bearer {token}");
    let ts = crate::qrd::now_secs();
    let (pk, uuid) = (base64::encode(m.pk()), base64::encode(&m.uuid));
    let text = crate::rekey::self_release_message(m.id, &pk, &uuid, ts, &token);
    let sk = sign::SecretKey::from_slice(&m.keys.0).unwrap();
    let sig = base64::encode(sign::sign_detached(&text, &sk).to_bytes());
    let b = serde_json::json!({"id": m.id, "pk": pk, "uuid": uuid, "ts": ts, "sig": sig});
    let h = [("authorization", auth.as_str())];
    // The old key was here a moment ago: not yet, and the device goes on waiting.
    let (_, v) = post_json(&app, "/api/qrd/rekey", &b, m.ip, &h).await;
    assert_eq!(v["error"], "admin_only");
    assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
    // A day later.
    *rs.pm.get(m.id).await.unwrap().write().await = Default::default();
    exec(
        &rs,
        "insert or replace into qrd_update_status(device_id, seen_at)
         select id, datetime('now', '-25 hours') from peer",
    )
    .await;
    let (_, v) = post_json(&app, "/api/qrd/rekey", &b, m.ip, &h).await;
    assert_eq!(v, serde_json::json!({"ok": true}));
    has_the_id(&mut rs, m).await;
}

#[hbb_common::tokio::test]
async fn allowed_to_register_once_more() {
    let (_d, mut rs, mut m) = waiting_machine("310000803").await;
    let keys = crate::rekey::waiting_keys(&rs.pm, m.id).await.unwrap();
    assert_eq!(keys.len(), 1);
    // Said before the device waited, or for the old rules only: it stays, and nothing is lost.
    rs.pm.proofs.allow_once(m.id, None);
    assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
    m.restart();
    assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
    rs.pm.proofs.allow_once(m.id, Some(keys[0]));
    has_the_id(&mut rs, m).await;
}

/// Back to `record`, or the proofs of all devices cleared: the old rules refuse the machine, which
/// has another uuid, but it goes on waiting, over a restart too, and is released after that.
#[hbb_common::tokio::test]
async fn the_rules_change_while_it_waits() {
    for clear in [false, true] {
        let (_d, mut rs, mut m) = waiting_machine("310000804").await;
        if clear {
            rs.pm.proofs.reset(&rs.pm.db).await.unwrap();
        } else {
            rs.pm.proofs.set_change(false);
        }
        for restart in [false, true, true] {
            if restart {
                m.restart();
            }
            assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        }
        // A server from before this, or one that lost the request: "mismatch", and still no new ID
        // before the time is up.
        rs.pm.proofs.rekey.void(m.id);
        waiting(&rs).await;
        let waited = m.waited();
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        assert_eq!(m.waited(), waited + 65);
        // It asks again once `change` is back, or by the old rules after an administrator said so.
        rs.pm.proofs.set_change(true);
        rs.pm.proofs.set_unreadable();
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        rs.pm.proofs.set_change(false);
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        crate::rekey::release(&rs.pm, m.id, m.pk(), None, "192.0.2.1")
            .await
            .unwrap();
        has_the_id(&mut rs, m).await;
    }
}

/// Its request found no room for hours, from the first time on: it waits, and keeps its ID. Once there
/// is room, everything goes on as ever.
#[hbb_common::tokio::test]
async fn no_room_for_the_request() {
    let id = "310000805";
    let (_d, mut rs, first) = waiting_machine(id).await;
    let mut m = Machine::new(id, b"uuid-2", "198.51.100.92", first.srv);
    rs.pm.proofs.rekey.refused_many(true);
    for n in 0..100 {
        if n == 50 {
            m.restart();
        }
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
        assert_eq!((m.host.lasted(), m.waited()), (None, 0));
    }
    rs.pm.proofs.rekey.refused_many(false);
    waiting(&rs).await;
    for _ in 0..2 {
        assert_eq!(m.register(&mut rs, 65).await, Next::Pending);
    }
    assert_eq!((m.host.lasted(), m.waited()), (Some(65), 65));
    waiting(&rs).await;
    crate::rekey::release(&rs.pm, id, m.pk(), None, "192.0.2.1")
        .await
        .unwrap();
    has_the_id(&mut rs, m).await;
}
