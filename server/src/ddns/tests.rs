use super::provider::{Provider, Record};
use super::*;
use async_trait::async_trait;

#[test]
fn domain_lines() {
    assert_eq!(
        parse_domain("RD.Example.com.").unwrap(),
        Domain::Auto("rd.example.com".into())
    );
    assert_eq!(
        parse_domain("rd:example.com").unwrap(),
        Domain::Split {
            rr: "rd".into(),
            zone: "example.com".into()
        }
    );
    assert_eq!(
        parse_domain("a.b:example.com.cn").unwrap(),
        Domain::Split {
            rr: "a.b".into(),
            zone: "example.com.cn".into()
        }
    );
    assert_eq!(
        parse_domain(":example.com").unwrap(),
        Domain::Split {
            rr: "@".into(),
            zone: "example.com".into()
        }
    );
    assert_eq!(
        parse_domain("*.example.com").unwrap(),
        Domain::Auto("*.example.com".into())
    );
    for bad in [
        "example",
        "rd:example",
        "a:b:c.com",
        "rd.example.com?TTL=60",
        "-a.example.com",
        "a b.example.com",
        "rd:*.example.com",
        "a.*.example.com",
        "",
        "http://x.com",
    ] {
        assert!(parse_domain(bad).is_err(), "{bad}");
    }
}

#[test]
fn zones_longest_match() {
    let zones = vec![
        "example.com".to_owned(),
        "cn.example.com".to_owned(),
        "other.net".to_owned(),
    ];
    let r = |l: &str| resolve_domain(&parse_domain(l).unwrap(), &zones);
    assert_eq!(
        r("rd.example.com").unwrap(),
        ("rd".into(), "example.com".into())
    );
    assert_eq!(
        r("a.b.cn.example.com").unwrap(),
        ("a.b".into(), "cn.example.com".into())
    );
    assert_eq!(
        r("example.com").unwrap(),
        ("@".into(), "example.com".into())
    );
    assert!(r("rd.notmine.org").is_err());
    // "xexample.com" must not match "example.com".
    assert!(r("xexample.com").is_err());
    assert_eq!(r("rd:zone.io").unwrap(), ("rd".into(), "zone.io".into()));
}

fn cfg(name: &str, v6: &[&str]) -> Config {
    Config::from_json(&json!({
        "name": name, "provider": "aliyun", "access_id": "LTAIabc",
        "v6": {"domains": v6},
    }))
}

#[test]
fn defaults_and_validation() {
    let c = cfg("252", &["rd.example.com"]);
    assert!(c.enabled && c.v6.enable && !c.v4.enable);
    assert_eq!(c.v6.get, "iface");
    assert_eq!(c.v4.get, "url");
    assert_eq!(c.v6.urls.len(), addr::DEFAULT_V6_URLS.len());
    assert_eq!((c.interval_s, c.compare_every, c.ttl), (60, 30, 0));
    assert!(validate(&c, &[]).is_ok());
    // Round trip through JSON keeps everything.
    assert_eq!(Config::from_json(&c.to_json()), c);
    // Comma / newline separated strings work like arrays.
    let s = Config::from_json(&json!({"name": "x", "provider": "aliyun",
        "v6": {"domains": "a.example.com\nb.example.com", "urls": "https://6.ipw.cn, https://v6.ident.me"}}));
    assert_eq!(s.v6.domains.len(), 2);
    assert_eq!(s.v6.urls.len(), 2);

    let code = |c: &Config, o: &[Config]| validate(c, o).err().map(|e| e.0);
    assert_eq!(code(&c, &[cfg("252", &[])]), Some("name_exists"));
    assert_eq!(
        code(&c, &[cfg("other", &["rd:example.com"])]),
        Some("duplicate_domain")
    );
    // The same name in the other family is fine.
    let mut v4 = cfg("other", &[]);
    v4.v4.domains = vec!["rd.example.com".into()];
    assert_eq!(code(&c, &[v4]), None);
    let mut d = c.clone();
    d.v6.domains = vec!["a.example.com".into(), "a:example.com".into()];
    assert_eq!(code(&d, &[]), Some("duplicate_domain"));
    let mut b = c.clone();
    b.provider = "callback".into();
    assert_eq!(code(&b, &[]), Some("bad_provider"));
    let mut b = c.clone();
    b.ttl = 30;
    assert_eq!(code(&b, &[]), Some("bad_ttl"));
    let mut b = c.clone();
    b.interval_s = 10;
    assert_eq!(code(&b, &[]), Some("bad_interval"));
    let mut b = c.clone();
    b.v6.urls = vec!["http://6.ipw.cn".into()];
    assert_eq!(code(&b, &[]), Some("bad_url"));
    let mut b = c.clone();
    b.v6.select = "(".into();
    assert_eq!(code(&b, &[]), Some("bad_select"));
    let mut b = c.clone();
    b.v6.get = "cmd".into();
    assert_eq!(code(&b, &[]), Some("bad_get"));
    let mut b = c.clone();
    b.v6.domains = vec!["bad domain".into()];
    assert_eq!(code(&b, &[]), Some("bad_domain"));
    let mut b = c.clone();
    b.name = String::new();
    assert_eq!(code(&b, &[]), Some("bad_ddns_name"));
}

#[test]
fn schedule_rules() {
    assert_eq!(
        [1, 2, 3, 4, 5, 6, 20].map(backoff_s),
        [60, 120, 240, 480, 960, 1800, 1800]
    );
    let mut s = State::default();
    assert_eq!(due_at(&s, 60), 60_000);
    s.last_check = Some(1_000_000);
    assert_eq!(due_at(&s, 60), 1_060_000);
    s.next_try = Some(0);
    assert_eq!(due_at(&s, 60), 0);
    s.next_try = Some(2_000_000);
    assert_eq!(
        due_at(&s, 60),
        1_060_000,
        "next_try only counts in back-off"
    );
    s.fail_count = 2;
    assert_eq!(due_at(&s, 60), 2_000_000);

    let mut s = State {
        last_ip: Some("2408::1".into()),
        ..Default::default()
    };
    assert!(!needs_sync(&s, "2408::1", 30));
    assert!(needs_sync(&s, "2408::2", 30));
    s.since_compare = 29;
    assert!(needs_sync(&s, "2408::1", 30), "every 30th check compares");
    s.since_compare = 0;
    s.next_try = Some(0);
    assert!(needs_sync(&s, "2408::1", 30), "update now");
    s.next_try = None;
    s.fail_count = 1;
    assert!(needs_sync(&s, "2408::1", 30), "retry after a failure");
}

/// A provider in memory: zone -> (rr, type) -> records; counts writes.
#[derive(Default)]
struct Fake {
    zones: Vec<String>,
    recs: Mutex<HashMap<(String, String, String), Vec<Record>>>,
    writes: Mutex<Vec<String>>,
    fail: bool,
}

#[async_trait]
impl Provider for Fake {
    async fn zones(&self) -> ResultType<Vec<String>> {
        Ok(self.zones.clone())
    }
    async fn get(&self, zone: &str, rr: &str, t: &str) -> ResultType<Vec<Record>> {
        if self.fail {
            bail!("InvalidAccessKeyId.NotFound LTAIabc");
        }
        Ok(self
            .recs
            .lock()
            .unwrap()
            .get(&(zone.into(), rr.into(), t.into()))
            .cloned()
            .unwrap_or_default())
    }
    async fn create(&self, zone: &str, rr: &str, t: &str, v: &str, ttl: i64) -> ResultType<()> {
        self.writes
            .lock()
            .unwrap()
            .push(format!("create {rr}.{zone} {t} {v} {ttl}"));
        self.recs
            .lock()
            .unwrap()
            .entry((zone.into(), rr.into(), t.into()))
            .or_default()
            .push(Record {
                id: "1".into(),
                value: v.into(),
                ttl,
                extra: String::new(),
            });
        Ok(())
    }
    async fn update(
        &self,
        zone: &str,
        rr: &str,
        t: &str,
        r: &Record,
        v: &str,
        ttl: i64,
    ) -> ResultType<()> {
        self.writes
            .lock()
            .unwrap()
            .push(format!("update {} {rr}.{zone} {t} {v} {ttl}", r.id));
        if let Some(l) = self
            .recs
            .lock()
            .unwrap()
            .get_mut(&(zone.into(), rr.into(), t.into()))
        {
            if let Some(x) = l.iter_mut().find(|x| x.id == r.id) {
                x.value = v.into();
            }
        }
        Ok(())
    }
    async fn delete(&self, zone: &str, r: &Record) -> ResultType<()> {
        self.writes
            .lock()
            .unwrap()
            .push(format!("delete {} {zone}", r.id));
        Ok(())
    }
}

#[hbb_common::tokio::test]
async fn sync_creates_updates_and_leaves_alone() {
    let f = Fake {
        zones: vec!["example.com".into()],
        ..Default::default()
    };
    let (o, _, _) = sync_domain(&f, "rd", "example.com", "AAAA", "2408::1", 600)
        .await
        .unwrap();
    assert_eq!(o, Outcome::Created);
    let (o, old, _) = sync_domain(&f, "rd", "example.com", "AAAA", "2408::1", 600)
        .await
        .unwrap();
    assert_eq!((o, old.as_deref()), (Outcome::Unchanged, Some("2408::1")));
    let (o, old, _) = sync_domain(&f, "rd", "example.com", "AAAA", "2408::2", 0)
        .await
        .unwrap();
    assert_eq!((o, old.as_deref()), (Outcome::Updated, Some("2408::1")));
    assert_eq!(
        *f.writes.lock().unwrap(),
        [
            "create rd.example.com AAAA 2408::1 600",
            "update 1 rd.example.com AAAA 2408::2 0"
        ]
    );
    // Two records of the same name: the first changes, with a warning.
    f.recs
        .lock()
        .unwrap()
        .get_mut(&("example.com".into(), "rd".into(), "AAAA".into()))
        .unwrap()
        .push(Record {
            id: "2".into(),
            value: "2408::9".into(),
            ttl: 600,
            extra: String::new(),
        });
    let (o, _, w) = sync_domain(&f, "rd", "example.com", "AAAA", "2408::3", 0)
        .await
        .unwrap();
    assert_eq!(o, Outcome::Updated);
    assert!(w.unwrap().contains("only the first"));
}

#[hbb_common::tokio::test]
async fn sync_all_resolves_zones_and_scrubs_errors() {
    let c = cfg("t1", &["rd.example.com", "x:other.net", "rd.unknown.org"]);
    let f = Fake {
        zones: vec!["example.com".into()],
        ..Default::default()
    };
    let (doms, ok, wrote) = sync_all(&f, &c, &c.v6, "2408::1", "AAAA", 6).await;
    assert!(!ok && wrote);
    let st: Vec<&str> = doms.iter().map(|d| d["status"].as_str().unwrap()).collect();
    assert_eq!(st, ["created", "created", "error"]);
    let bad = Fake {
        fail: true,
        zones: vec!["example.com".into()],
        ..Default::default()
    };
    let c = cfg("t2", &["rd.example.com"]);
    let (doms, ok, _) = sync_all(&bad, &c, &c.v6, "2408::1", "AAAA", 6).await;
    assert!(!ok);
    let msg = doms[0]["msg"].as_str().unwrap();
    assert!(!msg.contains("LTAIabc") && msg.contains("***"), "{msg}");
    assert!(logs()
        .iter()
        .any(|l| l["name"] == "t2" && l["level"] == "error"));
}

#[hbb_common::tokio::test]
async fn store_and_reload() {
    let (_dir, db) = crate::database::tests::temp_db().await;
    let mut c = cfg("252", &["rd.example.com"]);
    c.id = save(&db, &c).await.unwrap();
    assert!(c.id > 0);
    let all = load_all(&db).await.unwrap();
    assert_eq!(all, vec![c.clone()]);
    let s = State {
        last_ip: Some("2408::1".into()),
        last_check: Some(5),
        fail_count: 2,
        next_try: Some(99),
        out_ok: Some(true),
        last_result: Some("{}".into()),
        ..Default::default()
    };
    store_state(&db, c.id, 6, &s).await.unwrap();
    assert_eq!(load_state(&db, c.id, 6).await.unwrap(), s);
    // Saving again (an edit) asks for a comparison and clears failures.
    c.ttl = 600;
    save(&db, &c).await.unwrap();
    let s2 = load_state(&db, c.id, 6).await.unwrap();
    assert_eq!((s2.next_try, s2.fail_count), (Some(0), 0));
    request_update(&db, c.id).await.unwrap();
    assert_eq!(load_state(&db, c.id, 4).await.unwrap().next_try, Some(0));
    set_enabled(&db, c.id, false).await.unwrap();
    assert!(!by_name(&db, "252").await.unwrap().unwrap().enabled);
    let o = overview(&db).await.unwrap();
    assert_eq!(o["items"][0]["state"]["v6"]["last_ip"], "2408::1");
    assert!(o["items"][0]["secret_hint"].is_null());
    assert!(remove(&db, c.id).await.unwrap());
    assert!(load_all(&db).await.unwrap().is_empty());
    assert_eq!(load_state(&db, c.id, 6).await.unwrap(), State::default());
}

/// The API's host and the browser entrance's, under one domain and one account (doc 63 §3.12).
#[hbb_common::tokio::test]
async fn one_configuration_keeps_two_hosts_of_a_domain() {
    let c = cfg("two", &["rd.example.com", "control.example.com"]);
    assert!(validate(&c, &[]).is_ok());
    // Or one configuration each.
    let one = cfg("one", &["rd.example.com"]);
    assert!(validate(&cfg("other", &["control.example.com"]), &[one]).is_ok());
    let f = Fake {
        zones: vec!["example.com".into()],
        ..Default::default()
    };
    for (ip, want) in [
        ("2001:db8::1", "created"),
        ("2001:db8::1", "unchanged"),
        ("2001:db8::2", "updated"),
    ] {
        let (doms, ok, _) = sync_all(&f, &c, &c.v6, ip, "AAAA", 6).await;
        assert!(ok);
        let st: Vec<&str> = doms.iter().map(|d| d["status"].as_str().unwrap()).collect();
        assert_eq!(st, [want, want]);
        for rr in ["rd", "control"] {
            let r = f.get("example.com", rr, "AAAA").await.unwrap();
            assert_eq!((r.len(), r[0].value.as_str()), (1, ip));
        }
    }
}
