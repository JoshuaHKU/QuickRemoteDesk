//! Web console read views added by the redesign (docs 33/34, phase 1): the
//! device list with duplicate folding and access counts, device and account
//! details, the alarm list, sign-ins, update status, the sidebar badges and
//! the start page's to-do list.
//!
//! Everything here is a GET behind the same session check as the older views
//! (`signed_in!`); values go to the page as JSON and are written with
//! `textContent` there.
//!
//! 管理台的只读视图。全部是 GET，都先核对会话；数据以 JSON 给页面，页面用
//! `textContent` 显示，设备名之类的外来文字不会被当成 HTML 执行。

use super::*;
use std::collections::{BTreeMap, HashSet};

/// Days the access count covers.
pub const CONN_DAYS: i64 = 30;
/// Rows per page of the device list (default and maximum).
pub const DEVICES_PER_PAGE: usize = 50;
pub const DEVICES_PER_PAGE_MAX: usize = 200;
/// Starred devices offline this long show up on the start page.
const PIN_OFFLINE_SECS: i64 = 86400;

// ------------------------------------------------------------------ grouping

/// One device row as the grouping and the list need it.
#[derive(Clone, Debug, Default)]
pub struct Dev {
    pub id: String,
    pub uuid: Vec<u8>,
    pub macs: Vec<String>,
    pub hostname: String,
    pub platform: String,
    pub online: bool,
    /// Unix seconds of the last sighting (0: never).
    pub last_seen: i64,
    /// Admin verdict from `qrd_device_group`: "merge" (with `group_id`),
    /// "distinct" or "hidden".
    pub verdict: Option<String>,
    pub group_id: Option<String>,
}

/// A MAC that says something about the machine: not empty, not all zero, not
/// multicast, not locally administered (random / virtual), and not one of the
/// well-known hypervisor prefixes.
pub fn real_mac(m: &str) -> Option<String> {
    let hex: String = m
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 12 || hex.chars().all(|c| c == '0') {
        return None;
    }
    let first = u8::from_str_radix(&hex[0..2], 16).ok()?;
    if first & 0x03 != 0 {
        return None;
    }
    const VIRTUAL: [&str; 8] = [
        "000569", "000c29", "001c14", "005056", // VMware
        "080027", // VirtualBox
        "00155d", // Hyper-V
        "001c42", // Parallels
        "00163e", // Xen
    ];
    if VIRTUAL.iter().any(|p| hex.starts_with(p)) {
        return None;
    }
    Some(hex)
}

/// Why two records are taken for one machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reason {
    Uuid,
    Mac,
    Admin,
    Hostname,
}

impl Reason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Reason::Uuid => "uuid",
            Reason::Mac => "mac",
            Reason::Admin => "admin",
            Reason::Hostname => "hostname",
        }
    }
}

/// A set of records of one machine: `members[0]` is the current one (online
/// first, then the latest sighting).
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub members: Vec<usize>,
    pub reasons: Vec<Reason>,
}

fn find(p: &mut [usize], mut x: usize) -> usize {
    while p[x] != x {
        p[x] = p[p[x]];
        x = p[x];
    }
    x
}

fn union(p: &mut [usize], a: usize, b: usize) {
    let (ra, rb) = (find(p, a), find(p, b));
    if ra != rb {
        p[ra.max(rb)] = ra.min(rb);
    }
}

/// Folds records of one machine (doc 33 §7.1): the same uuid or a shared
/// real MAC merge automatically, an admin "merge" verdict merges by group
/// id, a "distinct" verdict keeps a record on its own. Returns the strong
/// groups (every record in exactly one) and the weak suggestions: groups
/// with the same hostname and platform that are not merged.
pub fn group_devices(devs: &[Dev]) -> (Vec<Group>, Vec<Group>) {
    let n = devs.len();
    let mut p: Vec<usize> = (0..n).collect();
    let mut why: HashMap<(usize, usize), HashSet<Reason>> = HashMap::new();
    let distinct = |i: usize| devs[i].verdict.as_deref() == Some("distinct");
    let mut link = |p: &mut Vec<usize>, a: usize, b: usize, r: Reason| {
        union(p, a, b);
        why.entry((a.min(b), a.max(b))).or_default().insert(r);
    };
    let mut by_uuid: HashMap<&[u8], usize> = HashMap::new();
    let mut by_mac: HashMap<String, usize> = HashMap::new();
    let mut by_gid: HashMap<&str, usize> = HashMap::new();
    for (i, d) in devs.iter().enumerate() {
        if distinct(i) {
            continue;
        }
        if !d.uuid.is_empty() {
            match by_uuid.get(d.uuid.as_slice()) {
                Some(&j) => link(&mut p, i, j, Reason::Uuid),
                None => {
                    by_uuid.insert(&d.uuid, i);
                }
            }
        }
        for m in d.macs.iter().filter_map(|m| real_mac(m)) {
            match by_mac.get(&m) {
                Some(&j) => link(&mut p, i, j, Reason::Mac),
                None => {
                    by_mac.insert(m, i);
                }
            }
        }
        if d.verdict.as_deref() == Some("merge") {
            if let Some(g) = d.group_id.as_deref().filter(|g| !g.is_empty()) {
                match by_gid.get(g) {
                    Some(&j) => link(&mut p, i, j, Reason::Admin),
                    None => {
                        by_gid.insert(g, i);
                    }
                }
            }
        }
    }
    let mut roots: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let r = find(&mut p, i);
        roots.entry(r).or_default().push(i);
    }
    let order = |a: &usize, b: &usize| {
        let (x, y) = (&devs[*a], &devs[*b]);
        y.online
            .cmp(&x.online)
            .then(y.last_seen.cmp(&x.last_seen))
            .then(x.id.cmp(&y.id))
    };
    let mut strong = Vec::new();
    for (_, mut m) in roots {
        m.sort_by(order);
        let mut reasons: HashSet<Reason> = HashSet::new();
        for a in &m {
            for b in &m {
                if let Some(r) = why.get(&(*a, *b)) {
                    reasons.extend(r.iter().copied());
                }
            }
        }
        let mut reasons: Vec<Reason> = reasons.into_iter().collect();
        reasons.sort();
        strong.push(Group {
            members: m,
            reasons,
        });
    }
    // Weak: different strong groups whose current records share hostname
    // and platform; never a "distinct" record.
    let mut by_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (gi, g) in strong.iter().enumerate() {
        let d = &devs[g.members[0]];
        if d.hostname.trim().is_empty() || g.members.iter().any(|&i| distinct(i)) {
            continue;
        }
        by_name
            .entry((d.hostname.trim().to_lowercase(), d.platform.to_lowercase()))
            .or_default()
            .push(gi);
    }
    let mut weak = Vec::new();
    for (_, gs) in by_name {
        if gs.len() < 2 {
            continue;
        }
        let mut m: Vec<usize> = gs
            .iter()
            .flat_map(|&gi| strong[gi].members.clone())
            .collect();
        m.sort_by(order);
        weak.push(Group {
            members: m,
            reasons: vec![Reason::Hostname],
        });
    }
    (strong, weak)
}

// ------------------------------------------------------------------ device rows

/// Everything the device views need, read once per request.
pub(super) struct DeviceData {
    pub devs: Vec<Dev>,
    pub rows: Vec<Value>,
    pub strong: Vec<Group>,
    pub weak: Vec<Group>,
}

pub(super) fn parse_ts(s: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|t| t.timestamp())
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
                .map(|t| t.and_utc().timestamp())
        })
        .unwrap_or(0)
}

/// Reads every device with its status, account, channel, access counts,
/// star, note, verdict and problem flags.
pub(super) async fn device_data(st: &AdminState) -> Result<DeviceData, Response> {
    let peers = st
        .qrd
        .db
        .list_peers(DEVICE_CAP)
        .await
        .map_err(|e| db_error(&e))?;
    let names = user_names(st).await;
    let extra = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let mut status: HashMap<String, Value> = HashMap::new();
            for r in sqlx::query(
                "select device_id, platform, build, version, seen_at, state, from_build, to_build,
                        error, state_at, scheme, host, api_at
                 from qrd_update_status",
            )
            .fetch_all(c.deref_mut())
            .await?
            {
                let id: String = r.try_get("device_id").unwrap_or_default();
                status.insert(
                    id,
                    json!({
                        "platform": opt_str(&r, "platform"),
                        "build": opt_i64(&r, "build"),
                        "version": opt_str(&r, "version"),
                        "seen_at": opt_iso(&r, "seen_at"),
                        "update": opt_str(&r, "state").map(|s| json!({
                            "state": s,
                            "from": opt_i64(&r, "from_build"),
                            "to": opt_i64(&r, "to_build"),
                            "error": opt_str(&r, "error"),
                            "at": opt_iso(&r, "state_at"),
                        })),
                        "api_scheme": opt_str(&r, "scheme"),
                        "api_host": opt_str(&r, "host"),
                        "api_at": opt_iso(&r, "api_at"),
                    }),
                );
            }
            let targets: HashMap<String, String> =
                sqlx::query("select device_id, channel from qrd_release_target")
                    .fetch_all(c.deref_mut())
                    .await?
                    .iter()
                    .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
                    .collect();
            // Latest active build per (updater platform, channel).
            let mut latest: HashMap<(String, String), i64> = HashMap::new();
            for r in sqlx::query(
                "select platform, channel, max(build) from qrd_release where state='active'
                 group by platform, channel",
            )
            .fetch_all(c.deref_mut())
            .await?
            {
                let (Ok(p), Ok(ch), Ok(b)) = (
                    r.try_get::<String, _>(0),
                    r.try_get::<String, _>(1),
                    r.try_get::<i64, _>(2),
                ) else {
                    continue;
                };
                latest.insert((p, ch), b);
            }
            // Authenticated connections in the last CONN_DAYS days, per device
            // and day, both as the controlled side and as the controller.
            let mut daily: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
            for (col, sql) in [
                (
                    "device_id",
                    "select device_id, date(created_at, 'localtime'), count(*) from audit_conn
                     where action='auth' and created_at >= datetime('now', ?) group by 1, 2",
                ),
                (
                    "peer_id",
                    "select peer_id, date(created_at, 'localtime'), count(*) from audit_conn
                     where action='auth' and peer_id is not null and peer_id <> ''
                       and created_at >= datetime('now', ?) group by 1, 2",
                ),
            ] {
                let _ = col;
                for r in sqlx::query(sql)
                    .bind(format!("-{CONN_DAYS} days"))
                    .fetch_all(c.deref_mut())
                    .await?
                {
                    let (Ok(id), Ok(day), Ok(n)) = (
                        r.try_get::<String, _>(0),
                        r.try_get::<String, _>(1),
                        r.try_get::<i64, _>(2),
                    ) else {
                        continue;
                    };
                    *daily.entry(id).or_default().entry(day).or_insert(0) += n;
                }
            }
            let alarms: HashMap<String, i64> = sqlx::query(
                "select device_id, count(*) from audit_alarm
                 where handled_at is null and device_id <> '' group by device_id",
            )
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
            .collect();
            let pins: HashSet<String> = sqlx::query("select device_id from qrd_device_pin")
                .fetch_all(c.deref_mut())
                .await?
                .iter()
                .filter_map(|r| r.try_get(0).ok())
                .collect();
            let mut verdicts: HashMap<String, (String, Option<String>)> = HashMap::new();
            for r in sqlx::query("select device_id, verdict, group_id from qrd_device_group")
                .fetch_all(c.deref_mut())
                .await?
            {
                if let (Ok(id), Ok(v)) = (r.try_get::<String, _>(0), r.try_get::<String, _>(1)) {
                    verdicts.insert(id, (v, r.try_get::<Option<String>, _>(2).ok().flatten()));
                }
            }
            let mut meta: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
            for r in sqlx::query("select id, note, created_at from peer")
                .fetch_all(c.deref_mut())
                .await?
            {
                if let Ok(id) = r.try_get::<String, _>(0) {
                    meta.insert(id, (opt_str(&r, "note"), opt_iso(&r, "created_at")));
                }
            }
            Ok((status, targets, latest, daily, alarms, pins, verdicts, meta))
        })
        .await
        .map_err(|e| db_error(&e))?;
    let (status, targets, latest, daily, alarms, pins, verdicts, meta) = extra;
    let today = chrono::Local::now().date_naive();
    let days: Vec<String> = (0..CONN_DAYS)
        .rev()
        .map(|i| {
            (today - chrono::Duration::days(i))
                .format("%Y-%m-%d")
                .to_string()
        })
        .collect();
    let now = chrono::Utc::now().timestamp();
    let mut devs = Vec::with_capacity(peers.len());
    let mut rows = Vec::with_capacity(peers.len());
    for p in peers {
        let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
        let s = status.get(&p.id).cloned().unwrap_or(json!({}));
        let (online, seen) = st.qrd.last_reg(&p.id).await;
        let last_seen = match seen {
            Some(d) => Some(ago_iso(d)),
            None => [s["seen_at"].as_str(), s["api_at"].as_str()]
                .into_iter()
                .flatten()
                .max()
                .map(|x| x.to_owned()),
        };
        let platform = match info["platform"].as_str() {
            Some(x) if !x.is_empty() => x.to_owned(),
            _ => s["platform"].as_str().unwrap_or("").to_owned(),
        };
        let macs = info["nics"]
            .as_array()
            .map(|a| crate::peer::brief_macs(a))
            .unwrap_or_default();
        let hostname = info["hostname"].as_str().unwrap_or("").to_owned();
        let channel = targets
            .get(&p.id)
            .cloned()
            .unwrap_or_else(|| "stable".to_owned());
        let dmap = daily.get(&p.id);
        let daily_v: Vec<i64> = days
            .iter()
            .map(|d| dmap.and_then(|m| m.get(d)).copied().unwrap_or(0))
            .collect();
        let conn: i64 = daily_v.iter().sum();
        let (note, created) = meta.get(&p.id).cloned().unwrap_or((None, None));
        let verdict = verdicts.get(&p.id).cloned();
        let mut flags: Vec<&str> = Vec::new();
        if alarms.get(&p.id).copied().unwrap_or(0) > 0 {
            flags.push("alarm");
        }
        if matches!(
            s["update"]["state"].as_str(),
            Some("failed") | Some("rolled_back")
        ) {
            flags.push("update_failed");
        }
        let upd_platform = s["platform"].as_str().unwrap_or("").to_owned();
        if let (Some(b), Some(l)) = (
            s["build"].as_i64(),
            latest.get(&(upd_platform.clone(), channel.clone())),
        ) {
            if b < *l {
                flags.push("outdated");
            }
        }
        if channel == "test" {
            flags.push("test_channel");
        }
        let ls = last_seen.as_deref().map(parse_ts).unwrap_or(0);
        let pinned = pins.contains(&p.id);
        if pinned && !online && ls > 0 && now - ls > PIN_OFFLINE_SECS {
            flags.push("pin_offline");
        }
        devs.push(Dev {
            id: p.id.clone(),
            uuid: p.uuid.clone(),
            macs: macs.clone(),
            hostname: hostname.clone(),
            platform: platform.clone(),
            online,
            last_seen: ls,
            verdict: verdict.as_ref().map(|v| v.0.clone()),
            group_id: verdict.as_ref().and_then(|v| v.1.clone()),
        });
        rows.push(json!({
            "id": p.id,
            "name": qrd::display_name(&info),
            "hostname": hostname,
            "note": note,
            "account": p.user.as_ref().and_then(|g| names.get(g)).cloned(),
            "platform": platform,
            "update_platform": upd_platform,
            "version": s["version"],
            "build": s["build"],
            "channel": channel,
            "update": s["update"],
            "nics": info["nics"].as_array().map(|a| a.len()).unwrap_or(0),
            "macs": macs,
            "online": online,
            "last_seen": last_seen,
            "last_ip": info["ip"].as_str().unwrap_or(""),
            "api_scheme": s["api_scheme"],
            "api_host": s["api_host"],
            "api_at": s["api_at"],
            "created": created,
            "proven_at": st.qrd.pm.proofs.proven_at(&p.id, &p.pk)
                .and_then(|t| chrono::DateTime::from_timestamp(t, 0)).map(|t| iso(t.naive_utc())),
            "uuid_hint": if p.uuid.is_empty() { String::new() } else { crate::peer::uuid_hint(&p.uuid) },
            "conn_30d": conn,
            "daily": daily_v,
            "pinned": pinned,
            "verdict": verdict.as_ref().map(|v| v.0.clone()),
            "flags": flags,
        }));
    }
    let (strong, weak) = group_devices(&devs);
    Ok(DeviceData {
        devs,
        rows,
        strong,
        weak,
    })
}

fn label(r: &Value) -> String {
    for k in ["note", "name", "hostname", "id"] {
        if let Some(s) = r[k].as_str() {
            if !s.trim().is_empty() {
                return s.trim().to_lowercase();
            }
        }
    }
    String::new()
}

/// `GET /admin/api/devices?view=&q=&platform=&account=&channel=&flag=&sort=&page=&per_page=`
pub(super) async fn devices(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let d = match device_data(&st).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let get = |k: &str| q.get(k).map(|s| s.trim().to_owned()).unwrap_or_default();
    let view = match get("view").as_str() {
        "" => "all".to_owned(),
        v => v.to_owned(),
    };
    let needle = get("q").to_lowercase();
    let per_page = q
        .get("per_page")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(DEVICES_PER_PAGE)
        .clamp(1, DEVICES_PER_PAGE_MAX);
    let page_no = q
        .get("page")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let matches = |r: &Value| -> bool {
        if !needle.is_empty() {
            let hay = ["id", "name", "hostname", "note", "account", "last_ip"];
            if !hay.iter().any(|k| {
                r[*k]
                    .as_str()
                    .map(|s| s.to_lowercase().contains(&needle))
                    .unwrap_or(false)
            }) {
                return false;
            }
        }
        for (k, field) in [
            ("platform", "platform"),
            ("account", "account"),
            ("channel", "channel"),
        ] {
            let want = get(k);
            if !want.is_empty() && r[field].as_str().unwrap_or("") != want {
                return false;
            }
        }
        let flag = get("flag");
        // Not one of the row's flags: it would mark every device until all are upgraded.
        if flag == "unproven" {
            return r["proven_at"].is_null();
        }
        if !flag.is_empty()
            && !r["flags"]
                .as_array()
                .map(|a| a.iter().any(|x| x.as_str() == Some(flag.as_str())))
                .unwrap_or(false)
        {
            return false;
        }
        true
    };
    if view == "duplicates" {
        let mut groups = Vec::new();
        for (kind, list) in [("strong", &d.strong), ("weak", &d.weak)] {
            for g in list.iter().filter(|g| g.members.len() > 1) {
                let members: Vec<Value> = g.members.iter().map(|&i| d.rows[i].clone()).collect();
                groups.push(json!({
                    "kind": kind,
                    "reasons": g.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
                    "members": members,
                }));
            }
        }
        return Json(json!({"view": view, "groups": groups, "total": groups.len()}))
            .into_response();
    }
    // One row per machine: the current record, with the others as old IDs
    // and the access counts summed.
    let mut items: Vec<Value> = Vec::new();
    for g in &d.strong {
        let cur = g.members[0];
        let mut row = d.rows[cur].clone();
        if row["verdict"].as_str() == Some("hidden") && view != "all_hidden" {
            continue;
        }
        let others: Vec<Value> = g.members[1..]
            .iter()
            .map(|&i| {
                json!({
                    "id": d.rows[i]["id"],
                    "last_seen": d.rows[i]["last_seen"],
                    "online": d.rows[i]["online"],
                })
            })
            .collect();
        if g.members.len() > 1 {
            let mut daily = vec![0i64; CONN_DAYS as usize];
            let mut pinned = false;
            for &i in &g.members {
                if let Some(a) = d.rows[i]["daily"].as_array() {
                    for (k, v) in a.iter().enumerate() {
                        if let Some(x) = daily.get_mut(k) {
                            *x += v.as_i64().unwrap_or(0);
                        }
                    }
                }
                pinned |= d.rows[i]["pinned"].as_bool().unwrap_or(false);
            }
            row["conn_30d"] = json!(daily.iter().sum::<i64>());
            row["daily"] = json!(daily);
            row["pinned"] = json!(pinned);
            if let Some(f) = row["flags"].as_array_mut() {
                f.push(json!("old_ids"));
            }
            row["reasons"] = json!(g.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>());
        }
        row["old_ids"] = json!(others);
        let _ = &d.devs;
        if view == "online" && !row["online"].as_bool().unwrap_or(false) {
            continue;
        }
        if !matches(&row) {
            continue;
        }
        items.push(row);
    }
    let sort = match get("sort").as_str() {
        "" if view == "frequent" => "frequent".to_owned(),
        "" => "name".to_owned(),
        s => s.to_owned(),
    };
    let b = |r: &Value, k: &str| r[k].as_bool().unwrap_or(false);
    let i = |r: &Value, k: &str| r[k].as_i64().unwrap_or(0);
    let ts = |r: &Value| r["last_seen"].as_str().map(parse_ts).unwrap_or(0);
    items.sort_by(|x, y| match sort.as_str() {
        "frequent" => b(y, "pinned")
            .cmp(&b(x, "pinned"))
            .then(i(y, "conn_30d").cmp(&i(x, "conn_30d")))
            .then(b(y, "online").cmp(&b(x, "online")))
            .then(ts(y).cmp(&ts(x)))
            .then(label(x).cmp(&label(y))),
        "last_seen" => b(y, "online").cmp(&b(x, "online")).then(ts(y).cmp(&ts(x))),
        "conn" => i(y, "conn_30d").cmp(&i(x, "conn_30d")),
        "version" => i(x, "build")
            .cmp(&i(y, "build"))
            .then(label(x).cmp(&label(y))),
        "platform" => x["platform"]
            .as_str()
            .cmp(&y["platform"].as_str())
            .then(label(x).cmp(&label(y))),
        _ => label(x).cmp(&label(y)),
    });
    let total = items.len();
    let start = (page_no - 1) * per_page;
    let page_items: Vec<Value> = items.into_iter().skip(start).take(per_page).collect();
    // Facets for the filter chips, over all records.
    let mut platforms: Vec<String> = d
        .rows
        .iter()
        .filter_map(|r| r["platform"].as_str().map(|s| s.to_owned()))
        .filter(|s| !s.is_empty())
        .collect();
    platforms.sort();
    platforms.dedup();
    let mut accounts: Vec<String> = d
        .rows
        .iter()
        .filter_map(|r| r["account"].as_str().map(|s| s.to_owned()))
        .collect();
    accounts.sort();
    accounts.dedup();
    let dup_groups = d.strong.iter().filter(|g| g.members.len() > 1).count()
        + d.weak.iter().filter(|g| g.members.len() > 1).count();
    // Registration proof (doc 72 §1): when the second number has come up to the first, no
    // device in use is without it. Per record, as each has a key of its own.
    // 登记证明（设计 72 §1）：“已证明”追上“30 天内在线”时，在用的设备就都有证明了。按记录计，因为
    // 每条记录各有密钥。
    let since = chrono::Utc::now().timestamp() - 30 * 86_400;
    let recent: Vec<&Value> = d
        .rows
        .iter()
        .filter(|r| b(r, "online") || ts(r) >= since)
        .collect();
    let mut proof = st.qrd.pm.proofs.counts();
    proof["recent"] = json!(recent.len());
    proof["proven"] = json!(recent.iter().filter(|r| !r["proven_at"].is_null()).count());
    let online = d
        .strong
        .iter()
        .filter(|g| d.devs[g.members[0]].online)
        .count();
    Json(json!({
        "view": view,
        "sort": sort,
        "items": page_items,
        "total": total,
        "page": page_no,
        "per_page": per_page,
        "counts": {"machines": d.strong.len(), "records": d.rows.len(), "online": online, "duplicates": dup_groups},
        "facets": {"platforms": platforms, "accounts": accounts},
        "proof": proof,
    }))
    .into_response()
}

/// `GET /admin/api/device/:id`: one device with its group, recent
/// connections (both directions), file transfers and alarms.
pub(super) async fn device_detail(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let d = match device_data(&st).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let Some(idx) = d
        .rows
        .iter()
        .position(|r| r["id"].as_str() == Some(id.as_str()))
    else {
        return json_err(StatusCode::NOT_FOUND, "no_device");
    };
    let group = d
        .strong
        .iter()
        .find(|g| g.members.contains(&idx))
        .cloned()
        .unwrap_or(Group {
            members: vec![idx],
            reasons: vec![],
        });
    let ids: Vec<String> = group
        .members
        .iter()
        .filter_map(|&i| d.rows[i]["id"].as_str().map(|s| s.to_owned()))
        .collect();
    let names: HashMap<String, String> = d
        .rows
        .iter()
        .filter_map(|r| {
            Some((
                r["id"].as_str()?.to_owned(),
                r["note"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or(r["name"].as_str())
                    .unwrap_or("")
                    .to_owned(),
            ))
        })
        .collect();
    let ids2 = ids.clone();
    let names2 = names.clone();
    let rec = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let marks = vec!["?"; ids2.len()].join(",");
            let cols = "id, device_id, conn_id, session_id, action, peer_id, peer_name, ip, conn_type, primary_auth, same_account, source, created_at";
            let sql_in = format!(
                "select {cols} from audit_conn where device_id in ({marks}) order by id desc limit 200"
            );
            let mut q = sqlx::query(&sql_in);
            for x in &ids2 {
                q = q.bind(x);
            }
            let rows = q.fetch_all(c.deref_mut()).await?;
            let cr: Vec<qrd::ConnRow> = rows.iter().map(qrd::conn_row).collect();
            let mut incoming = qrd::fold_sessions(&cr);
            incoming.truncate(20);
            let sql_out = format!(
                "select {cols} from audit_conn where peer_id in ({marks}) and action='auth' order by id desc limit 20"
            );
            let mut q = sqlx::query(&sql_out);
            for x in &ids2 {
                q = q.bind(x);
            }
            let outgoing: Vec<Value> = q
                .fetch_all(c.deref_mut())
                .await?
                .iter()
                .map(|r| {
                    let c = qrd::conn_row(r);
                    json!({
                        "at": c.at, "device": c.device_id, "ip": c.ip,
                        "auth": qrd::auth_name(c.primary_auth, c.same_account),
                    })
                })
                .collect();
            let mut files = Vec::new();
            let mut alarms = Vec::new();
            for (kind, out) in [("file", &mut files), ("alarm", &mut alarms)] {
                let (cols, table) = qrd::record_query(kind);
                let sql = format!(
                    "select {cols} from {table} where device_id in ({marks}) order by id desc limit 20"
                );
                let mut q = sqlx::query(&sql);
                for x in &ids2 {
                    q = q.bind(x);
                }
                for r in q.fetch_all(c.deref_mut()).await? {
                    out.push(qrd::record_row(kind, &r, &names2));
                }
            }
            Ok((incoming, outgoing, files, alarms))
        })
        .await;
    let (mut incoming, mut outgoing, files, alarms) = match rec {
        Ok(x) => x,
        Err(e) => return db_error(&e),
    };
    for x in incoming.iter_mut() {
        let p = x["peer_id"].as_str().unwrap_or("").to_owned();
        if let Some(n) = names.get(&p) {
            x["peer_label"] = json!(n);
        }
    }
    for x in outgoing.iter_mut() {
        let dev = x["device"].as_str().unwrap_or("").to_owned();
        x["device_name"] = json!(names.get(&dev).cloned().unwrap_or_default());
    }
    let members: Vec<Value> = group.members.iter().map(|&i| d.rows[i].clone()).collect();
    let mut dev = d.rows[idx].clone();
    // Access counts of the whole machine, as in the list.
    let mut daily = vec![0i64; CONN_DAYS as usize];
    for &i in &group.members {
        if let Some(a) = d.rows[i]["daily"].as_array() {
            for (k, v) in a.iter().enumerate() {
                if let Some(x) = daily.get_mut(k) {
                    *x += v.as_i64().unwrap_or(0);
                }
            }
        }
    }
    dev["conn_30d"] = json!(daily.iter().sum::<i64>());
    dev["daily"] = json!(daily);
    dev["started"] = json!(crate::uptime::started(&id)
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|t| iso(t.naive_utc())));
    let raw = st.qrd.db.get_peer(&id).await.ok().flatten();
    if let Some(p) = raw {
        let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
        dev["nics_detail"] = info["nics"].clone();
        dev["os"] = info["os"].clone();
        dev["caps"] = info["caps"].clone();
        dev["nics_at"] = info["nics_at"].clone();
    }
    Json(json!({
        "device": dev,
        "group": {"members": members, "reasons": group.reasons.iter().map(|r| r.as_str()).collect::<Vec<_>>()},
        "incoming": incoming,
        "outgoing": outgoing,
        "files": files,
        "alarms": alarms,
    }))
    .into_response()
}

/// Longest note (characters) a device may carry.
pub const NOTE_MAX: usize = 64;

/// `device_pin` / `device_unpin` / `device_note` / `device_group` (doc 34
/// §3.3). Stars and verdicts are this server's own (not mirrored); the note
/// is `peer.note`, mirrored with the device (primary only).
pub(super) async fn device_mark(
    db: &crate::database::Database,
    act: &str,
    id: &str,
    b: &Value,
    by: &str,
) -> Result<String, Response> {
    let (id, by) = (id.to_owned(), by.to_owned());
    let r = match act {
        "device_pin" | "device_unpin" => {
            let on = act == "device_pin";
            db.with_conn(|mut c| async move {
                if on {
                    sqlx::query("insert or replace into qrd_device_pin(device_id, by_user, at) values(?, ?, current_timestamp)")
                        .bind(&id).bind(&by).execute(c.deref_mut()).await?;
                } else {
                    sqlx::query("delete from qrd_device_pin where device_id = ?")
                        .bind(&id).execute(c.deref_mut()).await?;
                }
                Ok(id)
            })
            .await
        }
        "device_note" => {
            let note: String = b["note"].as_str().unwrap_or("").trim().to_owned();
            if note.chars().count() > NOTE_MAX || note.chars().any(|c| c.is_control()) {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_note"));
            }
            db.with_conn(|mut c| async move {
                let v: Option<&str> = if note.is_empty() { None } else { Some(&note) };
                sqlx::query("update peer set note = ? where id = ?")
                    .bind(v)
                    .bind(&id)
                    .execute(c.deref_mut())
                    .await?;
                Ok(format!("{id}: {note}"))
            })
            .await
        }
        _ => {
            // verdict: "auto" (drop the verdict), "distinct", "hidden", or
            // "merge" with `with` = another device ID (the two get one group).
            let verdict = b["verdict"].as_str().unwrap_or("").trim().to_owned();
            let with = b["with"].as_str().unwrap_or("").trim().to_owned();
            if !matches!(verdict.as_str(), "auto" | "distinct" | "hidden" | "merge") {
                return Err(json_err(StatusCode::BAD_REQUEST, "bad_verdict"));
            }
            if verdict == "merge" {
                if with.is_empty() || with == id {
                    return Err(json_err(StatusCode::BAD_REQUEST, "bad_verdict"));
                }
                match db.get_peer(&with).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err(json_err(StatusCode::NOT_FOUND, "no_device")),
                    Err(e) => return Err(db_error(&e)),
                }
            }
            db.with_conn(|mut c| async move {
                match verdict.as_str() {
                    "auto" => {
                        sqlx::query("delete from qrd_device_group where device_id = ?")
                            .bind(&id).execute(c.deref_mut()).await?;
                        Ok(format!("{id}: auto"))
                    }
                    "merge" => {
                        // Join the other device's group, or start one named
                        // after it.
                        let gid: String = sqlx::query(
                            "select group_id from qrd_device_group where device_id = ? and verdict = 'merge'",
                        )
                        .bind(&with)
                        .fetch_optional(c.deref_mut())
                        .await?
                        .and_then(|r| r.try_get::<Option<String>, _>(0).ok().flatten())
                        .unwrap_or_else(|| format!("g-{with}"));
                        for d in [&with, &id] {
                            sqlx::query("insert or replace into qrd_device_group(device_id, group_id, verdict, by_user, at) values(?, ?, 'merge', ?, current_timestamp)")
                                .bind(d).bind(&gid).bind(&by).execute(c.deref_mut()).await?;
                        }
                        Ok(format!("{id} + {with}"))
                    }
                    v => {
                        sqlx::query("insert or replace into qrd_device_group(device_id, group_id, verdict, by_user, at) values(?, NULL, ?, ?, current_timestamp)")
                            .bind(&id).bind(v).bind(&by).execute(c.deref_mut()).await?;
                        Ok(format!("{id}: {v}"))
                    }
                }
            })
            .await
        }
    };
    r.map_err(|e| db_error(&e))
}

// ------------------------------------------------------------------ alarms

/// `GET /admin/api/alarms?state=open|handled|all&typ=&device=&since=&before=&limit=`
pub(super) async fn alarms(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let state = q
        .get("state")
        .map(|s| s.as_str())
        .unwrap_or("open")
        .to_owned();
    let typ = q.get("typ").and_then(|s| s.parse::<i64>().ok());
    let device = q
        .get("device")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let since = match q.get("since").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(s) => match parse_since(s) {
            Some(x) => Some(x),
            None => return json_err(StatusCode::BAD_REQUEST, "bad_since"),
        },
        None => None,
    };
    let before: i64 = q
        .get("before")
        .and_then(|s| s.parse().ok())
        .unwrap_or(i64::MAX);
    let limit: i64 = q
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100)
        .clamp(1, AUDIT_PAGE_MAX);
    let names: HashMap<String, String> = st
        .qrd
        .db
        .list_peers(DEVICE_CAP)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
            (p.id, qrd::display_name(&info))
        })
        .collect();
    let (cols, table) = qrd::record_query("alarm");
    // Records (sign-ins, console actions) only when asked for by type: they
    // belong to the sessions and operation-log pages.
    let mut sql = if typ.is_some() {
        format!("select {cols} from {table} where id < ?")
    } else {
        format!(
            "select {cols} from {table} where id < ? and typ not in ({})",
            qrd::RECORD_ONLY_SQL
        )
    };
    match state.as_str() {
        "open" => sql.push_str(" and handled_at is null"),
        "handled" => sql.push_str(" and handled_at is not null"),
        _ => {}
    }
    if typ.is_some() {
        sql.push_str(" and typ = ?");
    }
    if device.is_some() {
        sql.push_str(" and device_id = ?");
    }
    if since.is_some() {
        sql.push_str(" and created_at >= datetime(?, 'utc')");
    }
    sql.push_str(" order by id desc limit ?");
    let r = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let mut qq = sqlx::query(&sql).bind(before);
            if let Some(t) = typ {
                qq = qq.bind(t);
            }
            if let Some(d) = &device {
                qq = qq.bind(d);
            }
            if let Some(s) = &since {
                qq = qq.bind(s);
            }
            let rows = qq.bind(limit).fetch_all(c.deref_mut()).await?;
            let items: Vec<Value> = rows
                .iter()
                .map(|r| qrd::record_row("alarm", r, &names))
                .collect();
            let types: Vec<Value> = sqlx::query(&format!(
                "select typ, count(*) from audit_alarm where handled_at is null
                 and typ not in ({}) group by typ order by 2 desc",
                qrd::RECORD_ONLY_SQL
            ))
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .map(|r| json!({"typ": r.try_get::<i64, _>(0).unwrap_or(0), "open": r.try_get::<i64, _>(1).unwrap_or(0)}))
            .collect();
            Ok((items, types))
        })
        .await;
    let (items, types) = match r {
        Ok(x) => x,
        Err(e) => return db_error(&e),
    };
    let next = if items.len() as i64 == limit {
        items.last().and_then(|x| x["id"].as_i64())
    } else {
        None
    };
    Json(json!({"items": items, "next": next, "open_by_type": types})).into_response()
}

// ------------------------------------------------------------------ accounts

fn live_token(exp: &str) -> bool {
    chrono::NaiveDateTime::parse_from_str(exp, "%Y-%m-%d %H:%M:%S")
        .map(|t| t > chrono::Utc::now().naive_utc())
        .unwrap_or(false)
}

/// `GET /admin/api/user/:name`: one account with its devices, sign-ins and
/// notification channels (host names only).
pub(super) async fn user_detail(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let me = signed_in!(st, headers, ip);
    let u = match target_user(&st, &name).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &st.qrd.db;
    let peers = db
        .list_peers_of_user(&u.guid, DEVICE_CAP)
        .await
        .unwrap_or_default();
    let mut devices = Vec::new();
    for p in peers {
        let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
        let (online, seen) = st.qrd.last_reg(&p.id).await;
        devices.push(json!({
            "id": p.id,
            "name": qrd::display_name(&info),
            "platform": info["platform"],
            "online": online,
            "last_seen": seen.map(ago_iso),
        }));
    }
    let my_token = cookie_token(&headers).map(|t| database::token_hash(&t));
    let tokens = db.list_tokens(Some(&u.guid)).await.unwrap_or_default();
    let logins: Vec<Value> = tokens
        .iter()
        .filter(|t| t.kind != "rdv" && live_token(&t.expires_at))
        .map(|t| {
            json!({
                "id": t.prefix, "kind": t.kind, "device": t.device_id,
                "created": t.created_at, "expires": t.expires_at,
                "current": my_token.as_deref().map(|h| h.starts_with(&t.prefix)).unwrap_or(false) && t.kind == "web",
            })
        })
        .collect();
    let now = qrd::now_secs();
    let mut totp = match crate::totp::cards(db, Some(&u.guid), now).await {
        Ok(c) => super::totp::view(
            &st,
            &u.guid,
            &c.get(&u.guid).cloned().unwrap_or_default(),
            now,
        ),
        Err(e) => return db_error(&e),
    };
    totp["strict"] = match crate::totp::is_strict(db, &u.guid, now).await {
        Ok(s) => json!(s),
        Err(_) => json!(true),
    };
    let my_totp = match crate::totp::status(db, &me.guid).await {
        Ok(t) => t,
        Err(e) => return db_error(&e),
    };
    totp["ask_code"] = json!(my_totp.on);
    let cfg = qrd::load_notify(db, &u.guid).await;
    let channels: Vec<Value> = cfg["channels"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|c| json!({"kind": c["kind"], "host": url_host(c["url"].as_str().unwrap_or("")), "signed": c["secret"].is_string()}))
                .collect()
        })
        .unwrap_or_default();
    Json(json!({
        "name": u.name,
        "is_admin": u.is_admin,
        "enabled": u.status == 1,
        "is_me": me.guid == u.guid,
        "totp": totp,
        "devices": devices,
        "logins": logins,
        "channels": channels,
        "notify": {
            "on_alarm": qrd::notify_on(&cfg, "on_alarm"), "on_auth": qrd::notify_on(&cfg, "on_auth"),
            "on_close": qrd::notify_on(&cfg, "on_close"), "on_file": qrd::notify_on(&cfg, "on_file"),
        },
    }))
    .into_response()
}

/// `GET /admin/api/sessions`: live sign-ins of every account (client logins
/// and console sessions), newest first.
pub(super) async fn sessions(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let my_token = cookie_token(&headers).map(|t| database::token_hash(&t));
    let tokens = match st.qrd.db.list_tokens(None).await {
        Ok(t) => t,
        Err(e) => return db_error(&e),
    };
    let names: HashMap<String, String> = st
        .qrd
        .db
        .list_peers(DEVICE_CAP)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let info: Value = serde_json::from_str(&p.info).unwrap_or(json!({}));
            (p.id, qrd::display_name(&info))
        })
        .collect();
    let mut items: Vec<Value> = tokens
        .iter()
        .filter(|t| t.kind != "rdv" && live_token(&t.expires_at))
        .map(|t| {
            let dev = t.device_id.clone();
            json!({
                "id": t.prefix, "user": t.user, "kind": t.kind,
                "device": t.device_id, "device_name": names.get(&dev),
                "created": t.created_at, "expires": t.expires_at,
                "current": t.kind == "web" && my_token.as_deref().map(|h| h.starts_with(&t.prefix)).unwrap_or(false),
            })
        })
        .collect();
    items.sort_by(|a, b| b["created"].as_str().cmp(&a["created"].as_str()));
    Json(json!({"items": items})).into_response()
}

// ------------------------------------------------------------------ updates

/// `GET /admin/api/updates`: build, channel, last update result and API
/// scheme per device (`release status` + `doctor devices`), failures first.
pub(super) async fn updates(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let d = match device_data(&st).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let mut items: Vec<Value> = d
        .rows
        .iter()
        .filter(|r| !r["build"].is_null() || !r["update"].is_null())
        .cloned()
        .collect();
    let rank = |r: &Value| -> i32 {
        let f = r["flags"].as_array().cloned().unwrap_or_default();
        let has = |k: &str| f.iter().any(|x| x.as_str() == Some(k));
        if has("update_failed") {
            0
        } else if has("outdated") {
            1
        } else {
            2
        }
    };
    items.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then(
                a["update_platform"]
                    .as_str()
                    .cmp(&b["update_platform"].as_str()),
            )
            .then(b["build"].as_i64().cmp(&a["build"].as_i64()))
    });
    let mut dist: BTreeMap<(String, i64), i64> = BTreeMap::new();
    for r in &items {
        if let Some(b) = r["build"].as_i64() {
            *dist
                .entry((r["update_platform"].as_str().unwrap_or("").to_owned(), b))
                .or_insert(0) += 1;
        }
    }
    let dist: Vec<Value> = dist
        .into_iter()
        .map(|((p, b), n)| json!({"platform": p, "build": b, "devices": n}))
        .collect();
    Json(json!({"items": items, "distribution": dist})).into_response()
}

// ------------------------------------------------------------------ badges, to-do

/// Counts the sidebar shows: devices, open alarms, offered GitHub builds,
/// relays down, certificate state.
pub(super) async fn badges(
    Extension(st): Extension<AdminState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    let _u = signed_in!(st, headers, ip);
    let counts = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            let alarms: i64 = sqlx::query(&format!(
                "select count(*) from audit_alarm where handled_at is null and typ not in ({})",
                qrd::RECORD_ONLY_SQL
            ))
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
            let devices: i64 = sqlx::query("select count(*) from peer")
                .fetch_one(c.deref_mut())
                .await?
                .get(0);
            let offers: i64 = sqlx::query(
                "select count(*) from qrd_update_offer where state='new' and usable='ok'",
            )
            .fetch_one(c.deref_mut())
            .await
            .map(|r| r.get(0))
            .unwrap_or(0);
            Ok((alarms, devices, offers))
        })
        .await;
    let (alarms, devices, offers) = match counts {
        Ok(x) => x,
        Err(e) => return db_error(&e),
    };
    let relays_down = relays::list_json()
        .iter()
        .filter(|r| r["enabled"] == true && r["tcp_ok"] == false)
        .count();
    let certs = crate::certmgr::inventory(&st.cert, &st.key);
    let worst = crate::certmgr::worst_level(&certs);
    Json(json!({
        "devices": devices,
        "alarms": alarms,
        "offers": offers,
        "relays_down": relays_down,
        "certs": worst,
    }))
    .into_response()
}

/// The start page's to-do list (doc 34 §3.2), most urgent first.
pub(super) async fn todo(st: &AdminState, certs: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    for c in certs {
        let level = c["level"].as_str().unwrap_or("ok");
        if level == "warn" || level == "bad" {
            out.push(
                json!({"level": if level == "bad" { "red" } else { "yellow" }, "kind": "cert",
                "cert": c["cert"], "days_left": c["days_left"], "link": "/admin/certs"}),
            );
        }
    }
    let db = &st.qrd.db;
    let r = db
        .with_conn(|mut c| async move {
            let open: Vec<(i64, i64)> = sqlx::query(&format!(
                "select typ, count(*) from audit_alarm where handled_at is null
                 and typ not in ({}) group by typ order by 2 desc",
                qrd::RECORD_ONLY_SQL
            ))
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
            .collect();
            let failed: i64 = sqlx::query(
                "select count(*) from qrd_update_status where state in ('failed', 'rolled_back')",
            )
            .fetch_one(c.deref_mut())
            .await?
            .get(0);
            let offers: Vec<(String, i64, String)> = sqlx::query(
                "select tag, max(build), group_concat(platform) from qrd_update_offer
                 where state='new' and usable='ok' group by tag order by 2 desc",
            )
            .fetch_all(c.deref_mut())
            .await
            .map(|rows| {
                rows.iter()
                    .filter_map(|r| {
                        Some((
                            r.try_get(0).ok()?,
                            r.try_get(1).ok()?,
                            r.try_get(2).unwrap_or_default(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
            Ok((open, failed, offers))
        })
        .await;
    if let Ok((open, failed, offers)) = r {
        for (typ, n) in open {
            // Certificate expiry has its own line per certificate.
            if typ == qrd::ALARM_TLS_EXPIRING && !certs.is_empty() {
                continue;
            }
            out.insert(
                0,
                json!({"level": "red", "kind": "alarm", "typ": typ, "count": n, "link": format!("/admin/alarms?typ={typ}")}),
            );
        }
        if failed > 0 {
            out.push(json!({"level": "yellow", "kind": "update_failed", "count": failed, "link": "/admin/updates"}));
        }
        for (tag, build, platforms) in offers {
            out.push(json!({"level": "blue", "kind": "offer", "tag": tag, "build": build, "platforms": platforms, "link": "/admin/releases?tab=github"}));
        }
    }
    // Manifests due for renewal (issued 150+ days ago, still handed out).
    if let Ok(list) = crate::qrd_update::renewal_check(db).await {
        let max = crate::qrd_update::MANIFEST_MAX_AGE_SECS / 86400;
        for r in list {
            out.push(json!({"level": "yellow", "kind": "renew", "platform": r.platform, "channel": r.channel,
                "build": r.build, "days_left": (max - r.age_days).max(0), "expired": r.expired, "link": "/admin/releases"}));
        }
    }
    if let Some((_, at, _)) = latest_backup(&backup_dir()) {
        let age = at.elapsed().map(|d| d.as_secs()).unwrap_or(0);
        if backup_too_old(age) {
            out.push(json!({"level": "yellow", "kind": "backup_old", "days": age / 86400, "link": "/admin/backup"}));
        }
    }
    // Starred machines offline for a day.
    if let Ok(d) = device_data(st).await {
        for g in &d.strong {
            let r = &d.rows[g.members[0]];
            if r["flags"]
                .as_array()
                .map(|a| a.iter().any(|x| x.as_str() == Some("pin_offline")))
                .unwrap_or(false)
            {
                out.push(json!({"level": "blue", "kind": "pin_offline", "id": r["id"],
                    "name": r["note"].as_str().filter(|s| !s.is_empty()).or(r["name"].as_str()),
                    "last_seen": r["last_seen"], "link": format!("/admin/devices?open={}", r["id"].as_str().unwrap_or(""))}));
            }
        }
    }
    let rank = |v: &Value| match v["level"].as_str() {
        Some("red") => 0,
        Some("yellow") => 1,
        _ => 2,
    };
    out.sort_by_key(rank);
    out
}

/// Extra fields of the start page: to-do, 7-day trend, frequent devices,
/// certificates.
pub(super) async fn overview_extra(st: &AdminState) -> Value {
    let certs = crate::certmgr::inventory(&st.cert, &st.key);
    let todo = todo(st, &certs).await;
    let trend: Vec<Value> = st
        .qrd
        .db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select date(created_at, 'localtime'), count(*) from audit_conn
                 where action='auth' and created_at >= datetime('now', '-7 days') group by 1",
            )
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .filter_map(|r| {
                Some((
                    r.try_get::<String, _>(0).ok()?,
                    r.try_get::<i64, _>(1).ok()?,
                ))
            })
            .collect::<HashMap<String, i64>>())
        })
        .await
        .map(|m| {
            let today = chrono::Local::now().date_naive();
            (0..7)
                .rev()
                .map(|i| {
                    let d = (today - chrono::Duration::days(i))
                        .format("%Y-%m-%d")
                        .to_string();
                    json!({"day": d, "n": m.get(&d).copied().unwrap_or(0)})
                })
                .collect()
        })
        .unwrap_or_default();
    let frequent: Vec<Value> = match device_data(st).await {
        Ok(d) => {
            let mut rows: Vec<Value> = d
                .strong
                .iter()
                .map(|g| {
                    let mut r = d.rows[g.members[0]].clone();
                    let total: i64 = g
                        .members
                        .iter()
                        .map(|&i| d.rows[i]["conn_30d"].as_i64().unwrap_or(0))
                        .sum();
                    let pinned = g
                        .members
                        .iter()
                        .any(|&i| d.rows[i]["pinned"].as_bool().unwrap_or(false));
                    r["conn_30d"] = json!(total);
                    r["pinned"] = json!(pinned);
                    r
                })
                .filter(|r| r["verdict"].as_str() != Some("hidden"))
                .collect();
            rows.sort_by(|x, y| {
                y["pinned"]
                    .as_bool()
                    .cmp(&x["pinned"].as_bool())
                    .then(y["conn_30d"].as_i64().cmp(&x["conn_30d"].as_i64()))
                    .then(y["online"].as_bool().cmp(&x["online"].as_bool()))
            });
            rows.truncate(6);
            rows
        }
        Err(_) => vec![],
    };
    // Doc 66 §3: null with the statistics off and none kept.
    let paths = crate::pathstat::summary(&st.qrd.db).await;
    let paths = paths.unwrap_or_else(|e| {
        log::warn!("admin console: path statistics: {e}");
        None
    });
    json!({"todo": todo, "trend7": trend, "frequent": frequent, "certs": certs, "paths": paths})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, uuid: &str, macs: &[&str], host: &str, seen: i64) -> Dev {
        Dev {
            id: id.into(),
            uuid: uuid.as_bytes().to_vec(),
            macs: macs.iter().map(|s| s.to_string()).collect(),
            hostname: host.into(),
            platform: "Windows".into(),
            online: false,
            last_seen: seen,
            verdict: None,
            group_id: None,
        }
    }

    #[test]
    fn real_mac_skips_virtual_and_random() {
        assert_eq!(
            real_mac("00:1A:2B:3C:4D:5E").as_deref(),
            Some("001a2b3c4d5e")
        );
        assert!(real_mac("").is_none());
        assert!(real_mac("00:00:00:00:00:00").is_none());
        assert!(
            real_mac("02:42:ac:11:00:02").is_none(),
            "locally administered"
        );
        assert!(real_mac("01:00:5e:00:00:01").is_none(), "multicast");
        assert!(real_mac("00:0c:29:aa:bb:cc").is_none(), "VMware");
        assert!(real_mac("00-15-5D-01-02-03").is_none(), "Hyper-V");
        assert!(real_mac("52:54:00:12:34:56").is_none(), "QEMU (local bit)");
    }

    #[test]
    fn uuid_and_mac_fold_and_current_is_latest() {
        let devs = vec![
            dev("100", "u1", &["00:1a:2b:3c:4d:5e"], "home", 10),
            dev("200", "u1", &[], "home", 50),
            dev("300", "u3", &["00:1A:2B:3C:4D:5E"], "other", 5),
            dev("400", "u4", &["00:0c:29:00:00:01"], "vm", 1),
            dev("500", "u5", &["00:0c:29:00:00:01"], "vm2", 1),
        ];
        let (strong, weak) = group_devices(&devs);
        assert_eq!(strong.len(), 3);
        let g = strong.iter().find(|g| g.members.len() == 3).unwrap();
        assert_eq!(devs[g.members[0]].id, "200", "latest sighting first");
        assert_eq!(g.reasons, vec![Reason::Uuid, Reason::Mac]);
        assert!(weak.is_empty());
    }

    #[test]
    fn online_beats_latest() {
        let mut devs = vec![dev("1", "u", &[], "h", 100), dev("2", "u", &[], "h", 1)];
        devs[1].online = true;
        let (strong, _) = group_devices(&devs);
        assert_eq!(devs[strong[0].members[0]].id, "2");
    }

    #[test]
    fn verdicts_override() {
        let mut devs = vec![
            dev("1", "same", &[], "a", 1),
            dev("2", "same", &[], "b", 2),
            dev("3", "x", &[], "c", 3),
            dev("4", "y", &[], "d", 4),
        ];
        devs[1].verdict = Some("distinct".into());
        devs[2].verdict = Some("merge".into());
        devs[2].group_id = Some("g".into());
        devs[3].verdict = Some("merge".into());
        devs[3].group_id = Some("g".into());
        let (strong, _) = group_devices(&devs);
        assert_eq!(strong.len(), 3, "{strong:?}");
        let merged = strong.iter().find(|g| g.members.len() == 2).unwrap();
        assert_eq!(merged.reasons, vec![Reason::Admin]);
        assert_eq!(devs[merged.members[0]].id, "4");
    }

    #[test]
    fn same_hostname_is_only_a_suggestion() {
        let devs = vec![
            dev("1", "a", &[], "MEETING", 1),
            dev("2", "b", &[], "meeting", 2),
            dev("3", "c", &[], "", 3),
            dev("4", "d", &[], "", 4),
        ];
        let (strong, weak) = group_devices(&devs);
        assert_eq!(strong.len(), 4);
        assert_eq!(weak.len(), 1);
        assert_eq!(weak[0].members.len(), 2);
        assert_eq!(weak[0].reasons, vec![Reason::Hostname]);
    }
}
