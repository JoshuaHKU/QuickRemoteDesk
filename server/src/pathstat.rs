//! How many sessions a day went direct and how many through a relay (doc 66 §3).
//!
//! Only the controller knows, so it is asked (`path_stats` in the features of `/api/qrd/caps`),
//! and only while `QRD_PATH_STATS=Y`. What is kept is a count per day and kind of session: no
//! device, no other end, no address and no time of day, and nothing of it goes to the log. The
//! counts are each server's own: adding cannot be mirrored row by row.
//!
//! 每天有多少会话直连、多少走中继（设计 66 §3）。
//!
//! 只有控制端知道，所以要它上报，而且只在 `QRD_PATH_STATS=Y` 时才要。只存每天各类会话的次数，不存
//! 设备号、对端、地址和时刻，也不写日志。两台服务器各记各的：累加的数不能逐行镜像。

use crate::database::Database;
use crate::qrd::{err, signed, verify_device, QrdState};
use crate::ratelimit::RateLimiter;
use crate::switches;
use axum::{
    body::Bytes,
    extract::{ContentLengthLimit, Extension},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use hbb_common::{log, ResultType};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::BTreeMap;
use std::ops::DerefMut;
use std::time::Duration;

/// Longest report.
const BODY_MAX: u64 = 512;
/// Reports of one device an hour.
const PER_HOUR: u32 = 60;
/// Sessions shorter than this are not counted: mostly connections that came to nothing.
pub const SECS_MIN: u64 = 5;
/// Days kept.
const KEEP_DAYS: i64 = 400;
/// Days the console draws.
const SHOW_DAYS: i64 = 30;
/// Stands for both ends of a session of the browser entrance, which is always relayed.
pub const BROWSER: &str = "browser";

const PATHS: [&str; 4] = ["same_subnet", "routed", "direct", "relay"];
const WHYS: [&str; 5] = ["pinned", "nat", "no_answer", "not_tried", "other"];

lazy_static::lazy_static! {
    static ref REPORTS: RateLimiter = RateLimiter::new(PER_HOUR, Duration::from_secs(3600));
}

/// Drops idle entries of the limiter.
pub fn prune() {
    REPORTS.prune();
}

/// One session as it is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kind {
    start: &'static str,
    end: &'static str,
    bucket: i64,
    why: &'static str,
}

/// Up to a minute, ten minutes, an hour, and longer.
fn bucket(secs: u64) -> i64 {
    match secs {
        0..=59 => 0,
        60..=599 => 1,
        600..=3599 => 2,
        _ => 3,
    }
}

/// Reads a report. Every word must be a known one, so a device cannot put text of its own into
/// the table, nor make it grow. `Ok(None)`: too short to count.
///
/// 解析上报。每个词都必须是已知的，设备不能借此写入自己的文字，也不能让表无限增长。
fn parse(body: &[u8]) -> Result<Option<Kind>, ()> {
    let v: Value = serde_json::from_slice(body).map_err(|_| ())?;
    let word = |k: &str, known: &[&'static str]| {
        let s = v[k].as_str()?;
        known.iter().copied().find(|w| *w == s)
    };
    let (Some(1), Some(start), Some(end), Some(secs)) = (
        v["v"].as_u64(),
        word("start", &PATHS),
        word("end", &PATHS),
        v["secs"].as_u64(),
    ) else {
        return Err(());
    };
    let why = if end == "relay" {
        word("why", &WHYS).ok_or(())?
    } else if matches!(&v["why"], Value::Null) || v["why"] == "" {
        ""
    } else {
        return Err(());
    };
    Ok((secs >= SECS_MIN).then_some(Kind {
        start,
        end,
        bucket: bucket(secs),
        why,
    }))
}

/// `POST /api/qrd/path-stat`, signed by the device: one finished session of the controller.
/// 404 while the switch is off.
///
/// 控制端上报一次结束的会话，要设备签名。开关关闭时答 404。
pub async fn report(
    Extension(state): Extension<QrdState>,
    headers: HeaderMap,
    uri: Uri,
    ContentLengthLimit(body): ContentLengthLimit<Bytes, BODY_MAX>,
) -> Response {
    if !switches::path_stats() {
        return err(StatusCode::NOT_FOUND, "disabled");
    }
    let dev = match verify_device(&state, &headers, "POST", uri.path(), &body).await {
        Ok(d) => d,
        Err((c, m)) => return (c, m).into_response(),
    };
    if !REPORTS.allow(&dev.id) {
        return err(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let Ok(kind) = parse(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad_request");
    };
    if let Some(k) = kind {
        if let Err(e) = add(&state.db, k).await {
            return crate::api::db_error(&e);
        }
    }
    signed(&state, uri.path(), "{}".to_owned(), Some(&dev))
}

/// Counts a session of the browser entrance, which this server relayed itself.
pub async fn count_browser(db: &Database, secs: u64) {
    if !switches::path_stats() || secs < SECS_MIN {
        return;
    }
    let k = Kind {
        start: BROWSER,
        end: BROWSER,
        bucket: bucket(secs),
        why: "",
    };
    if let Err(e) = add(db, k).await {
        log::warn!("path statistics: a browser session was not counted: {e}");
    }
}

/// Counts one session of kind `k`. Only daily totals are kept: no device, account or address.
///
/// 给类别 `k` 计一次。只保存每天的合计，不记设备、账号和地址。
async fn add(db: &Database, k: Kind) -> ResultType<()> {
    db.with_conn(|mut c| async move {
        // The day is this server's local one.
        sqlx::query(
            "insert into qrd_path_stat(day, start, \"end\", bucket, why, n)
             values(date('now', 'localtime'), ?, ?, ?, ?, 1)
             on conflict(day, start, \"end\", bucket, why) do update set n = n + 1",
        )
        .bind(k.start)
        .bind(k.end)
        .bind(k.bucket)
        .bind(k.why)
        .execute(c.deref_mut())
        .await?;
        Ok(())
    })
    .await
}

/// Deletes counts older than [`KEEP_DAYS`].
pub async fn purge(db: &Database) {
    let r = db
        .with_conn(|mut c| async move {
            sqlx::query("delete from qrd_path_stat where day < date('now', 'localtime', ?)")
                .bind(format!("-{KEEP_DAYS} days"))
                .execute(c.deref_mut())
                .await?;
            Ok(())
        })
        .await;
    if let Err(e) = r {
        log::error!("path statistics: purge failed: {e}");
    }
}

/// The last 30 days for the console: per day direct, relayed and browser sessions by how they
/// ended, and why the relayed ones were. `None` with the switch off and nothing kept.
pub async fn summary(db: &Database) -> ResultType<Option<Value>> {
    let rows: Vec<(String, String, String, i64)> = db
        .with_conn(|mut c| async move {
            Ok(sqlx::query(
                "select day, \"end\", why, sum(n) from qrd_path_stat
                 where day > date('now', 'localtime', ?) group by 1, 2, 3",
            )
            .bind(format!("-{SHOW_DAYS} days"))
            .fetch_all(c.deref_mut())
            .await?
            .iter()
            .filter_map(|r| {
                Some((
                    r.try_get(0).ok()?,
                    r.try_get(1).ok()?,
                    r.try_get(2).ok()?,
                    r.try_get(3).ok()?,
                ))
            })
            .collect())
        })
        .await?;
    let on = switches::path_stats();
    if !on && rows.is_empty() {
        return Ok(None);
    }
    let today = chrono::Local::now().date_naive();
    let mut days: BTreeMap<String, [i64; 3]> = (0..SHOW_DAYS)
        .map(|i| (today - chrono::Duration::days(i)).to_string())
        .map(|d| (d, [0; 3]))
        .collect();
    let mut why: BTreeMap<&str, i64> = BTreeMap::new();
    for (day, end, w, n) in &rows {
        let at = match end.as_str() {
            "relay" => 1,
            BROWSER => 2,
            _ => 0,
        };
        // A day of the database's clock just past midnight is not in the list yet.
        if let Some(d) = days.get_mut(day) {
            d[at] += n;
            if at == 1 {
                *why.entry(w.as_str()).or_default() += n;
            }
        }
    }
    Ok(Some(json!({
        "on": on,
        "days": days.iter().map(|(d, [direct, relay, browser])| {
            json!({"day": d, "direct": direct, "relay": relay, "browser": browser})
        }).collect::<Vec<_>>(),
        "why": why,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::tests::temp_db;

    #[test]
    fn only_known_words() {
        let p = |s: &str| parse(s.as_bytes());
        let k = p(r#"{"v":1,"start":"relay","end":"direct","secs":320,"why":""}"#).unwrap();
        assert_eq!(
            k,
            Some(Kind {
                start: "relay",
                end: "direct",
                bucket: 1,
                why: ""
            })
        );
        let k = p(r#"{"v":1,"start":"relay","end":"relay","secs":5,"why":"nat"}"#).unwrap();
        assert_eq!(k.map(|k| (k.bucket, k.why)), Some((0, "nat")));
        // No reason given is the same as an empty one.
        assert!(p(r#"{"v":1,"start":"routed","end":"same_subnet","secs":9}"#).is_ok());
        assert_eq!(
            p(r#"{"v":1,"start":"relay","end":"direct","secs":4,"why":""}"#),
            Ok(None)
        );
        for bad in [
            "",
            "[]",
            r#"{"v":2,"start":"relay","end":"direct","secs":9,"why":""}"#,
            r#"{"v":1,"start":"browser","end":"browser","secs":9,"why":""}"#,
            r#"{"v":1,"start":"relay","end":"RELAY","secs":9,"why":"nat"}"#,
            r#"{"v":1,"start":"relay","end":"relay","secs":9,"why":""}"#,
            r#"{"v":1,"start":"relay","end":"relay","secs":9,"why":"my text"}"#,
            r#"{"v":1,"start":"relay","end":"direct","secs":9,"why":"nat"}"#,
            r#"{"v":1,"start":"relay","end":"direct","secs":-9,"why":""}"#,
            r#"{"v":1,"start":"relay","end":"direct","secs":"9","why":""}"#,
            r#"{"v":1,"end":"direct","secs":9,"why":""}"#,
        ] {
            assert_eq!(p(bad), Err(()), "{bad}");
        }
    }

    #[test]
    fn buckets() {
        let b = [0, 59, 60, 599, 600, 3599, 3600, u64::MAX].map(bucket);
        assert_eq!(b, [0, 0, 1, 1, 2, 2, 3, 3]);
    }

    #[tokio::test]
    async fn counted_shown_and_forgotten() {
        let (_d, db) = temp_db().await;
        assert!(summary(&db).await.unwrap().is_none());
        let k = |end, why| Kind {
            start: "relay",
            end,
            bucket: 0,
            why,
        };
        for x in [
            k("direct", ""),
            k("direct", ""),
            k("routed", ""),
            k("relay", "nat"),
            k("relay", "nat"),
            k("relay", "other"),
            k(BROWSER, ""),
        ] {
            add(&db, x).await.unwrap();
        }
        // More than one day, and one beyond what is kept.
        db.with_conn(|mut c| async move {
            for (ago, n) in [(29, 7), (30, 50), (399, 1), (401, 1)] {
                sqlx::query(
                    "insert into qrd_path_stat values(date('now', 'localtime', ?), 'relay', 'direct', 0, '', ?)",
                )
                .bind(format!("-{ago} days"))
                .bind(n)
                .execute(c.deref_mut())
                .await?;
            }
            Ok(())
        })
        .await
        .unwrap();
        let v = summary(&db).await.unwrap().unwrap();
        let days = v["days"].as_array().unwrap();
        assert_eq!(days.len(), 30);
        assert_eq!(days[0]["direct"], 7);
        let last = &days[29];
        assert_eq!(
            (&last["direct"], &last["relay"], &last["browser"]),
            (&json!(3), &json!(3), &json!(1))
        );
        assert_eq!(v["why"], json!({"nat": 2, "other": 1}));
        purge(&db).await;
        let n: i64 = db
            .with_conn(|mut c| async move {
                Ok(
                    sqlx::query_scalar("select count(*) from qrd_path_stat where day < date('now', 'localtime', '-300 days')")
                        .fetch_one(c.deref_mut())
                        .await?,
                )
            })
            .await
            .unwrap();
        assert_eq!(n, 1);
    }
}
