//! S6b (doc 17 §3.3): the backup ID server list the primary hands to clients.
//!
//! Rows live in `qrd_idsrv` (created by schema step 6, mirrored primary ->
//! backup like the relay list). Edited on the primary only (console,
//! `QRDesk-utils idsrv`); the backup shows its mirrored copy read-only. The
//! enabled rows go out in the signed caps as `id_servers`, so a client that
//! trusts the server key also trusts the list.
//!
//! 主服务器下发给客户端的备用 ID 服务器名单。只能在主服务器上修改；名单放在
//! 签名的 caps 里，客户端信任服务器公钥，才信任这份名单。

use crate::database::Database;
use hbb_common::{bail, ResultType};
use serde_json::{json, Value};
use sqlx::Row;
use std::ops::DerefMut;

/// Most rows the table holds.
pub const MAX_IDSRV: usize = 8;
/// Default rendezvous port when an address has none.
pub const DEFAULT_PORT: u16 = 41116;

/// One backup ID server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdServer {
    pub id: i64,
    pub name: String,
    /// Signalling address, `host:port` or `[v6]:port`.
    pub addr: String,
    /// HTTPS API base (`https://host:port`); empty: rendezvous port + 4.
    pub api: String,
    pub enabled: bool,
}

impl IdServer {
    /// The API base clients use: `api`, else derived from `addr` (port + 4).
    pub fn api_base(&self) -> String {
        if !self.api.is_empty() {
            return self.api.clone();
        }
        derive_api(&self.addr).unwrap_or_default()
    }

    /// The console / `QRDesk-utils idsrv` view of the row: `api` is the effective
    /// base, `api_set` what the admin typed (empty when derived).
    pub fn to_json(&self) -> Value {
        json!({"id": self.id, "name": self.name, "addr": self.addr,
               "api": self.api_base(), "api_set": self.api, "enabled": self.enabled})
    }
}

/// Splits `host:port` / `[v6]:port` / `host` into (host as written, port).
fn split_addr(addr: &str) -> Option<(String, u16)> {
    let a = addr.trim();
    if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '/' || c == '@') {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (h, tail) = rest.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match tail {
            "" => DEFAULT_PORT,
            t => t.strip_prefix(':')?.parse().ok().filter(|p| *p > 0)?,
        };
        return Some((format!("[{h}]"), port));
    }
    match a.matches(':').count() {
        0 => Some((a.to_owned(), DEFAULT_PORT)),
        1 => {
            let (h, p) = a.split_once(':')?;
            if h.is_empty() {
                return None;
            }
            Some((h.to_owned(), p.parse().ok().filter(|p| *p > 0)?))
        }
        // A bare IPv6 address: brackets are required (the port is ambiguous).
        _ => None,
    }
}

/// Normalises a signalling address to `host:port`; `None` if it is not one.
pub fn normalize_addr(addr: &str) -> Option<String> {
    let (h, p) = split_addr(addr)?;
    let hn = h.trim_matches(['[', ']']);
    let host_ok = hn.parse::<std::net::IpAddr>().is_ok()
        || (hn.len() <= 253
            && hn.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            }));
    if !host_ok {
        return None;
    }
    Some(format!("{}:{p}", h.to_ascii_lowercase()))
}

/// `https://host:(port+4)` for a signalling address.
pub fn derive_api(addr: &str) -> Option<String> {
    let (h, p) = split_addr(addr)?;
    let p = p.checked_add(4)?;
    Some(format!("https://{}:{p}", h.to_ascii_lowercase()))
}

/// Checks an explicit API base: `https://host[:port]`, no path.
pub fn normalize_api(api: &str) -> Option<String> {
    let a = api.trim().trim_end_matches('/');
    if a.is_empty() {
        return Some(String::new());
    }
    let u = url::Url::parse(a).ok()?;
    if u.scheme() != "https" || u.host_str().is_none() || u.path() != "/" || u.query().is_some() {
        return None;
    }
    Some(a.to_owned())
}

/// Maps a `qrd_idsrv` row; missing or odd columns fall back to defaults.
fn row(r: &sqlx::sqlite::SqliteRow) -> IdServer {
    IdServer {
        id: r.try_get("id").unwrap_or(0),
        name: r.try_get("name").unwrap_or_default(),
        addr: r.try_get("addr").unwrap_or_default(),
        api: r.try_get("api").unwrap_or_default(),
        enabled: r.try_get::<i64, _>("enabled").unwrap_or(0) != 0,
    }
}

/// Every row, by id.
pub async fn list(db: &Database) -> ResultType<Vec<IdServer>> {
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("select id, name, addr, api, enabled from qrd_idsrv order by id")
                .fetch_all(c.deref_mut())
                .await?
                .iter()
                .map(row)
                .collect(),
        )
    })
    .await
}

/// The caps `id_servers` field: enabled rows only.
pub async fn caps(db: &Database) -> Vec<Value> {
    list(db)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.enabled)
        .map(|s| json!({"id": s.id, "name": s.name, "addr": s.addr, "api": s.api_base()}))
        .collect()
}

/// The row named `name`, if any (names are what the CLI takes).
pub async fn by_name(db: &Database, name: &str) -> ResultType<Option<IdServer>> {
    Ok(list(db).await?.into_iter().find(|s| s.name == name))
}

/// The row with this `id`, if any.
pub async fn by_id(db: &Database, id: i64) -> ResultType<Option<IdServer>> {
    Ok(list(db).await?.into_iter().find(|s| s.id == id))
}

/// Validates the fields; the normalised (name, addr, api).
pub fn check(name: &str, addr: &str, api: &str) -> Result<(String, String, String), &'static str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
        return Err("bad_name");
    }
    let addr = normalize_addr(addr).ok_or("bad_addr")?;
    let api = normalize_api(api).ok_or("bad_api")?;
    Ok((name.to_owned(), addr, api))
}

/// Adds a row; its id.
pub async fn add(db: &Database, name: &str, addr: &str, api: &str) -> ResultType<i64> {
    let (name, addr, api) = match check(name, addr, api) {
        Ok(x) => x,
        Err(e) => bail!("{e}"),
    };
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        let n: i64 = sqlx::query("select count(*) from qrd_idsrv")
            .fetch_one(c.deref_mut())
            .await?
            .try_get(0)?;
        if n as usize >= MAX_IDSRV {
            bail!("too many ID servers");
        }
        let r = sqlx::query(
            "insert into qrd_idsrv(name, addr, api, enabled, created_at, updated_at) values(?,?,?,1,?,?)",
        )
        .bind(&name)
        .bind(&addr)
        .bind(&api)
        .bind(now)
        .bind(now)
        .execute(c.deref_mut())
        .await?;
        Ok(r.last_insert_rowid())
    })
    .await
}

/// Changes name, address and API of a row.
pub async fn update(db: &Database, id: i64, name: &str, addr: &str, api: &str) -> ResultType<bool> {
    let (name, addr, api) = match check(name, addr, api) {
        Ok(x) => x,
        Err(e) => bail!("{e}"),
    };
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("update qrd_idsrv set name=?, addr=?, api=?, updated_at=? where id=?")
                .bind(&name)
                .bind(&addr)
                .bind(&api)
                .bind(now)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                > 0,
        )
    })
    .await
}

/// Turns a row on or off; `false` when no such row. Disabled rows stay
/// listed in the console but are left out of the caps.
pub async fn set_enabled(db: &Database, id: i64, on: bool) -> ResultType<bool> {
    let now = crate::qrd::now_ms();
    db.with_conn(|mut c| async move {
        Ok(
            sqlx::query("update qrd_idsrv set enabled=?, updated_at=? where id=?")
                .bind(on as i64)
                .bind(now)
                .bind(id)
                .execute(c.deref_mut())
                .await?
                .rows_affected()
                > 0,
        )
    })
    .await
}

/// Deletes a row; `false` when no such row.
pub async fn remove(db: &Database, id: i64) -> ResultType<bool> {
    db.with_conn(|mut c| async move {
        Ok(sqlx::query("delete from qrd_idsrv where id=?")
            .bind(id)
            .execute(c.deref_mut())
            .await?
            .rows_affected()
            > 0)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_normalise() {
        assert_eq!(
            normalize_addr("Rd2.Example.com:41116").as_deref(),
            Some("rd2.example.com:41116")
        );
        assert_eq!(
            normalize_addr("rd2.example.com").as_deref(),
            Some("rd2.example.com:41116")
        );
        assert_eq!(
            normalize_addr("[2409:8a00::1]:41116").as_deref(),
            Some("[2409:8a00::1]:41116")
        );
        assert_eq!(
            normalize_addr("[2409:8a00::1]").as_deref(),
            Some("[2409:8a00::1]:41116")
        );
        assert_eq!(
            normalize_addr("203.0.113.5:5000").as_deref(),
            Some("203.0.113.5:5000")
        );
        for bad in [
            "",
            "2409:8a00::1",
            "a b:1",
            "host:0",
            "host:x",
            "[nothex]:1",
            "http://x",
            ":41116",
            "a..b",
        ] {
            assert_eq!(normalize_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn api_is_derived_or_checked() {
        assert_eq!(
            derive_api("rd2.example.com:41116").as_deref(),
            Some("https://rd2.example.com:41120")
        );
        assert_eq!(
            derive_api("[2409::1]:41116").as_deref(),
            Some("https://[2409::1]:41120")
        );
        assert_eq!(normalize_api("").as_deref(), Some(""));
        assert_eq!(
            normalize_api("https://x.example:41120/").as_deref(),
            Some("https://x.example:41120")
        );
        assert_eq!(normalize_api("http://x.example:41114"), None);
        assert_eq!(normalize_api("https://x.example/api"), None);
        let s = IdServer {
            id: 1,
            name: "b".into(),
            addr: "rd2.example.com:41116".into(),
            api: "".into(),
            enabled: true,
        };
        assert_eq!(s.api_base(), "https://rd2.example.com:41120");
    }

    #[test]
    fn names_are_checked() {
        assert!(check("st-server", "x.example:1", "").is_ok());
        assert_eq!(check(" ", "x.example:1", ""), Err("bad_name"));
        assert_eq!(check("a", "nope nope", ""), Err("bad_addr"));
        assert_eq!(check("a", "x.example:1", "ftp://x"), Err("bad_api"));
    }
}
