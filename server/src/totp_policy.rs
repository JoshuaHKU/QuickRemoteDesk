//! Who has to have two-step verification before the password opens anything (doc 86a).
//!
//! * An admin made from schema v14 on (C1). Those from before are listed in `qrd_totp_exempt`,
//!   filled once by the upgrade; the list only gets shorter. Whoever stops being an admin leaves it
//!   for good, and a way in that forgets the list asks for more, not for less.
//! * An account the policy covers, once the time given is over (C2). Off by default.
//!
//! Neither holds while no other admin could turn it on for the account ([`needs`]): nobody is to
//! be locked out by a rule. The server's command line can always issue a bind code.
//!
//! Only sign-ins with a browser ask for this. The QRDesk client does not.
//!
//! 哪些账号必须先开启两步验证，密码才有用（设计 86a）。
//!
//! * v14 起新设的管理员（C1）。之前就有的列在 `qrd_totp_exempt` 里，由升级填一次，之后只减不增。取消
//!   管理员就永远离开名单；将来哪条路忘了这份名单，结果是要求更多，而不是更少。
//! * 在强制范围内、宽限期已过的账号（C2）。默认不强制。
//!
//! 若没有另一位管理员能为该账号开启，两条都不生效（[`needs`]）：不能因为规则把所有人锁在外面。服务器命
//! 令行始终可以签发绑定码。
//!
//! 只有浏览器登录要查这一项，QRDesk 客户端不查。

use crate::database::{finish_tx, Database, DbConn, OpRecord};
use crate::totp::{self, Operator, TotpError};
use sqlx::{Error as SqlxError, Row};
use std::ops::DerefMut;

/// The days of grace on offer.
pub(crate) const GRACE_DAYS: [i64; 3] = [0, 7, 30];

/// Whom the policy covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Scope {
    #[default]
    Off,
    Admins,
    All,
    /// The accounts in `qrd_totp_policy_user`.
    Some,
}

impl Scope {
    /// As it is stored and as the page calls it.
    pub fn name(self) -> &'static str {
        match self {
            Scope::Off => "off",
            Scope::Admins => "admins",
            Scope::All => "all",
            Scope::Some => "some",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        [Scope::Off, Scope::Admins, Scope::All, Scope::Some]
            .into_iter()
            .find(|x| x.name() == s)
    }
}

/// The policy as it stands. The default is none.
#[derive(Clone, Debug, Default)]
pub(crate) struct Policy {
    pub scope: Scope,
    pub days: i64,
    /// Unix seconds.
    pub due: i64,
    pub by: String,
    pub at: i64,
    /// The accounts named, for [`Scope::Some`].
    pub names: Vec<String>,
}

pub(crate) async fn get(db: &Database) -> hbb_common::ResultType<Policy> {
    db.with_conn(|mut c| async move {
        let r = sqlx::query("select scope, days, due, by_user, at from qrd_totp_policy")
            .fetch_optional(c.deref_mut())
            .await?;
        let Some(r) = r else {
            return Ok(Policy::default());
        };
        let names = sqlx::query_scalar(
            "select u.name from qrd_totp_policy_user n join user u on u.guid = n.user_guid
             order by u.name",
        )
        .fetch_all(c.deref_mut())
        .await?;
        Ok(Policy {
            scope: Scope::from_name(&r.try_get::<String, _>(0)?).unwrap_or_default(),
            days: r.try_get(1)?,
            due: r.try_get(2)?,
            by: r.try_get(3)?,
            at: r.try_get(4)?,
            names,
        })
    })
    .await
}

/// Sets the policy, with its record in the same transaction. The caller has checked the operator's
/// password and code; that they still are a signed-in admin with two-step verification is asked
/// here again. So whoever sets it can also open the accounts it closes. The time given starts now.
/// Returns the names of the enabled accounts it covers that have no two-step verification.
///
/// 设置强制范围，操作记录写在同一事务里。操作者的密码和验证码由调用者核对过；他是否仍是已登录、开了两步
/// 验证的管理员，在这里再查一次，因此设置的人一定能为被拦的账号开通。宽限期从现在算起。返回范围内已启用
/// 但没有开启两步验证的账号名。
pub(crate) async fn set(
    db: &Database,
    op: &Operator,
    scope: Scope,
    days: i64,
    names: &[String],
    record: &OpRecord,
    now: i64,
) -> Result<Vec<String>, TotpError> {
    let (op, names, record) = (op.clone(), names.to_vec(), record.clone());
    db.with_conn_detached(move |mut c| async move {
        sqlx::query("begin immediate")
            .execute(c.deref_mut())
            .await?;
        let r = async {
            if let Some(e) = totp::may_still(&mut c, &op).await? {
                return Ok(Err(e));
            }
            for sql in [
                "delete from qrd_totp_policy",
                "delete from qrd_totp_policy_user",
            ] {
                sqlx::query(sql).execute(c.deref_mut()).await?;
            }
            if scope != Scope::Off {
                sqlx::query(
                    "insert into qrd_totp_policy(id, scope, days, due, by_user, at)
                     values(1, ?, ?, ?, ?, ?)",
                )
                .bind(scope.name())
                .bind(days)
                .bind(now + days * 86400)
                .bind(&op.name)
                .bind(now)
                .execute(c.deref_mut())
                .await?;
            }
            if scope == Scope::Some {
                for n in &names {
                    let done = sqlx::query(
                        "insert or ignore into qrd_totp_policy_user(user_guid)
                         select guid from user where name = ?",
                    )
                    .bind(n)
                    .execute(c.deref_mut())
                    .await?;
                    if done.rows_affected() == 0 {
                        // Nothing is kept of the rest: an error rolls back.
                        // 其余的也不保留：出错即回滚。
                        return Err(SqlxError::RowNotFound);
                    }
                }
            }
            record.write(&mut c).await?;
            let sql = format!(
                "select u.name from user u where u.status = 1 and {} is not null
                 and not exists(select 1 from qrd_totp t where t.user_guid = u.guid
                                and t.state = 'on') order by u.name",
                due()
            );
            let without = sqlx::query_scalar(&sql).fetch_all(c.deref_mut()).await?;
            Ok::<_, SqlxError>(Ok(without))
        }
        .await;
        let gone = matches!(&r, Err(SqlxError::RowNotFound));
        match finish_tx(&mut c, r).await {
            Err(_) if gone => Ok(Err(TotpError::NoAccount)),
            r => r,
        }
    })
    .await?
}

/// SQL: the policy `p` covers the account `u`.
const COVERS: &str = "(p.scope = 'all' or (p.scope = 'admins' and u.is_admin = 1)
    or (p.scope = 'some' and exists(select 1 from qrd_totp_policy_user n where n.user_guid = u.guid)))";

/// SQL: until when (Unix seconds) the account `u` of the outer query has to have turned it on;
/// null if the policy does not cover it.
pub(crate) fn due() -> String {
    format!("(select p.due from qrd_totp_policy p where {COVERS})")
}

/// SQL: the account `who` of the outer query holds the rules, for it could turn two-step
/// verification on for others: an enabled admin who has it here, or has it at the primary, says the
/// mark, and is not reported lost.
///
/// SQL 条件：外层查询里的账号 `who` 能为别人开通，规则因它而有效：启用的管理员，在本机已开启，或者按标记在
/// 主服务器上已开启且没有报失。
fn holds(who: &str) -> String {
    format!(
        "({who}.is_admin = 1 and {who}.status = 1
          and (exists(select 1 from qrd_totp x where x.user_guid = {who}.guid and x.state = 'on')
               or (exists(select 1 from qrd_totp_mark m where m.user_guid = {who}.guid)
                   and not exists(select 1 from qrd_totp x where x.user_guid = {who}.guid
                                  and x.must_rebind = 1))))"
    )
}

/// SQL: somebody else than the account `u` of the outer query [`holds`] the rules.
fn others_hold() -> String {
    let o = holds("o");
    format!("exists(select 1 from user o where o.guid <> u.guid and {o})")
}

/// SQL: the account `u` of the outer query is the only one who [`holds`] the rules.
///
/// SQL 条件：规则只靠外层查询里的账号 `u` 维持。
pub(crate) fn last() -> String {
    format!("({} and not {})", holds("u"), others_hold())
}

/// Whether the account [`holds`] the rules, in the caller's transaction.
pub(crate) async fn is_holder(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    let sql = format!("select {} from user u where u.guid = ?", holds("u"));
    let r = sqlx::query_scalar(&sql).bind(guid.to_vec());
    Ok(r.fetch_optional(c.deref_mut()).await?.unwrap_or(false))
}

/// Whether the rules rest on this account alone ([`last`]), in the caller's transaction.
///
/// 规则是否只靠这个账号维持（[`last`]），在调用者的事务里判断。
pub(crate) async fn is_last(c: &mut DbConn, guid: &[u8]) -> Result<bool, SqlxError> {
    let sql = format!("select {} from user u where u.guid = ?", last());
    let r = sqlx::query_scalar(&sql).bind(guid.to_vec());
    Ok(r.fetch_optional(c.deref_mut()).await?.unwrap_or(false))
}

/// Nobody [`holds`] the rules, so neither the policy nor the rule for new admins is in force.
///
/// 没有人能开通，所以强制设置和新管理员的规则都暂停生效。
pub(crate) async fn rest(db: &Database) -> hbb_common::ResultType<bool> {
    let sql = format!(
        "select not exists(select 1 from user u where {})",
        holds("u")
    );
    db.with_conn(
        |mut c| async move { Ok(sqlx::query_scalar(&sql).fetch_one(c.deref_mut()).await?) },
    )
    .await
}

/// SQL: the account `u` of the outer query, if it has no two-step verification, must be given it
/// before its password opens anything. The last part is what keeps anybody from being locked out:
/// somebody else [`holds`] the rules.
///
/// SQL 条件：外层查询里的账号 `u` 若没有两步验证，要先开启，密码才有用。最后一部分保证不会锁住所有人：
/// 另有一位管理员能为它开通（[`holds`]）。
pub(crate) fn needs() -> String {
    format!(
        "(((u.is_admin = 1
            and not exists(select 1 from qrd_totp_exempt e where e.user_guid = u.guid))
           or exists(select 1 from qrd_totp_policy p
                     where p.due <= cast(strftime('%s', 'now') as integer) and {COVERS}))
          and {})",
        others_hold()
    )
}

/// The admin flag of the account changed, either way: it is no admin from before any more. In the
/// transaction of the change.
///
/// 账号的管理员标志变了（不论变成什么）：不再算“升级前就有的管理员”。在修改的同一事务里调用。
pub(crate) async fn not_from_before(c: &mut DbConn, guid: &[u8]) -> Result<(), SqlxError> {
    sqlx::query("delete from qrd_totp_exempt where user_guid = ?")
        .bind(guid.to_vec())
        .execute(c.deref_mut())
        .await?;
    Ok(())
}

/// As if the upgrade had found the account an admin.
#[cfg(test)]
pub(crate) async fn from_before_for_test(db: &Database, guid: &[u8]) {
    let g = guid.to_vec();
    db.with_conn(|mut c| async move {
        sqlx::query("insert or replace into qrd_totp_exempt(user_guid) values(?)")
            .bind(g)
            .execute(c.deref_mut())
            .await?;
        Ok(())
    })
    .await
    .unwrap();
}
