//! Account plan authority shared by both Cloud nodes. No payment operations.
use crate::{
    account_auth::AccountId,
    storage::{Connection, OptionalExtension, params},
    usage::Period,
};
use anyhow::{Result, ensure};
use serde::Serialize;

pub(crate) const SCHEMA: &str = include_str!("storage/sql/membership.sql");
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Config {
    pub active: bool,
    pub free_monthly_limit: i64,
    pub pro_price_display: Option<String>,
    pub revision: i64,
}
#[derive(Clone, Debug, Serialize)]
pub(crate) struct State {
    pub active: bool,
    pub plan: String,
    pub effective_plan: String,
    pub expires_at: Option<i64>,
    pub revision: i64,
    pub device_memory: bool,
    pub free_monthly_limit: i64,
    pub pro_price_display: Option<String>,
}
pub(crate) fn config(conn: &Connection) -> Result<Config> {
    conn.query_row("SELECT free_monthly_limit,pro_price_display,revision,active FROM membership_config WHERE id=1", [], |r| Ok(Config {free_monthly_limit:r.get(0)?,pro_price_display:r.get(1)?,revision:r.get(2)?,active:r.get::<_,i64>(3)?==1}))
}
/// The shared PostgreSQL clock is authoritative for membership expiration.
pub(crate) fn authority_now(conn: &Connection, fallback: i64) -> Result<i64> {
    if conn.is_postgres() {
        conn.query_row(
            "SELECT floor(extract(epoch from clock_timestamp()))::bigint",
            [],
            |r| r.get(0),
        )
    } else {
        Ok(fallback)
    }
}
pub(crate) fn state(conn: &Connection, account: AccountId, now: i64) -> Result<State> {
    let cfg = config(conn)?;
    let (plan, expires_at, revision): (String, Option<i64>, i64) = conn
        .query_row(
            "SELECT plan,expires_at,revision FROM account_membership WHERE account_id=?1",
            [account.db()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or(("free".into(), None, 0));
    let active = if cfg.active && plan == "pro" {
        let now = authority_now(conn, now)?;
        expires_at.is_some_and(|t| t > now)
    } else {
        false
    };
    Ok(State {
        active: cfg.active,
        plan,
        effective_plan: if active { "pro" } else { "free" }.into(),
        expires_at,
        revision,
        device_memory: active,
        free_monthly_limit: cfg.free_monthly_limit,
        pro_price_display: cfg.pro_price_display,
    })
}
/// Serialize plan mutations vs admissions and memory reads in PostgreSQL.
pub(crate) fn lock_account(conn: &Connection, account: AccountId, exclusive: bool) -> Result<()> {
    if conn.is_postgres() {
        let sql = if exclusive {
            "SELECT account_id FROM aic_relay.tenant_owners WHERE account_id=?1 FOR UPDATE"
        } else {
            "SELECT account_id FROM aic_relay.tenant_owners WHERE account_id=?1 FOR SHARE"
        };
        let _: Option<String> = conn
            .query_row(sql, [account.db()], |r| r.get(0))
            .optional()?;
    }
    Ok(())
}
pub(crate) fn set_config(
    conn: &Connection,
    expected_revision: i64,
    free_monthly_limit: i64,
    pro_price_display: Option<&str>,
) -> Result<bool> {
    ensure!(
        free_monthly_limit > 0
            && free_monthly_limit <= 1_000_000_000
            && expected_revision >= 0
            && expected_revision < i64::MAX,
        "invalid membership configuration"
    );
    ensure!(
        pro_price_display.is_none_or(|s| s.len() <= 120
            && !s.trim().is_empty()
            && !s.chars().any(char::is_control)),
        "invalid price display"
    );
    Ok(conn.execute("UPDATE membership_config SET free_monthly_limit=?1,pro_price_display=?2,revision=revision+1 WHERE id=1 AND revision=?3",params![free_monthly_limit,pro_price_display,expected_revision])?==1)
}
pub(crate) fn set_pro(
    conn: &Connection,
    account: AccountId,
    expected_revision: i64,
    expires_at: Option<i64>,
    now: i64,
) -> Result<bool> {
    lock_account(conn, account, true)?;
    let now = authority_now(conn, now)?;
    ensure!(
        expected_revision >= 0
            && expected_revision < i64::MAX
            && expires_at.is_none_or(|t| t > now),
        "invalid membership expiry or revision"
    );
    let plan = if expires_at.is_some() { "pro" } else { "free" };
    let changed = if expected_revision == 0 {
        conn.execute("INSERT INTO account_membership(account_id,plan,expires_at,revision) VALUES(?1,?2,?3,1) ON CONFLICT(account_id) DO NOTHING",params![account.db(),plan,expires_at])?
    } else {
        conn.execute("UPDATE account_membership SET plan=?2,expires_at=?3,revision=revision+1 WHERE account_id=?1 AND revision=?4",params![account.db(),plan,expires_at,expected_revision])?
    };
    if changed == 1 && config(conn)?.active {
        // Explicit plan changes replace old manual allowance overrides.
        conn.execute(
            "DELETE FROM account_usage_limits WHERE account_id=?1",
            [account.db()],
        )?;
    }
    Ok(changed == 1)
}
pub(crate) fn bonus(conn: &Connection, account: AccountId, period: Period) -> Result<i64> {
    Ok(conn
        .query_row(
            "SELECT bonus_calls FROM account_usage_bonuses WHERE account_id=?1 AND period_start=?2",
            params![account.db(), period.start],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
pub(crate) fn set_bonus(
    conn: &Connection,
    account: AccountId,
    period: Period,
    bonus_calls: i64,
) -> Result<()> {
    ensure!(
        period.end > period.start && (0..=1_000_000_000).contains(&bonus_calls),
        "invalid bonus allowance"
    );
    lock_account(conn, account, true)?;
    conn.execute("INSERT INTO account_usage_bonuses(account_id,period_start,bonus_calls) VALUES(?1,?2,?3) ON CONFLICT(account_id,period_start) DO UPDATE SET bonus_calls=excluded.bonus_calls",params![account.db(),period.start,bonus_calls])?;
    Ok(())
}
/// Auth-store memory operations consult the real relay authority, not a cached entitlement.
pub(crate) fn memory_state(
    conn: &Connection,
    account: AccountId,
    now: i64,
) -> Result<(Option<bool>, i64)> {
    lock_account(conn, account, false)?;
    let active: bool = conn.query_row(
        "SELECT active=1 FROM aic_relay.membership_config WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    if !active {
        return Ok((None, 0));
    }
    let row:Option<(Option<i64>,i64)>=conn.query_row("SELECT expires_at,revision FROM aic_relay.account_membership WHERE account_id=?1 AND plan='pro'",[account.db()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let Some((expiry, revision)) = row else {
        return Ok((Some(false), 0));
    };
    let now = authority_now(conn, now)?;
    Ok((Some(expiry.is_some_and(|t| t > now)), revision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage;
    use uuid::Uuid;
    #[test]
    fn staged_activation_and_downgrade_retains_used_and_reservations() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE tenant_owners(account_id TEXT PRIMARY KEY)")?;
        db.execute_batch(usage::SCHEMA)?;
        let account = AccountId::new();
        db.execute("INSERT INTO tenant_owners VALUES(?1)", [account.db()])?;
        let now = chrono::Utc::now().timestamp();
        let p = Period {
            start: now - 1,
            end: now + 100,
        };
        assert_eq!(usage::read(&db, account, p)?.limit, Some(10_000));
        assert!(set_config(&db, 0, 2, Some("¥19/month"))?);
        assert!(set_pro(&db, account, 0, Some(now + 3600), now)?);
        assert_eq!(usage::read(&db, account, p)?.limit, Some(10_000));
        db.execute("UPDATE membership_config SET active=1 WHERE id=1", [])?;
        assert_eq!(usage::read(&db, account, p)?.limit, None);
        assert_eq!(state(&db, account, now + 3600)?.effective_plan, "free");
        let active_id = Uuid::new_v4();
        for _ in 0..3 {
            let id = Uuid::new_v4();
            assert!(usage::reserve(&db, account, p, id)?);
            usage::settle(&db, account, id, true)?;
        }
        assert!(usage::reserve(&db, account, p, active_id)?);
        assert!(set_pro(&db, account, 1, None, now)?);
        assert!(!set_pro(&db, account, 1, Some(now + 3600), now)?);
        assert_eq!(usage::read(&db, account, p)?.used, 3);
        assert_eq!(usage::read(&db, account, p)?.reserved, 1);
        assert!(!usage::reserve(&db, account, p, Uuid::new_v4())?);
        usage::settle(&db, account, active_id, true)?;
        assert_eq!(usage::read(&db, account, p)?.used, 4);
        set_bonus(&db, account, p, 3)?;
        assert!(usage::reserve(&db, account, p, Uuid::new_v4())?);
        assert_eq!(usage::read(&db, account, p)?.limit, Some(5));
        let next = Period {
            start: p.end,
            end: p.end + 100,
        };
        assert_eq!(usage::read(&db, account, next)?.limit, Some(2));
        assert!(set_pro(&db, account, 2, Some(now + 3600), now)?);
        assert_eq!(usage::read(&db, account, p)?.limit, None);
        assert_eq!(usage::read(&db, account, p)?.used, 4);
        Ok(())
    }
}
