//! Calendar-month allowances anchored to the verified account creation time.
//! Each logical operation reserves one slot; only a known device result
//! consumes it. No commands, paths, arguments or outputs are usage records.
use crate::{
    account_auth::AccountId,
    storage::{Connection, OptionalExtension, params},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Datelike, Days, NaiveDate};
use serde::Serialize;
use uuid::Uuid;

pub(crate) const DEFAULT_MONTHLY_LIMIT: i64 = 10_000;
pub(crate) fn metered_tool(tool: &str) -> bool {
    !matches!(
        tool,
        "get_usage_stats"
            | "stop_search"
            | "force_terminate"
            | "kill_process"
            | "shutdown"
            | "ping"
            | "device_memory_check"
    )
}
#[derive(Debug)]
pub(crate) struct Exhausted(pub i64);
impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "monthly usage limit")
    }
}
impl std::error::Error for Exhausted {}
pub(crate) const SCHEMA: &str = concat!(
    include_str!("storage/sql/account_usage.sql"),
    include_str!("storage/sql/membership.sql")
);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Period {
    pub start: i64,
    pub end: i64,
}
impl Period {
    fn anniversary(created: i64, index: i64) -> Result<i64> {
        let anchor =
            DateTime::from_timestamp(created, 0).context("invalid account creation time")?;
        let year = i32::try_from(index.div_euclid(12))?;
        let month = u32::try_from(index.rem_euclid(12) + 1)?;
        let first = NaiveDate::from_ymd_opt(year, month, 1).context("invalid quota month")?;
        let last = first
            .checked_add_months(chrono::Months::new(1))
            .and_then(|v| v.checked_sub_days(Days::new(1)))
            .context("invalid quota month end")?;
        let date = NaiveDate::from_ymd_opt(year, month, anchor.day().min(last.day()))
            .context("invalid quota anniversary")?;
        Ok(date.and_time(anchor.time()).and_utc().timestamp())
    }
    fn current_index(created: i64, now: i64) -> Result<i64> {
        let anchor =
            DateTime::from_timestamp(created, 0).context("invalid account creation time")?;
        let now = DateTime::from_timestamp(now, 0).context("invalid current time")?;
        ensure!(now >= anchor, "account creation is in the future");
        let mut index = i64::from(now.year()) * 12 + i64::from(now.month0());
        if Self::anniversary(created, index)? > now.timestamp() {
            index -= 1;
        }
        Ok(index)
    }
    pub(crate) fn current(created: i64, now: i64) -> Result<Self> {
        let index = Self::current_index(created, now)?;
        Ok(Self {
            start: Self::anniversary(created, index)?,
            end: Self::anniversary(created, index + 1)?,
        })
    }
    /// The `count` most recent periods including the current one, oldest
    /// first, never starting before the account creation month.
    pub(crate) fn recent(created: i64, now: i64, count: usize) -> Result<Vec<Self>> {
        let anchor =
            DateTime::from_timestamp(created, 0).context("invalid account creation time")?;
        let first_index = i64::from(anchor.year()) * 12 + i64::from(anchor.month0());
        let index = Self::current_index(created, now)?;
        let start_index = (index - count as i64 + 1).max(first_index);
        (start_index..=index)
            .map(|i| {
                Ok(Self {
                    start: Self::anniversary(created, i)?,
                    end: Self::anniversary(created, i + 1)?,
                })
            })
            .collect()
    }
}
#[derive(Debug, Serialize)]
pub(crate) struct HistoryPeriod {
    pub period_start: i64,
    pub used: i64,
}
#[derive(Debug, Serialize)]
pub(crate) struct Usage {
    pub period_start: i64,
    pub resets_at: i64,
    pub used: i64,
    pub reserved: i64,
    pub limit: Option<i64>,
    pub remaining: Option<i64>,
    /// Recent periods oldest first; empty unless populated by the account
    /// usage endpoint (the bare current-period read leaves it empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<HistoryPeriod>,
    pub membership: crate::membership::State,
}
fn limit(
    conn: &Connection,
    account: AccountId,
    p: Period,
    now: i64,
) -> Result<(Option<i64>, crate::membership::State)> {
    crate::membership::lock_account(conn, account, false)?;
    let membership = crate::membership::state(conn, account, now)?;
    if membership.device_memory {
        return Ok((None, membership));
    }
    let base = if membership.active {
        membership.free_monthly_limit
    } else {
        DEFAULT_MONTHLY_LIMIT
    };
    let n = if membership.active && membership.revision > 0 {
        base
    } else {
        conn.query_row(
            "SELECT monthly_limit FROM account_usage_limits WHERE account_id=?1",
            [account.db()],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(base)
    };
    ensure!(n >= 0, "invalid monthly allowance");
    let cap = if n == 0 {
        None
    } else {
        Some(
            n.checked_add(if membership.active {
                crate::membership::bonus(conn, account, p)?
            } else {
                0
            })
            .context("allowance overflow")?,
        )
    };
    Ok((cap, membership))
}
pub(crate) fn read(conn: &Connection, account: AccountId, p: Period) -> Result<Usage> {
    let (limit, membership) = limit(conn, account, p, chrono::Utc::now().timestamp())?;
    let (used,reserved)=conn.query_row("SELECT used,reserved FROM account_usage_periods WHERE account_id=?1 AND period_start=?2 AND period_end=?3",params![account.db(),p.start,p.end],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).optional()?.unwrap_or((0,0));
    Ok(Usage {
        period_start: p.start,
        resets_at: p.end,
        used,
        reserved,
        limit,
        remaining: limit.map(|n| n.saturating_sub(used).saturating_sub(reserved).max(0)),
        history: Vec::new(),
        membership,
    })
}
/// Used calls for the most recent six periods including the current one.
/// Periods without a stored row (no reservations ever made) report zero.
pub(crate) fn history(
    conn: &Connection,
    account: AccountId,
    created: i64,
    now: i64,
) -> Result<Vec<HistoryPeriod>> {
    let periods = Period::recent(created, now, 6)?;
    let Some(first) = periods.first() else {
        return Ok(Vec::new());
    };
    let last = periods.last().expect("nonempty periods");
    let stored: std::collections::HashMap<i64, (i64, i64)> = conn
        .prepare(
            "SELECT period_start,period_end,used FROM account_usage_periods WHERE account_id=?1
         AND period_start>=?2 AND period_start<=?3",
        )?
        .query_map(params![account.db(), first.start, last.start], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
        })?
        .collect::<Result<_>>()?;
    Ok(periods
        .iter()
        .map(|p| HistoryPeriod {
            period_start: p.start,
            used: stored
                .get(&p.start)
                .filter(|(end, _)| *end == p.end)
                .map(|(_, used)| *used)
                .unwrap_or(0),
        })
        .collect())
}
/// Caller owns an immediate/serializable transaction. Account/period row
/// update enforces the cap even when more than one operation is in flight.
pub(crate) fn reserve(conn: &Connection, account: AccountId, p: Period, id: Uuid) -> Result<bool> {
    let max = limit(conn, account, p, chrono::Utc::now().timestamp())?
        .0
        .unwrap_or(i64::MAX);
    conn.execute("INSERT INTO account_usage_periods(account_id,period_start,period_end,used,reserved) VALUES(?1,?2,?3,0,0) ON CONFLICT(account_id,period_start) DO NOTHING",params![account.db(),p.start,p.end])?;
    let changed=conn.execute("UPDATE account_usage_periods SET reserved=reserved+1 WHERE account_id=?1 AND period_start=?2 AND period_end=?3 AND used<?4 AND reserved<?4-used",params![account.db(),p.start,p.end,max])?;
    if changed == 0 {
        return Ok(false);
    }
    ensure!(changed == 1, "unexpected quota row count");
    conn.execute(
        "INSERT INTO account_usage_reservations(id,account_id,period_start) VALUES(?1,?2,?3)",
        params![id.to_string(), account.db(), p.start],
    )?;
    Ok(true)
}
/// A reservation is removed once, in the same transaction as its settlement.
/// A duplicate completion is harmless; a foreign account cannot settle it.
pub(crate) fn settle(
    conn: &Connection,
    account: AccountId,
    id: Uuid,
    consumed: bool,
) -> Result<()> {
    let Some(start) = conn
        .query_row(
            "SELECT period_start FROM account_usage_reservations WHERE account_id=?1 AND id=?2",
            params![account.db(), id.to_string()],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
    else {
        return Ok(());
    };
    ensure!(
        conn.execute(
            "DELETE FROM account_usage_reservations WHERE account_id=?1 AND id=?2",
            params![account.db(), id.to_string()]
        )? == 1,
        "quota reservation changed"
    );
    ensure!(conn.execute("UPDATE account_usage_periods SET reserved=reserved-1,used=used+?3 WHERE account_id=?1 AND period_start=?2 AND reserved>0",params![account.db(),start,if consumed {1i64} else {0i64}])?==1,"quota period missing");
    Ok(())
}
/// Single-instance Cloud startup invalidates every interrupted live operation.
/// Completed usage is durable; a lost/uncertain result never consumes quota.
pub(crate) fn recover(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_immediate_transaction()?;
    tx.execute("DELETE FROM account_usage_reservations", [])?;
    tx.execute(
        "UPDATE account_usage_periods SET reserved=0 WHERE reserved<>0",
        [],
    )?;
    tx.commit()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn at(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp()
    }
    #[test]
    fn registration_anniversaries_restore_month_end() {
        let anchor = at("2026-01-31T09:30:00Z");
        for (now, start, end) in [
            (
                "2026-02-28T09:29:59Z",
                "2026-01-31T09:30:00Z",
                "2026-02-28T09:30:00Z",
            ),
            (
                "2026-02-28T09:30:00Z",
                "2026-02-28T09:30:00Z",
                "2026-03-31T09:30:00Z",
            ),
            (
                "2027-02-28T09:30:00Z",
                "2027-02-28T09:30:00Z",
                "2027-03-31T09:30:00Z",
            ),
            (
                "2028-02-29T09:30:00Z",
                "2028-02-29T09:30:00Z",
                "2028-03-31T09:30:00Z",
            ),
        ] {
            assert_eq!(
                Period::current(anchor, at(now)).unwrap(),
                Period {
                    start: at(start),
                    end: at(end)
                }
            )
        }
    }
    #[test]
    fn recent_history_month_end_and_account_isolation() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE tenant_owners(account_id TEXT PRIMARY KEY)")?;
        db.execute_batch(SCHEMA)?;
        let a = AccountId::new();
        let b = AccountId::new();
        for x in [a, b] {
            db.execute("INSERT INTO tenant_owners(account_id) VALUES(?1)", [x.db()])?;
        }
        let anchor = at("2026-01-31T09:30:00Z");
        let now = at("2026-07-31T09:30:00Z");
        let periods = Period::recent(anchor, now, 6)?;
        assert_eq!(periods.len(), 6);
        assert_eq!(periods[0].start, at("2026-02-28T09:30:00Z"));
        let id = Uuid::new_v4();
        assert!(reserve(&db, a, periods[2], id)?);
        settle(&db, a, id, true)?;
        let id = Uuid::new_v4();
        assert!(reserve(&db, b, periods[1], id)?);
        settle(&db, b, id, true)?;
        assert_eq!(
            history(&db, a, anchor, now)?
                .iter()
                .map(|p| p.used)
                .collect::<Vec<_>>(),
            vec![0, 0, 1, 0, 0, 0]
        );
        assert_eq!(
            history(&db, b, anchor, now)?
                .iter()
                .map(|p| p.used)
                .collect::<Vec<_>>(),
            vec![0, 1, 0, 0, 0, 0]
        );
        assert_eq!(history(&db, a, anchor, anchor)?.len(), 1);
        Ok(())
    }
    #[test]
    fn reserve_settle_reset_account_isolation() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE tenant_owners(account_id TEXT PRIMARY KEY)")?;
        db.execute_batch(SCHEMA)?;
        let a = AccountId::new();
        let b = AccountId::new();
        for x in [a, b] {
            db.execute("INSERT INTO tenant_owners(account_id) VALUES(?1)", [x.db()])?;
            db.execute(
                "INSERT INTO account_usage_limits(account_id,monthly_limit) VALUES(?1,1)",
                [x.db()],
            )?;
        }
        let p = Period { start: 1, end: 2 };
        let next = Period { start: 2, end: 3 };
        let id = Uuid::new_v4();
        assert!(reserve(&db, a, p, id)?);
        assert!(!reserve(&db, a, p, Uuid::new_v4())?);
        assert!(reserve(&db, b, p, Uuid::new_v4())?);
        settle(&db, b, id, true)?;
        assert_eq!(read(&db, a, p)?.reserved, 1);
        assert!(reserve(&db, a, next, Uuid::new_v4())?);
        settle(&db, a, id, true)?;
        settle(&db, a, id, true)?;
        assert_eq!(read(&db, a, p)?.used, 1);
        assert_eq!(read(&db, a, next)?.used, 0);
        recover(&db)?;
        assert_eq!(read(&db, b, p)?.reserved, 0);
        assert_eq!(read(&db, a, p)?.used, 1);
        assert!(reserve(&db, a, next, Uuid::new_v4())?);
        Ok(())
    }
}
