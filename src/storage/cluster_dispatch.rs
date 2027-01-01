//! Exact, durable dispatch deduplication. SQL is an additional fence, not
//! authorization; callers must verify the original account/client/grant at
//! dispatch and again at settlement. Never retry execution after an unknown
//! outcome or hand raw command payloads to this coordination store.
use super::*;
use anyhow::Context;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Admitted,
    Duplicate,
    Unavailable,
    QuotaExhausted,
}

impl Registry {
    // Reserve the logical dispatch before it is put on a device connection.
    // Only the current owner can win, and an old ID can never win again.
    pub(crate) fn admit_dispatch(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        id: Uuid,
        period: Option<crate::usage::Period>,
    ) -> Result<Admission> {
        if route.node != self.node || id.is_nil() {
            return Ok(Admission::Unavailable);
        }
        let account = account.db();
        let device = device.to_string();
        let id = id.to_string();
        let node = self.node.to_string();
        let generation = route.generation.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, true)?
            || !device_current(&mut tx, &account, &device)?
            || !current_route(&mut tx, &node, &account, &device, &generation, route.fence)?
        {
            return Ok(Admission::Unavailable);
        }
        let inserted = tx.execute(
            "INSERT INTO aic_cluster.dispatches(id,account_id,device_id,node_id,generation,fence,phase,metered)
             VALUES($1,$2,$3,$4,$5,$6,'admitted',$7) ON CONFLICT(id) DO NOTHING",
            &[&id, &account, &device, &node, &generation, &route.fence, &period.is_some()],
        ).map_err(|e| redact_error(e.into()))?;
        if inserted != 1 {
            return Ok(Admission::Duplicate);
        }
        if let Some(period) = period
            && !reserve_quota(&mut tx, &account, &id, period)?
        {
            // Dropping the transaction rolls back the attempted dispatch.
            return Ok(Admission::QuotaExhausted);
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(Admission::Admitted)
    }

    // Called only after the actual authorization and result checks. This
    // method atomically settles quota and the dispatch tombstone. The actual
    // call metadata must be committed in the same transaction before use.
    pub(crate) fn settle_dispatch(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        id: Uuid,
        consumed: bool,
    ) -> Result<bool> {
        if route.node != self.node {
            return Ok(false);
        }
        let account = account.db();
        let device = device.to_string();
        let id = id.to_string();
        let node = self.node.to_string();
        let generation = route.generation.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, false)?
            || !device_current(&mut tx, &account, &device)?
            || !current_route(&mut tx, &node, &account, &device, &generation, route.fence)?
        {
            return Ok(false);
        }
        let changed = tx
            .query_opt(
                "UPDATE aic_cluster.dispatches SET phase='settled',settled_at=clock_timestamp()
             WHERE id=$1 AND account_id=$2 AND device_id=$3 AND node_id=$4
               AND generation=$5 AND fence=$6 AND phase='admitted' RETURNING metered",
                &[&id, &account, &device, &node, &generation, &route.fence],
            )
            .map_err(|e| redact_error(e.into()))?;
        let Some(row) = changed else {
            return Ok(false);
        };
        if row.get::<_, bool>(0) {
            settle_quota(&mut tx, &account, &id, consumed)?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }

    // A lost node's dispatch is uncertain, never reassigned. The row lock
    // and authoritative lease check prevent a second node from declaring
    // a still-live owner dead. This preserves a tombstone for late deliveries.
    // Release only the associated usage reservation, in the same transaction;
    // never erase unrelated active work on another node.
    pub(crate) fn mark_dispatch_uncertain(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        id: Uuid,
    ) -> Result<bool> {
        let account = account.db();
        let device = device.to_string();
        let id = id.to_string();
        let node = route.node.to_string();
        let generation = route.generation.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        let old_live = tx.query_opt(
            "SELECT id FROM aic_cluster.nodes WHERE id=$1 AND phase IN ('starting','ready','draining')
               AND expires_at>clock_timestamp() FOR UPDATE",
            &[&node],
        ).map_err(|e| redact_error(e.into()))?.is_some();
        if old_live {
            return Ok(false);
        }
        let changed = tx
            .query_opt(
                "UPDATE aic_cluster.dispatches SET phase='uncertain',settled_at=clock_timestamp()
             WHERE id=$1 AND account_id=$2 AND device_id=$3 AND node_id=$4
               AND generation=$5 AND fence=$6 AND phase='admitted' RETURNING metered",
                &[&id, &account, &device, &node, &generation, &route.fence],
            )
            .map_err(|e| redact_error(e.into()))?;
        let Some(row) = changed else {
            return Ok(false);
        };
        if row.get::<_, bool>(0) {
            settle_quota(&mut tx, &account, &id, false)?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }
}

// Same entitlement and accounting invariants as the standalone usage store.
// The period update is serialized per account/period across all nodes.
fn reserve_quota(
    tx: &mut impl GenericClient,
    account: &str,
    id: &str,
    period: crate::usage::Period,
) -> Result<bool> {
    ensure!(period.start < period.end, "invalid quota period");
    tx.query_one(
        "SELECT account_id FROM aic_relay.tenant_owners WHERE account_id=$1 FOR SHARE",
        &[&account],
    )
    .map_err(|e| redact_error(e.into()))?;
    let now = chrono::Utc::now().timestamp();
    let row=tx.query_one("SELECT CASE WHEN c.active=0 THEN COALESCE(l.monthly_limit,10000) WHEN m.plan='pro' AND m.expires_at>$3 THEN 0 WHEN m.revision IS NOT NULL THEN c.free_monthly_limit ELSE COALESCE(l.monthly_limit,c.free_monthly_limit) END, CASE WHEN c.active=1 THEN COALESCE(b.bonus_calls,0) ELSE 0 END FROM aic_relay.membership_config c LEFT JOIN aic_relay.account_membership m ON m.account_id=$1 LEFT JOIN aic_relay.account_usage_limits l ON l.account_id=$1 LEFT JOIN aic_relay.account_usage_bonuses b ON b.account_id=$1 AND b.period_start=$2 WHERE c.id=1", &[&account,&period.start,&now]).map_err(|e|redact_error(e.into()))?;
    let base: i64 = row.get(0);
    let bonus: i64 = row.get(1);
    ensure!(base >= 0 && bonus >= 0, "invalid monthly allowance");
    let max = if base == 0 {
        i64::MAX
    } else {
        base.checked_add(bonus).context("allowance overflow")?
    };
    tx.execute(
        "INSERT INTO aic_relay.account_usage_periods(account_id,period_start,period_end,used,reserved)
        VALUES($1,$2,$3,0,0) ON CONFLICT(account_id,period_start) DO NOTHING",
        &[&account, &period.start, &period.end],
    ).map_err(|e| redact_error(e.into()))?;
    let changed = tx
        .execute(
            "UPDATE aic_relay.account_usage_periods SET reserved=reserved+1 WHERE account_id=$1
        AND period_start=$2 AND period_end=$3 AND used<$4 AND reserved<$4-used",
            &[&account, &period.start, &period.end, &max],
        )
        .map_err(|e| redact_error(e.into()))?;
    if changed != 1 {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO aic_relay.account_usage_reservations(id,account_id,period_start) VALUES($1,$2,$3)",
        &[&id, &account, &period.start],
    ).map_err(|e| redact_error(e.into()))?;
    Ok(true)
}

fn settle_quota(
    tx: &mut impl GenericClient,
    account: &str,
    id: &str,
    consumed: bool,
) -> Result<()> {
    let row = tx.query_opt(
        "DELETE FROM aic_relay.account_usage_reservations WHERE account_id=$1 AND id=$2 RETURNING period_start",
        &[&account, &id],
    ).map_err(|e| redact_error(e.into()))?;
    let start: i64 = row.context("dispatch quota reservation missing")?.get(0);
    let consumed = if consumed { 1i64 } else { 0i64 };
    ensure!(
        tx.execute(
            "UPDATE aic_relay.account_usage_periods SET reserved=reserved-1,used=used+$3
        WHERE account_id=$1 AND period_start=$2 AND reserved>0",
            &[&account, &start, &consumed],
        )
        .map_err(|e| redact_error(e.into()))?
            == 1,
        "dispatch quota period missing"
    );
    Ok(())
}

fn current_route(
    client: &mut impl GenericClient,
    node: &str,
    account: &str,
    device: &str,
    generation: &str,
    fence: i64,
) -> Result<bool> {
    Ok(client
        .query_opt(
            "SELECT device_id FROM aic_cluster.device_routes
         WHERE device_id=$1 AND account_id=$2 AND node_id=$3 AND generation=$4
            AND fence=$5 AND ready AND expires_at>clock_timestamp() FOR UPDATE",
            &[&device, &account, &node, &generation, &fence],
        )
        .map_err(|e| redact_error(e.into()))?
        .is_some())
}

#[cfg(test)]
pub(super) fn exercise(
    config: &PostgresConfig,
    owner: AccountId,
    other: AccountId,
    device: Uuid,
) -> Result<()> {
    let mut a = Registry::connect(config)?;
    let mut b = Registry::connect(config)?;
    assert!(a.activate()?);
    assert!(b.activate()?);
    // This fixture receives its own fresh device.
    let route = a.claim(owner, device, Uuid::new_v4())?.unwrap();
    let id = Uuid::new_v4();
    let period = Some(crate::usage::Period {
        start: 3000,
        end: 4000,
    });
    assert_eq!(
        b.admit_dispatch(owner, device, route, id, period)?,
        Admission::Unavailable
    );
    assert_eq!(
        a.admit_dispatch(other, device, route, id, period)?,
        Admission::Unavailable
    );
    assert_eq!(
        a.admit_dispatch(owner, device, route, id, period)?,
        Admission::Admitted
    );
    assert_eq!(
        a.admit_dispatch(owner, device, route, id, period)?,
        Admission::Duplicate
    );
    assert!(!b.mark_dispatch_uncertain(owner, device, route, id)?);
    assert!(!b.settle_dispatch(owner, device, route, id, true)?);
    assert!(!a.settle_dispatch(other, device, route, id, true)?);
    assert!(a.settle_dispatch(owner, device, route, id, true)?);
    assert!(!a.settle_dispatch(owner, device, route, id, true)?);
    let interrupted = Uuid::new_v4();
    assert_eq!(
        a.admit_dispatch(owner, device, route, interrupted, period)?,
        Admission::Admitted
    );
    assert!(a.begin_drain()?);
    assert!(a.release(owner, device, route)?);
    assert!(!a.finish_drain()?);
    a.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&a.node().to_string()],
    )?;
    assert!(b.mark_dispatch_uncertain(owner, device, route, interrupted)?);
    assert!(!b.mark_dispatch_uncertain(owner, device, route, interrupted)?);
    let next = b.claim(owner, device, Uuid::new_v4())?.unwrap();
    assert!(next.fence > route.fence);
    assert_eq!(
        b.admit_dispatch(owner, device, next, interrupted, period)?,
        Admission::Duplicate
    );
    assert!(!a.settle_dispatch(owner, device, route, interrupted, true)?);
    assert!(b.release(owner, device, next)?);
    let counters = b.client.query_one(
        "SELECT used,reserved FROM aic_relay.account_usage_periods WHERE account_id=$1 AND period_start=3000",
        &[&owner.db()],
    )?;
    assert_eq!(
        (counters.get::<_, i64>(0), counters.get::<_, i64>(1)),
        (1, 0)
    );
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_quota_race(
    config: &PostgresConfig,
    account: AccountId,
    devices: [Uuid; 2],
) -> Result<()> {
    let mut admin = Registry::connect(config)?;
    admin.client.execute(
        "INSERT INTO aic_relay.account_usage_limits(account_id,monthly_limit) VALUES($1,1)",
        &[&account.db()],
    )?;
    let period = Some(crate::usage::Period {
        start: 5000,
        end: 6000,
    });
    let barrier = std::sync::Barrier::new(2);
    let outcomes = std::thread::scope(|scope| {
        let jobs = devices.map(|device| {
            let barrier = &barrier;
            scope.spawn(move || -> Result<Admission> {
                let prepared = (|| -> Result<(Registry, Route)> {
                    let mut registry = Registry::connect(config)?;
                    ensure!(registry.activate()?, "fixture node not ready");
                    let route = registry
                        .claim(account, device, Uuid::new_v4())?
                        .context("fixture device unavailable")?;
                    Ok((registry, route))
                })();
                barrier.wait();
                let (mut registry, route) = prepared?;
                let id = Uuid::new_v4();
                let admission = registry.admit_dispatch(account, device, route, id, period)?;
                if admission == Admission::Admitted {
                    assert!(registry.settle_dispatch(account, device, route, id, true)?);
                }
                assert!(registry.release(account, device, route)?);
                Ok(admission)
            })
        });
        jobs.map(|job| job.join().unwrap())
    });
    let [a, b] = outcomes;
    let (a, b) = (a?, b?);
    assert!(
        (a == Admission::Admitted && b == Admission::QuotaExhausted)
            || (b == Admission::Admitted && a == Admission::QuotaExhausted)
    );
    let counters = admin.client.query_one(
        "SELECT used,reserved FROM aic_relay.account_usage_periods WHERE account_id=$1 AND period_start=5000",
        &[&account.db()],
    )?;
    assert_eq!(
        (counters.get::<_, i64>(0), counters.get::<_, i64>(1)),
        (1, 0)
    );
    Ok(())
}
