//! Cluster-aware versions of the actual retained call and usage transaction.
//! This deliberately reuses the existing Db call metadata and usage code;
//! there is never a second reservation between deduplication and dispatch.
//! The receiver must first authenticate the original MCP access token,
//! verify the full grant/registered client and validate the local connection.
use super::*;
use crate::{oauth_issuer::TransferGrant, storage::ClusterRoute, usage::Period};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClusterAdmission {
    Admitted,
    Duplicate,
    Unavailable,
    QuotaExhausted,
}

impl Db {
    /// A new request may start only under the exact live node/fence, device,
    /// and authorized family. Keep token digests and tool payload out of the
    /// coordination table. Any SQL error is a refusal, not a replay signal.
    pub(crate) fn tenant_insert_cluster_call(
        &self,
        grant: &TransferGrant,
        call: &RecordedCall,
        route: ClusterRoute,
        period: Option<Period>,
    ) -> Result<ClusterAdmission> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        ensure!(
            call.ephemeral_result
                && call.result.is_none()
                && call.origin.as_ref() == Some(&CallOrigin::from_grant(grant)),
            "cluster call must use exact authorized metadata"
        );
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !family_live(&tx, grant)? || !route_live(&tx, grant.account, call.device, route, true)? {
            return Ok(ClusterAdmission::Unavailable);
        }
        let inserted = tx.execute(
            "INSERT INTO aic_cluster.dispatches(id,account_id,device_id,node_id,generation,fence,phase,metered)
             VALUES(?1,?2,?3,?4,?5,?6,'admitted',?7) ON CONFLICT(id) DO NOTHING",
            params![
                call.id.to_string(),
                grant.account.db(),
                call.device.to_string(),
                route.node.to_string(),
                route.generation.to_string(),
                route.fence,
                period.is_some()
            ],
        )?;
        if inserted != 1 {
            return Ok(ClusterAdmission::Duplicate);
        }
        if let Some(period) = period
            && !crate::usage::reserve(&tx, grant.account, period, call.id)?
        {
            return Ok(ClusterAdmission::QuotaExhausted);
        }
        if !Self::insert_call_sql(&tx, grant.account, call)? {
            return Ok(ClusterAdmission::Duplicate);
        }
        tx.commit()?;
        Ok(ClusterAdmission::Admitted)
    }

    /// Persist a state transition only for the exact owner and live grant.
    /// A terminal result settles quota and retires the dispatch atomically.
    /// Revoked/expired owners must use the separate interruption/recovery
    /// path before their work can be retired, never settle a stale result.
    pub(crate) fn tenant_save_cluster_call(
        &self,
        grant: &TransferGrant,
        call: &RecordedCall,
        route: ClusterRoute,
        consumed: Option<bool>,
    ) -> Result<bool> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        ensure!(
            call.ephemeral_result
                && call.result.is_none()
                && call.origin.as_ref() == Some(&CallOrigin::from_grant(grant)),
            "cluster call must use exact authorized metadata"
        );
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !family_live(&tx, grant)? || !route_live(&tx, grant.account, call.device, route, false)?
        {
            return Ok(false);
        }
        let meter = tx
            .query_row(
                "SELECT metered FROM aic_cluster.dispatches
             WHERE id=?1 AND account_id=?2 AND device_id=?3 AND node_id=?4
               AND generation=?5 AND fence=?6 AND phase='admitted' FOR UPDATE",
                params![
                    call.id.to_string(),
                    grant.account.db(),
                    call.device.to_string(),
                    route.node.to_string(),
                    route.generation.to_string(),
                    route.fence
                ],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        let Some(metered) = meter else {
            return Ok(false);
        };
        ensure!(
            consumed.is_some() == (call.terminal() && metered),
            "invalid cluster quota transition"
        );
        Self::save_call_sql(&tx, grant.account, call)?;
        if call.terminal() {
            if let Some(consumed) = consumed {
                crate::usage::settle(&tx, grant.account, call.id, consumed)?;
            }
            let phase = if call.outcome_uncertain {
                "uncertain"
            } else {
                "settled"
            };
            ensure!(
                tx.execute(
                    "UPDATE aic_cluster.dispatches SET phase=?2,settled_at=clock_timestamp()
                     WHERE id=?1 AND phase='admitted'",
                    params![call.id.to_string(), phase],
                )? == 1,
                "cluster dispatch state changed"
            );
        }
        tx.commit()?;
        Ok(true)
    }

    /// Retire only the exact locally stopped or uncertain operation. This
    /// path cannot persist a successful result or consume quota after a
    /// revocation. An expired node must leave reconciliation to recovery.
    pub(crate) fn tenant_interrupt_cluster_call(
        &self,
        grant: &TransferGrant,
        call: &RecordedCall,
        route: ClusterRoute,
    ) -> Result<bool> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        ensure!(
            call.status == "interrupted"
                && call.ephemeral_result
                && call.result.is_none()
                && call.origin.as_ref() == Some(&CallOrigin::from_grant(grant)),
            "cluster interruption must contain exact metadata"
        );
        let tx = self.conn.unchecked_immediate_transaction()?;
        if tx
            .query_row(
                "SELECT id FROM aic_cluster.nodes WHERE id=?1 AND phase IN ('ready','draining')
             AND expires_at>clock_timestamp() FOR UPDATE",
                [route.node.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .is_none()
        {
            return Ok(false);
        }
        let meter = tx.query_row(
            "SELECT metered FROM aic_cluster.dispatches WHERE id=?1 AND account_id=?2 AND device_id=?3
             AND node_id=?4 AND generation=?5 AND fence=?6 AND phase='admitted' FOR UPDATE",
            params![call.id.to_string(),grant.account.db(),call.device.to_string(),route.node.to_string(),
                route.generation.to_string(),route.fence],
            |row| row.get::<_,bool>(0),
        ).optional()?;
        let Some(metered) = meter else {
            return Ok(false);
        };
        Self::save_call_sql(&tx, grant.account, call)?;
        if metered {
            crate::usage::settle(&tx, grant.account, call.id, false)?;
        }
        ensure!(
            tx.execute(
                "UPDATE aic_cluster.dispatches SET phase='uncertain',settled_at=clock_timestamp()
             WHERE id=?1 AND phase='admitted'",
                [call.id.to_string()],
            )? == 1,
            "cluster interruption changed"
        );
        tx.commit()?;
        Ok(true)
    }

    /// Reconcile one exact orphaned call, never all active work at startup.
    /// The old node must have irrevocably lost its DB lease; no replay occurs.
    pub(crate) fn tenant_recover_cluster_call(
        &self,
        account: AccountId,
        device: Uuid,
        id: Uuid,
        route: ClusterRoute,
    ) -> Result<bool> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        let tx = self.conn.unchecked_immediate_transaction()?;
        if tx.query_row(
            "SELECT id FROM aic_cluster.nodes WHERE id=?1 AND phase IN ('starting','ready','draining')
             AND expires_at>clock_timestamp() FOR UPDATE",
            [route.node.to_string()],
            |row| row.get::<_, String>(0),
        ).optional()?.is_some() {
            return Ok(false);
        }
        let meter = tx
            .query_row(
                "SELECT metered FROM aic_cluster.dispatches WHERE id=?1 AND account_id=?2
               AND device_id=?3 AND node_id=?4 AND generation=?5 AND fence=?6
               AND phase='admitted' FOR UPDATE",
                params![
                    id.to_string(),
                    account.db(),
                    device.to_string(),
                    route.node.to_string(),
                    route.generation.to_string(),
                    route.fence
                ],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        let Some(metered) = meter else {
            return Ok(false);
        };
        let mut call = tx.query_row(
            "SELECT record_json,id,device_id,created,status FROM remote_calls
             WHERE id=?1 AND account_id=?2 AND device_id=?3",
            params![id.to_string(), account.db(), device.to_string()],
            Self::read_call,
        )?;
        ensure!(
            call.ephemeral_result && !call.terminal(),
            "invalid orphan call metadata"
        );
        call.interrupt();
        Self::save_call_sql(&tx, account, &call)?;
        if metered {
            crate::usage::settle(&tx, account, id, false)?;
        }
        ensure!(
            tx.execute(
                "UPDATE aic_cluster.dispatches SET phase='uncertain',settled_at=clock_timestamp()
             WHERE id=?1 AND phase='admitted'",
                [id.to_string()],
            )? == 1,
            "orphan dispatch changed"
        );
        tx.commit()?;
        Ok(true)
    }
}

// The caller verified the grant's issuer, client and redirect with existing
// OAuth logic. A database row lock linearizes the final live-family test
// with a concurrent DELETE/revocation on another process. No bearer
// credential is copied or written during this check.
fn family_live(conn: &Connection, grant: &TransferGrant) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT t.family FROM aic_auth.auth_tokens t JOIN aic_auth.tenant_oauth_subjects s
          ON s.subject=t.oauth_subject AND s.account_id=t.account_id
         WHERE t.account_id=?1 AND t.client_id=?2 AND t.family=?3
           AND t.kind IN(0,1) AND t.expires>floor(extract(epoch from clock_timestamp()))
         ORDER BY t.kind LIMIT 1 FOR SHARE OF t",
            params![
                grant.account.db(),
                grant.client_id.as_str(),
                grant.family.to_string()
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .is_some())
}

fn route_live(
    conn: &Connection,
    account: AccountId,
    device: Uuid,
    route: ClusterRoute,
    new_work: bool,
) -> Result<bool> {
    let node = route.node.to_string();
    let device = device.to_string();
    let account = account.db();
    let phase = conn.query_row(
        "SELECT phase FROM aic_cluster.nodes WHERE id=?1 AND expires_at>clock_timestamp() FOR UPDATE",
        [node.as_str()],
        |row| row.get::<_, String>(0),
    ).optional()?;
    if phase.as_deref() != Some("ready") && (new_work || phase.as_deref() != Some("draining")) {
        return Ok(false);
    }
    if conn
        .query_row(
            "SELECT id FROM devices WHERE id=?1 AND account_id=?2 AND revoked=0 FOR UPDATE",
            [device.as_str(), account.as_str()],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .is_none()
    {
        return Ok(false);
    }
    Ok(conn.query_row(
        "SELECT device_id FROM aic_cluster.device_routes WHERE device_id=?1 AND account_id=?2
          AND node_id=?3 AND generation=?4 AND fence=?5 AND expires_at>clock_timestamp() FOR UPDATE",
        params![device, account, node, route.generation.to_string(), route.fence],
        |row| row.get::<_, String>(0),
    ).optional()?.is_some())
}
