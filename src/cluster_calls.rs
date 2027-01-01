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

// This mode is selected only by the authenticated local relay under its
// exact connection guard. It is never a tool argument or Agent-supplied grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ClusterCallAdmissionMode {
    ReadyOnly,
    ExistingHandle,
    NegotiatedStandbyConnection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardObservation {
    Recorded,
    FencedAbsent,
    UnprovenAbsent,
    Denied,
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
        drain_continuation: bool,
    ) -> Result<ClusterAdmission> {
        self.tenant_insert_cluster_call_mode(
            grant,
            call,
            route,
            period,
            if drain_continuation {
                ClusterCallAdmissionMode::ExistingHandle
            } else {
                ClusterCallAdmissionMode::ReadyOnly
            },
        )
    }

    pub(crate) fn tenant_insert_cluster_call_mode(
        &self,
        grant: &TransferGrant,
        call: &RecordedCall,
        route: ClusterRoute,
        period: Option<Period>,
        mode: ClusterCallAdmissionMode,
    ) -> Result<ClusterAdmission> {
        // SQLSTATE 40001 confirms the entire serializable transaction was
        // rolled back. Retry only the metadata admission, before enqueueing
        // any native work. Each attempt checks the exact grant and route,
        // deduplication and quota afresh. Ambiguous commit or any other
        // error retains the existing fail-closed behavior.
        for attempt in 0..5 {
            match self.tenant_insert_cluster_call_once(grant, call, route, period, mode) {
                Err(error)
                    if attempt < 4
                        && error.to_string() == "PostgreSQL operation failed (40001)" =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5 << attempt));
                }
                result => return result,
            }
        }
        unreachable!("bounded serializable retry always returns")
    }

    fn tenant_insert_cluster_call_once(
        &self,
        grant: &TransferGrant,
        call: &RecordedCall,
        route: ClusterRoute,
        period: Option<Period>,
        mode: ClusterCallAdmissionMode,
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
        if mode == ClusterCallAdmissionMode::ExistingHandle
            && !matches!(
                call.tool.as_str(),
                "read_process_output"
                    | "interact_with_process"
                    | "force_terminate"
                    | "get_more_search_results"
                    | "stop_search"
                    | "read_file"
                    | "list_directory"
                    | "list_sessions"
                    | "list_searches"
            )
        {
            return Ok(ClusterAdmission::Unavailable);
        }
        if !family_live(&tx, grant)?
            || !route_live(
                &tx,
                grant.account,
                call.device,
                route,
                mode == ClusterCallAdmissionMode::ReadyOnly,
            )?
        {
            return Ok(ClusterAdmission::Unavailable);
        }
        if mode == ClusterCallAdmissionMode::NegotiatedStandbyConnection {
            // A draining route must be the exact captured source generation
            // of the planned drain; no arbitrary new offline/revoked route.
            let eligible=tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM aic_cluster.nodes n WHERE n.id=?1 AND n.phase='ready')
                 OR EXISTS(SELECT 1 FROM aic_cluster.drain_devices p WHERE p.source_node=?1 AND p.account_id=?2 AND p.device_id=?3 AND p.generation=?4 AND p.fence=?5)",
                params![route.node.to_string(),grant.account.db(),call.device.to_string(),route.generation.to_string(),route.fence],
                |row|row.get::<_,bool>(0),
            )?;
            if !eligible {
                return Ok(ClusterAdmission::Unavailable);
            }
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

    /// The same locks/order as native personal admission. A changed fence
    /// cannot admit the old in-flight packet after this transaction. There
    /// may still be no record while an exact live route is deciding; absence
    /// alone is therefore never proof of no execution. Existing installations
    /// already have these dispatch/record tables; no wire or schema change.
    pub(crate) fn tenant_observe_forward_call(
        &self,
        grant: &TransferGrant,
        id: Uuid,
        device: Uuid,
        route: ClusterRoute,
        binding: Option<&BindingStamp>,
        tool: &str,
        bearer_digest: &[u8; 32],
    ) -> Result<ForwardObservation> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !tx
            .query_row(
                "SELECT t.family FROM aic_auth.auth_tokens t JOIN aic_auth.tenant_oauth_subjects s
               ON s.subject=t.oauth_subject AND s.account_id=t.account_id
             WHERE t.hash=?1 AND t.kind=0 AND t.account_id=?2 AND t.client_id=?3 AND t.family=?4
               AND t.expires>floor(extract(epoch from clock_timestamp())) FOR SHARE OF t",
                params![
                    bearer_digest.as_slice(),
                    grant.account.db(),
                    grant.client_id.as_str(),
                    grant.family.to_string()
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some()
        {
            return Ok(ForwardObservation::Denied);
        }
        // A draining node can admit an existing process/connection
        // continuation. Do not classify it as fenced just by its phase.
        let route_current = route_live(&tx, grant.account, device, route, false)?;
        let dispatch = tx.query_row(
            "SELECT account_id,device_id,node_id,generation,fence FROM aic_cluster.dispatches WHERE id=?1 FOR SHARE",
            [id.to_string()],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, i64>(4)?)),
        ).optional()?;
        let Some((account, actual_device, node, generation, fence)) = dispatch else {
            return Ok(if route_current {
                ForwardObservation::UnprovenAbsent
            } else {
                ForwardObservation::FencedAbsent
            });
        };
        if account != grant.account.db()
            || actual_device != device.to_string()
            || node != route.node.to_string()
            || generation != route.generation.to_string()
            || fence != route.fence
        {
            return Ok(ForwardObservation::Denied);
        }
        let record = tx
            .query_row(
                "SELECT c.record_json,c.id,c.device_id,c.created,c.status FROM remote_calls c
             JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
             WHERE c.account_id=?1 AND c.id=?2 AND d.revoked=0",
                params![grant.account.db(), id.to_string()],
                Self::read_call,
            )
            .optional()?;
        Ok(
            if record.as_ref().is_some_and(|r| {
                r.device == device
                    && r.ephemeral_result
                    && r.tool == tool
                    && r.origin.as_ref() == Some(&CallOrigin::from_grant(grant))
                    && r.binding_stamp.as_ref() == binding
            }) {
                ForwardObservation::Recorded
            } else {
                ForwardObservation::Denied
            },
        )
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
        // PostgreSQL explicitly reports SQLSTATE 40001 only when the
        // serializable transaction was aborted. Retry the *metadata*
        // transaction, never the original remote operation. All grant,
        // device, generation, fence and quota checks run again; connection
        // loss, ambiguous commit and other errors still fail closed.
        for attempt in 0..5 {
            match self.tenant_save_cluster_call_once(grant, call, route, consumed) {
                Err(error)
                    if attempt < 4
                        && error.to_string() == "PostgreSQL operation failed (40001)" =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5 << attempt));
                }
                result => return result,
            }
        }
        unreachable!("bounded serializable retry always returns")
    }

    fn tenant_save_cluster_call_once(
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

    /// Only cluster-owned work may remain active while a cluster starts.
    /// Legacy standalone metadata requires the existing standalone recovery
    /// before switching deployment modes; do not globally clear reservations.
    pub(crate) fn tenant_require_cluster_recovery_ready(&self) -> Result<()> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        let unowned = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM remote_calls c
             WHERE c.status NOT IN ('completed','failed','interrupted')
             AND NOT EXISTS (SELECT 1 FROM aic_cluster.dispatches d WHERE d.id=c.id
                AND d.account_id=c.account_id AND d.device_id=c.device_id AND d.phase='admitted'))
             OR EXISTS(SELECT 1 FROM account_usage_reservations r
             WHERE NOT EXISTS (SELECT 1 FROM aic_cluster.dispatches d WHERE d.id=r.id
                 AND d.account_id=r.account_id AND d.phase='admitted' AND d.metered))",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        ensure!(
            !unowned,
            "recover legacy standalone operations before cluster startup"
        );
        Ok(())
    }

    pub(crate) fn tenant_cluster_orphans(
        &self,
    ) -> Result<Vec<(AccountId, Uuid, Uuid, ClusterRoute)>> {
        self.checked_tenant()?;
        ensure!(self.conn.is_postgres(), "cluster requires PostgreSQL");
        // Candidate discovery is only a hint. Each mutation rechecks the
        // exact node lease, account, device, generation and fence in its own
        // transaction. A live peer's call is never interrupted on startup.
        self.conn
            .prepare(
                "SELECT d.account_id,d.device_id,d.id,d.node_id,d.generation,d.fence
             FROM aic_cluster.dispatches d
             WHERE d.phase='admitted' AND NOT EXISTS (SELECT 1 FROM aic_cluster.nodes n
               WHERE n.id=d.node_id AND n.phase IN ('starting','ready','draining')
               AND n.expires_at>clock_timestamp()) ORDER BY d.id LIMIT ?1",
            )?
            .query_map([32i64], |row| {
                Ok((
                    AccountId::from_db(&row.get::<_, String>(0)?)?,
                    row.get::<_, String>(1)?.parse()?,
                    row.get::<_, String>(2)?.parse()?,
                    ClusterRoute {
                        node: row.get::<_, String>(3)?.parse()?,
                        generation: row.get::<_, String>(4)?.parse()?,
                        fence: row.get(5)?,
                    },
                ))
            })?
            .collect()
    }

    pub(crate) fn tenant_recover_cluster_orphans(&self) -> Result<usize> {
        let candidates = self.tenant_cluster_orphans()?;
        let mut recovered = 0;
        for (account, device, id, route) in candidates {
            if self.tenant_recover_cluster_call(account, device, id, route)? {
                recovered += 1;
            }
        }
        Ok(recovered)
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
          AND node_id=?3 AND generation=?4 AND fence=?5 AND ready AND expires_at>clock_timestamp() FOR UPDATE",
        params![device, account, node, route.generation.to_string(), route.fence],
        |row| row.get::<_, String>(0),
    ).optional()?.is_some())
}
