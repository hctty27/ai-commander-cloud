//! Internal routing of pending, process-owned flows during planned drain.
//! Route records are not authorization: the destination must still validate
//! the original OAuth state, consent/session binding, code/PKCE, pair or
//! transfer credentials before taking an action. No raw flow secret is stored.
use super::*;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum FlowKind {
    OidcState,
    Consent,
    AuthorizationCode,
    Pairing,
    Review,
    McpSession,
    Transfer,
}

impl FlowKind {
    fn db(self) -> &'static str {
        match self {
            Self::OidcState => "oidc_state",
            Self::Consent => "consent",
            Self::AuthorizationCode => "authorization_code",
            Self::Pairing => "pairing",
            Self::Review => "review",
            Self::McpSession => "mcp_session",
            Self::Transfer => "transfer",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FlowKey {
    pub(crate) kind: FlowKind,
    pub(crate) hash: [u8; 32],
}

impl Registry {
    // Register before revealing the local flow's new identifier to a client.
    // A draining node cannot start an unrelated new flow.
    pub(crate) fn register_flow(
        &mut self,
        key: FlowKey,
        account: Option<AccountId>,
        ttl: Duration,
    ) -> Result<bool> {
        let node = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, true)? {
            return Ok(false);
        }
        let inserted = insert_flow(&mut tx, &node, key, account, ttl)?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(inserted)
    }

    // A flow already on a draining node can proceed (for example, a consent
    // produces an authorization code). The new route must inherit the exact
    // local owner and cannot be minted from an expired/retired/foreign parent.
    // This only reserves routing metadata; the actual issuer owns all proofs.
    pub(crate) fn continue_flow(
        &mut self,
        parent: FlowKey,
        child: FlowKey,
        account: Option<AccountId>,
        ttl: Duration,
    ) -> Result<bool> {
        let node = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, false)? {
            return Ok(false);
        }
        let account_db = account.map(AccountId::db);
        let exists = tx
            .query_opt(
                "SELECT node_id FROM aic_cluster.transient_routes
            WHERE kind=$1 AND route_hash=$2 AND node_id=$3 AND NOT retired
                AND expires_at>clock_timestamp()
                AND (account_id IS NULL OR account_id IS NOT DISTINCT FROM $4::text)
            FOR UPDATE",
                &[
                    &parent.kind.db(),
                    &parent.hash.as_slice(),
                    &node,
                    &account_db,
                ],
            )
            .map_err(|e| redact_error(e.into()))?
            .is_some();
        if !exists {
            return Ok(false);
        }
        let inserted = insert_flow(&mut tx, &node, child, account, ttl)?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(inserted)
    }

    // Only returns the internal destination node. Do NOT use this lookup
    // to infer an account, a grant, or permission to complete the flow.
    pub(crate) fn flow_owner(&mut self, key: FlowKey) -> Result<Option<Uuid>> {
        let row = self.client.query_opt(
            "SELECT f.node_id FROM aic_cluster.transient_routes f JOIN aic_cluster.nodes n ON n.id=f.node_id
            WHERE f.kind=$1 AND f.route_hash=$2 AND NOT f.retired AND f.expires_at>clock_timestamp()
                AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')",
            &[&key.kind.db(), &key.hash.as_slice()],
        ).map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let raw: String = row.get(0);
            Uuid::parse_str(&raw).map_err(Into::into)
        })
        .transpose()
    }

    // Leave a tombstone until the original expiry so even a malfunctioning
    // duplicate issuer cannot register that identifier again.
    pub(crate) fn retire_flow(&mut self, key: FlowKey) -> Result<bool> {
        let changed = self.client.execute(
            "UPDATE aic_cluster.transient_routes SET retired=TRUE WHERE kind=$1 AND route_hash=$2
                AND node_id=$3 AND NOT retired AND expires_at>clock_timestamp()",
            &[&key.kind.db(), &key.hash.as_slice(), &self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // The orchestrator must ALSO prove that the local execution/stream guards
    // are empty before stopping. This query only describes registered flows.
    pub(crate) fn active_flow_count(&mut self) -> Result<i64> {
        let row = self
            .client
            .query_one(
                "SELECT COUNT(*) FROM aic_cluster.transient_routes
            WHERE node_id=$1 AND NOT retired AND expires_at>clock_timestamp()",
                &[&self.node.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        Ok(row.get(0))
    }

    // Bounded maintenance; only already-expired routing metadata is removed.
    pub(crate) fn prune_flows(&mut self) -> Result<u64> {
        self.client
            .execute(
                "DELETE FROM aic_cluster.transient_routes WHERE (kind,route_hash) IN (
                SELECT kind,route_hash FROM aic_cluster.transient_routes
                WHERE expires_at<=clock_timestamp() ORDER BY expires_at,kind,route_hash LIMIT 256
            )",
                &[],
            )
            .map_err(|e| redact_error(e.into()))
    }
}

fn insert_flow(
    client: &mut impl GenericClient,
    node: &str,
    key: FlowKey,
    account: Option<AccountId>,
    ttl: Duration,
) -> Result<bool> {
    let seconds = i64::try_from(ttl.as_secs())?;
    ensure!(seconds > 0, "invalid transient route expiry");
    let account_db = account.map(AccountId::db);
    let changed = client.execute(
        "INSERT INTO aic_cluster.transient_routes(kind,route_hash,node_id,account_id,expires_at)
            VALUES($1,$2,$3,$4,clock_timestamp()+($5::bigint * INTERVAL '1 second'))
            ON CONFLICT(kind,route_hash) DO NOTHING",
        &[&key.kind.db(), &key.hash.as_slice(), &node, &account_db, &seconds],
    ).map_err(|e| redact_error(e.into()))?;
    Ok(changed == 1)
}

#[cfg(test)]
pub(super) fn exercise_flows(
    cfg: &PostgresConfig,
    owner: AccountId,
    other: AccountId,
) -> Result<()> {
    let mut a = Registry::connect(cfg)?;
    let mut b = Registry::connect(cfg)?;
    assert!(a.activate()?);
    assert!(b.activate()?);
    let ttl = Duration::from_secs(300);
    let consent = FlowKey {
        kind: FlowKind::Consent,
        hash: crate::wire::digest("synthetic consent"),
    };
    let code = FlowKey {
        kind: FlowKind::AuthorizationCode,
        hash: crate::wire::digest("synthetic code"),
    };
    let unrelated = FlowKey {
        kind: FlowKind::Pairing,
        hash: crate::wire::digest("synthetic pairing"),
    };
    assert!(a.register_flow(consent, Some(owner), ttl)?);
    assert_eq!(b.flow_owner(consent)?, Some(a.node()));
    assert!(!b.register_flow(consent, Some(other), ttl)?);
    assert!(!b.continue_flow(consent, code, Some(owner), ttl)?);
    assert!(!b.retire_flow(consent)?);
    assert!(a.begin_drain()?);
    assert!(!a.finish_drain()?);
    assert!(!a.register_flow(unrelated, Some(owner), ttl)?);
    assert!(!a.continue_flow(consent, code, Some(other), ttl)?);
    assert!(a.continue_flow(consent, code, Some(owner), ttl)?);
    assert_eq!(a.active_flow_count()?, 2);
    assert_eq!(b.flow_owner(code)?, Some(a.node()));
    assert!(a.retire_flow(consent)?);
    assert!(!a.continue_flow(consent, unrelated, Some(owner), ttl)?);
    assert!(!b.register_flow(consent, Some(owner), ttl)?);
    assert_eq!(b.flow_owner(consent)?, None);
    assert_eq!(a.active_flow_count()?, 1);
    a.client.execute("UPDATE aic_cluster.transient_routes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE kind=$1 AND route_hash=$2", &[&code.kind.db(), &code.hash.as_slice()])?;
    assert_eq!(a.active_flow_count()?, 0);
    assert!(a.finish_drain()?);
    assert!(!a.heartbeat()?);
    assert_eq!(b.flow_owner(code)?, None);
    assert!(b.prune_flows()? >= 1);
    Ok(())
}
