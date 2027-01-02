//! PostgreSQL cluster coordination foundation, not yet connected to dispatch.
//! Every process incarnation uses a new node ID. Device routes are fenced by
//! a monotonically increasing number plus the exact runtime generation. PostgreSQL
//! provides the shared clock; coordination does not depend on a node's wall clock.
//! The legacy auth/relay exclusive locks remain intact until all shared runtime
//! state and authorization operations have been converted.
use super::pg::{PostgresConfig, redact_error};
use crate::account_auth::AccountId;
use anyhow::{Result, ensure};
use postgres::{Client, GenericClient};
use uuid::Uuid;

#[path = "cluster_runtime.rs"]
pub(crate) mod runtime;

#[path = "cluster_broker.rs"]
mod broker;

#[path = "cluster_forward.rs"]
pub(crate) mod forward;

#[path = "cluster_actor.rs"]
mod actor;

#[path = "cluster_dispatch.rs"]
mod dispatch;

#[path = "cluster_controller.rs"]
mod controller;

#[path = "cluster_lifecycle.rs"]
pub(crate) mod lifecycle;

#[path = "cluster_http.rs"]
pub(crate) mod http;

#[path = "cluster_data.rs"]
pub(crate) mod data;

#[path = "cluster_transfer.rs"]
mod transfer;

#[path = "cluster_web_update.rs"]
pub(crate) mod web_update;

#[path = "cluster_device_control_wire.rs"]
pub(crate) mod device_control_wire;

#[path = "cluster_web_update_wire.rs"]
pub(crate) mod web_update_wire;

#[path = "cluster_retained_results.rs"]
pub(crate) mod retained_results;

#[path = "cluster_transient.rs"]
pub(crate) mod transient;

const MIGRATION_LOCK: i64 = 0x4149435f434c5354;
const LEASE_SECONDS: i64 = 30;
// A rolling-compatible change keeps this value. Incompatible wire/schema
// changes must advance it and cannot coexist with live earlier incarnations.
const CLUSTER_PROTOCOL_EPOCH: i32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub(crate) node: Uuid,
    pub(crate) generation: Uuid,
    pub(crate) fence: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DeviceRouteMetadata {
    pub(crate) route: Route,
    pub(crate) release_version: Option<String>,
}

pub(crate) struct Registry {
    client: Client,
    node: Uuid,
    fixture_peer_loopback: bool,
}

impl Registry {
    // Synchronous PostgreSQL clients are confined to an owning blocking thread.
    // Never call this constructor from an async Tokio worker.
    pub(crate) fn connect(config: &PostgresConfig) -> Result<Self> {
        let mut client = config.connect()?;
        client
            .batch_execute("SET statement_timeout='15s'; SET lock_timeout='5s'")
            .map_err(|e| redact_error(e.into()))?;
        let mut tx = client.transaction().map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        tx.batch_execute(include_str!("sql/cluster_registry.sql"))
            .map_err(|e| redact_error(e.into()))?;
        tx.batch_execute(include_str!("sql/cluster_shared_dispatch.sql"))
            .map_err(|e| redact_error(e.into()))?;
        tx.batch_execute(include_str!("sql/retained_result_handoff.sql"))
            .map_err(|e| redact_error(e.into()))?;
        tx.batch_execute(include_str!("sql/cluster_web_update.sql"))
            .map_err(|e| redact_error(e.into()))?;
        // Commit the compatibility check and node insertion under the same
        // migration lock so two concurrently starting epochs cannot race.
        ensure!(!tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM aic_cluster.nodes WHERE phase IN ('starting','ready','draining')
             AND expires_at>clock_timestamp() AND protocol_epoch<>$1)",
            &[&CLUSTER_PROTOCOL_EPOCH],
        ).map_err(|e| redact_error(e.into()))?.get::<_,bool>(0),
            "live cluster uses incompatible protocol epoch; drain or stop it before joining");
        let node = Uuid::new_v4();
        tx.execute(
            "INSERT INTO aic_cluster.nodes(id,phase,expires_at,protocol_epoch,shared_space_delete_v1,owner_managed_sharing_v1,retained_result_handoff_v1,web_update_v1,scoped_static_v1,scoped_dynamic_v1)
             VALUES($1,'starting',clock_timestamp()+($2::bigint * INTERVAL '1 second'),$3,TRUE,TRUE,TRUE,TRUE,TRUE,$4)",
            &[&node.to_string(), &LEASE_SECONDS, &CLUSTER_PROTOCOL_EPOCH, &crate::shared_scope_drafts::dynamic_fixture_enabled()],
        )
        .map_err(|e| redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(Self {
            client,
            node,
            fixture_peer_loopback: false,
        })
    }

    pub(crate) fn node(&self) -> Uuid {
        self.node
    }

    // Only advertise a node after its database, broker and runtime startup
    // checks succeed. Constructing a registry alone never marks it ready.
    pub(crate) fn activate(&mut self) -> Result<bool> {
        let changed = self.client.execute(
            "UPDATE aic_cluster.nodes SET phase='ready' WHERE id=$1 AND phase='starting' AND expires_at>clock_timestamp()",
            &[&self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // An expired incarnation cannot revive itself: restart with a new node ID,
    // reconcile its previous work, and reauthenticate device generations.
    pub(crate) fn heartbeat(&mut self) -> Result<bool> {
        let changed = self.client.execute(
            "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()+($2::bigint * INTERVAL '1 second') WHERE id=$1 AND phase IN ('starting','ready','draining') AND expires_at>clock_timestamp()",
            &[&self.node.to_string(), &LEASE_SECONDS],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn begin_drain(&mut self) -> Result<bool> {
        let changed = self.client.execute(
            "UPDATE aic_cluster.nodes SET phase='draining' WHERE id=$1 AND phase IN ('ready','draining') AND expires_at>clock_timestamp()",
            &[&self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // Both peers' rows are locked in a deterministic order. Two operators
    // cannot simultaneously drain the last two ready nodes.
    pub(crate) fn begin_drain_with_peer(&mut self, peer: Uuid) -> Result<bool> {
        if peer == self.node {
            return Ok(false);
        }
        let node = self.node.to_string();
        let peer = peer.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        let rows = tx.query(
            "SELECT id FROM aic_cluster.nodes WHERE id IN ($1,$2) AND expires_at>clock_timestamp() ORDER BY id FOR UPDATE",
            &[&node, &peer],
        ).map_err(|e| redact_error(e.into()))?;
        if rows.len() != 2 {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE aic_cluster.nodes SET phase='draining' WHERE id=$1 AND phase IN ('ready','draining')
               AND expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM aic_cluster.nodes WHERE id=$2 AND phase='ready' AND expires_at>clock_timestamp())",
            &[&node, &peer],
        ).map_err(|e| redact_error(e.into()))?;
        if changed == 1 {
            // The node row lock serializes with claim/publish. Snapshot only
            // currently online exact routes; an already expired or revoked
            // device was not online when this planned drain began.
            tx.execute(
                "INSERT INTO aic_cluster.drain_devices(source_node,account_id,device_id,generation,fence) SELECT r.node_id,r.account_id,r.device_id,r.generation,r.fence FROM aic_cluster.device_routes r JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id WHERE r.node_id=$1 AND r.ready AND r.expires_at>clock_timestamp() AND d.revoked=0 ON CONFLICT(source_node,device_id) DO NOTHING",
                &[&node],
            ).map_err(|e| redact_error(e.into()))?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn existing_ready_peers(&mut self) -> Result<Vec<Uuid>> {
        self.client
            .query(
                "SELECT id FROM aic_cluster.nodes WHERE id<>$1 AND phase='ready'
             AND expires_at>clock_timestamp() AND protocol_epoch=$2 ORDER BY id",
                &[&self.node.to_string(), &CLUSTER_PROTOCOL_EPOCH],
            )
            .map_err(|e| redact_error(e.into()))?
            .into_iter()
            .map(|row| {
                let id: String = row.get(0);
                Ok(Uuid::parse_str(&id)?)
            })
            .collect()
    }

    pub(crate) fn existing_ready_peer_endpoint(
        &mut self,
        peer: Uuid,
    ) -> Result<Option<std::net::SocketAddr>> {
        let row = self
            .client
            .query_opt(
                "SELECT http_endpoint FROM aic_cluster.nodes WHERE id=$1 AND phase='ready'
             AND expires_at>clock_timestamp() AND protocol_epoch=$2",
                &[&peer.to_string(), &CLUSTER_PROTOCOL_EPOCH],
            )
            .map_err(|e| redact_error(e.into()))?;
        let Some(raw) = row.and_then(|r| r.get::<_, Option<String>>(0)) else {
            return Ok(None);
        };
        let addr = raw.parse()?;
        ensure!(
            data::private_endpoint(addr, self.fixture_peer_loopback),
            "invalid ready cluster peer TLS endpoint"
        );
        Ok(Some(addr))
    }

    pub(crate) fn peer_ready(&mut self, peer: Uuid) -> Result<bool> {
        if peer == self.node {
            return Ok(false);
        }
        Ok(self.client.query_opt(
            "SELECT id FROM aic_cluster.nodes WHERE id=$1 AND phase='ready' AND expires_at>clock_timestamp()",
            &[&peer.to_string()],
        ).map_err(|e| redact_error(e.into()))?.is_some())
    }

    // Explicit abort of a planned drain after the orchestrator re-verifies
    // health and version compatibility. Expired/stopped nodes cannot rejoin.
    pub(crate) fn cancel_drain(&mut self) -> Result<bool> {
        let node = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        let changed = tx.execute(
            "UPDATE aic_cluster.nodes SET phase='ready' WHERE id=$1 AND phase='draining' AND expires_at>clock_timestamp()
             AND NOT EXISTS(SELECT 1 FROM aic_cluster.drain_devices p
                JOIN aic_cluster.device_routes r ON r.device_id=p.device_id AND r.account_id=p.account_id
                JOIN aic_relay.devices d ON d.id=p.device_id AND d.account_id=p.account_id
                WHERE p.source_node=$1 AND d.revoked=0 AND NOT r.ready AND (
                    (r.node_id=p.source_node AND r.generation=p.generation AND r.fence=p.fence
                     AND r.expires_at>clock_timestamp()-INTERVAL '8 seconds')
                    OR (r.node_id<>p.source_node AND r.fence>p.fence AND r.expires_at>clock_timestamp())))",
            &[&node],
        ).map_err(|e| redact_error(e.into()))?;
        if changed == 1 {
            tx.execute(
                "DELETE FROM aic_cluster.drain_devices WHERE source_node=$1",
                &[&node],
            )
            .map_err(|e| redact_error(e.into()))?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // This is the same routability predicate as lookup, scoped to this
    // incarnation. A claimed but unpublished WebSocket is not yet usable.
    pub(crate) fn routable_connections(&mut self) -> Result<i64> {
        let row = self
            .client
            .query_one(
                "SELECT count(*) FROM aic_cluster.device_routes r
             JOIN aic_cluster.nodes n ON n.id=r.node_id
             JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
             WHERE r.node_id=$1 AND d.revoked=0 AND r.ready
               AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp()
               AND n.phase IN ('ready','draining')",
                &[&self.node.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        Ok(row.get(0))
    }

    pub(crate) fn pending_handoffs(&mut self) -> Result<i64> {
        pending_handoffs(&mut self.client, &self.node.to_string())
    }

    // Final coordination gate; the caller must also atomically seal its
    // local execution/stream admission and verify that all local guards are
    // empty. Lock the node row against claims/renewals/flow continuation.
    pub(crate) fn finish_drain(&mut self) -> Result<bool> {
        let node = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if tx.query_opt(
            "SELECT id FROM aic_cluster.nodes WHERE id=$1 AND phase='draining' AND expires_at>clock_timestamp() FOR UPDATE",
            &[&node],
        ).map_err(|e| redact_error(e.into()))?.is_none() {
            return Ok(false);
        }
        let busy: bool = tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM aic_cluster.device_routes WHERE node_id=$1 AND expires_at>clock_timestamp())
                OR EXISTS(SELECT 1 FROM aic_cluster.transient_routes WHERE node_id=$1 AND NOT retired AND expires_at>clock_timestamp())
                OR EXISTS(SELECT 1 FROM aic_cluster.dispatches WHERE node_id=$1 AND phase='admitted')",
            &[&node],
        ).map_err(|e| redact_error(e.into()))?.get(0);
        if busy || pending_handoffs(&mut tx, &node)? != 0 {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE aic_cluster.nodes SET phase='stopped',expires_at=clock_timestamp() WHERE id=$1 AND phase='draining' AND expires_at>clock_timestamp()",
            &[&node],
        ).map_err(|e| redact_error(e.into()))?;
        if changed == 1 {
            tx.execute(
                "DELETE FROM aic_cluster.drain_devices WHERE source_node=$1",
                &[&node],
            )
            .map_err(|e| redact_error(e.into()))?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // A new device claim is admitted only on a live, ready node. Serialize
    // against node drain/expiry and device revocation via row locks. An
    // existing live lease is never replaced merely because another node asks.
    #[cfg(test)]
    pub(crate) fn claim(
        &mut self,
        account: AccountId,
        device: Uuid,
        generation: Uuid,
    ) -> Result<Option<Route>> {
        let route = self.claim_pending(account, device, generation)?;
        if let Some(route) = route {
            ensure!(
                self.publish(account, device, route)?,
                "fixture route publication refused"
            );
        }
        Ok(route)
    }

    pub(crate) fn claim_pending(
        &mut self,
        account: AccountId,
        device: Uuid,
        generation: Uuid,
    ) -> Result<Option<Route>> {
        self.claim_pending_from_standby(account, device, generation, None)
    }

    // Preflight is read-only: no route claim, generation change or execution
    // permission. The target must be distinct and both nodes still live.
    pub(crate) fn standby_eligible(
        &mut self,
        account: AccountId,
        device: Uuid,
        source_generation: Uuid,
    ) -> Result<bool> {
        let target = self.node.to_string();
        let row=self.client.query_one(
            "SELECT EXISTS(SELECT 1 FROM aic_cluster.drain_devices p
             JOIN aic_cluster.nodes n ON n.id=p.source_node
             JOIN aic_cluster.nodes t ON t.id=$4
             JOIN aic_relay.devices d ON d.id=p.device_id AND d.account_id=p.account_id
             JOIN aic_cluster.device_routes r ON r.device_id=p.device_id AND r.account_id=p.account_id
                 AND r.node_id=p.source_node AND r.generation=p.generation AND r.fence=p.fence
             WHERE p.account_id=$1 AND p.device_id=$2 AND p.generation=$3 AND p.source_node<>$4
               AND d.revoked=0 AND r.ready AND r.expires_at>clock_timestamp()
               AND n.phase='draining' AND n.expires_at>clock_timestamp()
               AND t.phase='ready' AND t.expires_at>clock_timestamp())",
            &[&account.db(),&device.to_string(),&source_generation.to_string(),&target],
        ).map_err(|e|redact_error(e.into()))?;
        Ok(row.get(0))
    }

    // Distinguish a known planned transition from an ordinary offline or
    // revoked device; bounded ingress waiting never dispatches/replays work.
    pub(crate) fn planned_transition(&mut self, account: AccountId, device: Uuid) -> Result<bool> {
        let row = self
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM aic_cluster.drain_devices p
             JOIN aic_cluster.nodes n ON n.id=p.source_node
             JOIN aic_relay.devices d ON d.id=p.device_id AND d.account_id=p.account_id
             WHERE p.account_id=$1 AND p.device_id=$2 AND d.revoked=0
               AND n.phase='draining' AND n.expires_at>clock_timestamp())",
                &[&account.db(), &device.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        Ok(row.get(0))
    }

    // Promotion remains fenced by the normal expiry-only route CAS. An old
    // generation is never overwritten while live. A cancelled/foreign or
    // superseded preflight may not claim even an otherwise vacant route.
    pub(crate) fn claim_pending_from_standby(
        &mut self,
        account: AccountId,
        device: Uuid,
        generation: Uuid,
        source: Option<Uuid>,
    ) -> Result<Option<Route>> {
        ensure!(
            !device.is_nil() && !generation.is_nil(),
            "invalid route identity"
        );
        let node = self.node.to_string();
        let account = account.db();
        let device = device.to_string();
        let generation_text = generation.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, true)? || !device_current(&mut tx, &account, &device)? {
            return Ok(None);
        }
        if let Some(source) = source {
            let eligible=tx.query_opt(
                "SELECT r.fence FROM aic_cluster.drain_devices p
                 JOIN aic_cluster.nodes n ON n.id=p.source_node
                 JOIN aic_cluster.device_routes r ON r.device_id=p.device_id AND r.account_id=p.account_id
                    AND r.node_id=p.source_node AND r.generation=p.generation AND r.fence=p.fence
                 WHERE p.account_id=$1 AND p.device_id=$2 AND p.generation=$3 AND p.source_node<>$4
                   AND n.phase='draining' AND n.expires_at>clock_timestamp()
                   AND r.expires_at<=clock_timestamp() FOR UPDATE OF r,n",
                &[&account,&device,&source.to_string(),&node],
            ).map_err(|e|redact_error(e.into()))?;
            if eligible.is_none() {
                return Ok(None);
            }
        }
        let row = tx.query_opt(
            "INSERT INTO aic_cluster.device_routes AS r(device_id,account_id,node_id,generation,fence,expires_at)
            VALUES($1,$2,$3,$4,1,clock_timestamp()+($5::bigint * INTERVAL '1 second'))
            ON CONFLICT(device_id) DO UPDATE SET node_id=EXCLUDED.node_id,generation=EXCLUDED.generation,
                fence=r.fence+1,expires_at=EXCLUDED.expires_at,ready=FALSE,
                release_seen_generation=NULL,release_seen_fence=NULL,release_version=NULL
            WHERE r.account_id=EXCLUDED.account_id AND r.expires_at<=clock_timestamp()
            RETURNING fence",
            &[&device, &account, &node, &generation_text, &LEASE_SECONDS],
        ).map_err(|e| redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(row.map(|row| Route {
            node: self.node,
            generation,
            fence: row.get(0),
        }))
    }

    // A claim is only a lease reservation. Publish it after the native
    // ReadyAck and exact local connection state have been installed.
    pub(crate) fn publish(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        self.publish_with_sharing(account, device, route, None, None)
    }

    pub(crate) fn publish_with_sharing(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        owner_managed_sharing: Option<bool>,
        release_version: Option<String>,
    ) -> Result<bool> {
        // A version is display metadata only. Never trust an arbitrary
        // string or let it affect route admission or update authorization.
        let release_version = release_version.filter(|v| crate::wire::valid_release_version(v));
        if route.node != self.node {
            return Ok(false);
        }
        let node = self.node.to_string();
        let account = account.db();
        let device = device.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, true)? || !device_current(&mut tx, &account, &device)? {
            return Ok(false);
        }
        let changed = tx
            .execute(
                "UPDATE aic_cluster.device_routes SET ready=TRUE,
                    sharing_seen_generation=$4,owner_managed_sharing=$6,
                    release_seen_generation=$4,release_seen_fence=$5,release_version=$7
             WHERE device_id=$1 AND account_id=$2 AND node_id=$3 AND generation=$4
               AND fence=$5 AND NOT ready AND expires_at>clock_timestamp()",
                &[
                    &device,
                    &account,
                    &node,
                    &route.generation.to_string(),
                    &route.fence,
                    &owner_managed_sharing,
                    &release_version,
                ],
            )
            .map_err(|e| redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // A draining node may renew existing work, but cannot claim new devices.
    // A superseded generation, expired lease or revoked device cannot renew.
    pub(crate) fn renew(&mut self, account: AccountId, device: Uuid, route: Route) -> Result<bool> {
        if route.node != self.node {
            return Ok(false);
        }
        let node = self.node.to_string();
        let account = account.db();
        let device = device.to_string();
        let generation = route.generation.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &node, false)? || !device_current(&mut tx, &account, &device)? {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE aic_cluster.device_routes SET expires_at=clock_timestamp()+($6::bigint * INTERVAL '1 second')
            WHERE device_id=$1 AND account_id=$2 AND node_id=$3 AND generation=$4 AND fence=$5 AND expires_at>clock_timestamp()",
            &[&device, &account, &node, &generation, &route.fence, &LEASE_SECONDS],
        ).map_err(|e| redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn peer_live(&mut self, node: Uuid) -> Result<bool> {
        node_current(&mut self.client, &node.to_string(), false)
    }

    pub(crate) fn lookup(&mut self, account: AccountId, device: Uuid) -> Result<Option<Route>> {
        let row = self
            .client
            .query_opt(
                "SELECT r.node_id,r.generation,r.fence FROM aic_cluster.device_routes r
            JOIN aic_cluster.nodes n ON n.id=r.node_id
            JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
            WHERE r.account_id=$1 AND r.device_id=$2 AND d.revoked=0
                AND r.ready AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp()
                AND n.phase IN ('ready','draining')",
                &[&account.db(), &device.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let node: String = row.get(0);
            let generation: String = row.get(1);
            Ok(Route {
                node: Uuid::parse_str(&node)?,
                generation: Uuid::parse_str(&generation)?,
                fence: row.get(2),
            })
        })
        .transpose()
    }

    pub(crate) fn account_routes(
        &mut self,
        account: AccountId,
    ) -> Result<Vec<(Uuid, DeviceRouteMetadata)>> {
        let rows = self
            .client
            .query(
                "SELECT r.device_id,r.node_id,r.generation,r.fence,
                CASE WHEN r.release_seen_generation=r.generation AND r.release_seen_fence=r.fence
                     THEN r.release_version END
             FROM aic_cluster.device_routes r
             JOIN aic_cluster.nodes n ON n.id=r.node_id
             JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
             WHERE r.account_id=$1 AND d.revoked=0 AND r.ready AND r.expires_at>clock_timestamp()
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')",
                &[&account.db()],
            )
            .map_err(|e| redact_error(e.into()))?;
        rows.into_iter()
            .map(|row| {
                let device = Uuid::parse_str(&row.get::<_, String>(0))?;
                Ok((
                    device,
                    DeviceRouteMetadata {
                        route: Route {
                            node: Uuid::parse_str(&row.get::<_, String>(1))?,
                            generation: Uuid::parse_str(&row.get::<_, String>(2))?,
                            fence: row.get(3),
                        },
                        release_version: row
                            .get::<_, Option<String>>(4)
                            .filter(|v| crate::wire::valid_release_version(v)),
                    },
                ))
            })
            .collect()
    }

    // Deferred result payloads live on their original owner, not on whichever
    // node currently hosts the device. Keep the exact historical fence.
    pub(crate) fn dispatch_owner(
        &mut self,
        account: AccountId,
        id: Uuid,
    ) -> Result<Option<(Uuid, Route)>> {
        let row = self
            .client
            .query_opt(
                "SELECT device_id,node_id,generation,fence FROM aic_cluster.dispatches
             WHERE account_id=$1 AND id=$2",
                &[&account.db(), &id.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let device = Uuid::parse_str(&row.get::<_, String>(0))?;
            Ok((
                device,
                Route {
                    node: Uuid::parse_str(&row.get::<_, String>(1))?,
                    generation: Uuid::parse_str(&row.get::<_, String>(2))?,
                    fence: row.get(3),
                },
            ))
        })
        .transpose()
    }

    // Retain the row when releasing so the next owner increments the fence.
    // The exact account/node/generation/fence prevents stale or foreign release.
    pub(crate) fn release(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        if route.node != self.node {
            return Ok(false);
        }
        let changed = self.client.execute(
            "UPDATE aic_cluster.device_routes SET ready=FALSE,expires_at=clock_timestamp()
            WHERE device_id=$1 AND account_id=$2 AND node_id=$3 AND generation=$4 AND fence=$5 AND expires_at>clock_timestamp()",
            &[&device.to_string(), &account.db(), &self.node.to_string(), &route.generation.to_string(), &route.fence],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }
}

fn pending_handoffs(client: &mut impl GenericClient, node: &str) -> Result<i64> {
    Ok(client.query_one(
        "SELECT COUNT(*) FROM aic_cluster.drain_devices p JOIN aic_relay.devices d ON d.id=p.device_id AND d.account_id=p.account_id AND d.revoked=0 WHERE p.source_node=$1 AND NOT EXISTS(SELECT 1 FROM aic_cluster.device_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id WHERE r.device_id=p.device_id AND r.account_id=p.account_id AND r.node_id<>p.source_node AND r.fence>p.fence AND r.generation<>p.generation AND r.ready AND r.expires_at>clock_timestamp() AND n.phase='ready' AND n.expires_at>clock_timestamp())",
        &[&node],
    ).map_err(|e| redact_error(e.into()))?.get(0))
}

fn node_current(client: &mut impl GenericClient, node: &str, ready_only: bool) -> Result<bool> {
    Ok(client
        .query_opt(
            "SELECT id FROM aic_cluster.nodes WHERE id=$1 AND expires_at>clock_timestamp()
        AND (phase='ready' OR (NOT $2::boolean AND phase='draining')) FOR UPDATE",
            &[&node, &ready_only],
        )
        .map_err(|e| redact_error(e.into()))?
        .is_some())
}

fn device_current(client: &mut impl GenericClient, account: &str, device: &str) -> Result<bool> {
    Ok(client.query_opt(
        "SELECT id FROM aic_relay.devices WHERE id=$1 AND account_id=$2 AND revoked=0 FOR UPDATE",
        &[&device, &account],
    ).map_err(|e| redact_error(e.into()))?.is_some())
}

#[cfg(test)]
pub(super) fn exercise_registry(
    cfg: &PostgresConfig,
    owner: AccountId,
    other: AccountId,
    device: Uuid,
) -> Result<()> {
    let mut a = Registry::connect(cfg)?;
    // A synthetic live incompatible node blocks startup atomically, then
    // its expired record can remain without preventing compatible startup.
    let incompatible = Uuid::new_v4().to_string();
    assert!(
        a.client
            .execute(
                "INSERT INTO aic_cluster.nodes(id,phase,expires_at,protocol_epoch)
         VALUES($1,'ready',clock_timestamp()+INTERVAL '30 seconds',$2)",
                &[&Uuid::new_v4().to_string(), &CLUSTER_PROTOCOL_EPOCH]
            )
            .is_err(),
        "an obsolete node cannot rejoin after the lifecycle tombstone exercised by this fixture"
    );
    a.client.execute(
        "INSERT INTO aic_cluster.nodes(id,phase,expires_at,protocol_epoch,shared_space_delete_v1)
         VALUES($1,'ready',clock_timestamp()+INTERVAL '30 seconds',0,TRUE)",
        &[&incompatible],
    )?;
    let before: i64 = a
        .client
        .query_one("SELECT count(*) FROM aic_cluster.nodes", &[])?
        .get(0);
    assert!(Registry::connect(cfg).is_err());
    let after: i64 = a
        .client
        .query_one("SELECT count(*) FROM aic_cluster.nodes", &[])?
        .get(0);
    assert_eq!(before, after);
    a.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&incompatible],
    )?;
    let mut b = Registry::connect(cfg)?;
    assert_ne!(a.node(), b.node());
    assert!(a.claim(owner, device, Uuid::new_v4())?.is_none());
    assert!(a.activate()?);
    assert!(b.activate()?);
    assert_eq!(a.existing_ready_peers()?, vec![b.node()]);
    let first = a.claim_pending(owner, device, Uuid::new_v4())?.unwrap();
    assert!(a.account_routes(owner)?.is_empty());
    assert_eq!(a.routable_connections()?, 0);
    assert_eq!(b.routable_connections()?, 0);
    assert!(a.publish_with_sharing(owner, device, first, None, Some("v0.5.2".into()))?);
    let first_metadata = vec![(
        device,
        DeviceRouteMetadata {
            route: first,
            release_version: Some("v0.5.2".into()),
        },
    )];
    assert_eq!(a.account_routes(owner)?, first_metadata);
    assert_eq!(a.routable_connections()?, 1);
    assert_eq!(b.routable_connections()?, 0);
    assert_eq!(b.account_routes(owner)?, first_metadata);
    assert!(b.account_routes(other)?.is_empty());
    assert!(!a.publish_with_sharing(owner, device, first, None, Some("v9.9.9".into()))?);
    assert_eq!(b.account_routes(owner)?, first_metadata);
    assert_eq!(b.lookup(owner, device)?, Some(first));
    assert_eq!(b.lookup(other, device)?, None);
    assert!(b.claim(other, device, Uuid::new_v4())?.is_none());
    assert!(b.claim(owner, device, Uuid::new_v4())?.is_none());
    assert!(!b.release(owner, device, first)?);
    assert!(a.begin_drain()?);
    assert!(!a.finish_drain()?);
    assert!(a.cancel_drain()?);
    assert!(a.begin_drain()?);
    assert!(a.heartbeat()?);
    assert!(a.renew(owner, device, first)?);
    assert!(a.claim(owner, device, Uuid::new_v4())?.is_none());
    assert!(a.release(owner, device, first)?);
    assert_eq!(b.lookup(owner, device)?, None);
    assert!(a.finish_drain()?);
    assert!(!a.heartbeat()?);
    assert!(!a.cancel_drain()?);
    // Replay the exact pre-v0.5.4 claim/publication shape: it does not
    // clear any new columns. Even a reused generation must not inherit
    // the previous fence's valid version claim on the next owner.
    let old_generation = first.generation;
    let second_fence: i64 = b
        .client
        .query_one(
            "UPDATE aic_cluster.device_routes SET node_id=$1,generation=$2,fence=fence+1,
         expires_at=clock_timestamp()+INTERVAL '30 seconds',ready=FALSE
         WHERE device_id=$3 AND account_id=$4 AND expires_at<=clock_timestamp() RETURNING fence",
            &[
                &b.node().to_string(),
                &old_generation.to_string(),
                &device.to_string(),
                &owner.db(),
            ],
        )?
        .get(0);
    let second = Route {
        node: b.node(),
        generation: old_generation,
        fence: second_fence,
    };
    assert!(a.account_routes(owner)?.is_empty());
    assert_eq!(b.client.execute(
        "UPDATE aic_cluster.device_routes SET ready=TRUE,sharing_seen_generation=$2,owner_managed_sharing=NULL
         WHERE device_id=$1 AND generation=$2 AND fence=$3 AND NOT ready",
        &[&device.to_string(), &old_generation.to_string(), &second_fence],
    )?, 1);
    assert_eq!(
        a.account_routes(owner)?,
        vec![(
            device,
            DeviceRouteMetadata {
                route: second,
                release_version: None
            }
        )]
    );
    assert_eq!(b.account_routes(owner)?, a.account_routes(owner)?);
    assert!(second.fence > first.fence);
    assert!(!a.renew(owner, device, first)?);
    assert!(!a.release(owner, device, first)?);
    assert!(!b.renew(other, device, second)?);
    assert_eq!(a.lookup(owner, device)?, Some(second));

    // Simulate lease expiry using the authoritative database clock, with
    // no sleep and no modification of the original tenant/device identity.
    b.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&b.node().to_string()],
    )?;
    assert!(!b.heartbeat()?);
    assert_eq!(a.lookup(owner, device)?, None);
    assert!(!b.renew(owner, device, second)?);
    b.client.execute(
        "UPDATE aic_cluster.device_routes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE device_id=$1",
        &[&device.to_string()],
    )?;
    let mut c = Registry::connect(cfg)?;
    assert!(c.activate()?);
    let third = c.claim_pending(owner, device, Uuid::new_v4())?.unwrap();
    assert!(a.account_routes(owner)?.is_empty());
    assert!(c.publish_with_sharing(owner, device, third, None, Some("v0.5.3".into()))?);
    assert_eq!(
        a.account_routes(owner)?,
        vec![(
            device,
            DeviceRouteMetadata {
                route: third,
                release_version: Some("v0.5.3".into())
            }
        )]
    );
    assert_eq!(b.account_routes(owner)?, c.account_routes(owner)?);
    assert!(!b.publish_with_sharing(owner, device, second, None, Some("v9.9.9".into()))?);
    assert_eq!(a.account_routes(owner)?, c.account_routes(owner)?);
    assert!(third.fence > second.fence);
    assert!(!b.release(owner, device, second)?);
    assert!(c.release(owner, device, third)?);

    // Two independent PostgreSQL sessions race for the same expired route.
    // Exactly one must win, and its fence must advance monotonically.
    let barrier = std::sync::Barrier::new(2);
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            let registry = Registry::connect(cfg);
            barrier.wait();
            let mut registry = registry?;
            assert!(registry.activate()?);
            registry.claim(owner, device, Uuid::new_v4())
        });
        let right = scope.spawn(|| {
            let registry = Registry::connect(cfg);
            barrier.wait();
            let mut registry = registry?;
            assert!(registry.activate()?);
            registry.claim(owner, device, Uuid::new_v4())
        });
        (left.join().unwrap(), right.join().unwrap())
    });
    let (left, right) = (left?, right?);
    assert_ne!(left.is_some(), right.is_some());
    let winner = left.or(right).unwrap();
    assert!(winner.fence > third.fence);
    assert_eq!(c.lookup(owner, device)?, Some(winner));
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_revoked_registry(
    cfg: &PostgresConfig,
    owner: AccountId,
    device: Uuid,
) -> Result<()> {
    let mut registry = Registry::connect(cfg)?;
    assert!(registry.activate()?);
    assert_eq!(registry.lookup(owner, device)?, None);
    assert!(registry.claim(owner, device, Uuid::new_v4())?.is_none());
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_transient_flows(
    cfg: &PostgresConfig,
    owner: AccountId,
    other: AccountId,
) -> Result<()> {
    transient::exercise_flows(cfg, owner, other)
}

#[cfg(test)]
pub(super) fn exercise_registry_actor(config: &PostgresConfig) -> Result<()> {
    actor::exercise(config)
}

#[cfg(test)]
pub(super) fn exercise_cluster_controller(config: &PostgresConfig) -> Result<()> {
    controller::exercise(config)
}

#[cfg(test)]
pub(super) fn exercise_dispatches(
    config: &PostgresConfig,
    owner: AccountId,
    other: AccountId,
    device: Uuid,
) -> Result<()> {
    dispatch::exercise(config, owner, other, device)?;
    retained_results::exercise(config, owner, device)?;
    web_update::exercise(config, owner, other, device)
}

#[cfg(test)]
pub(super) fn exercise_dispatch_quota_race(
    config: &PostgresConfig,
    account: AccountId,
    devices: [Uuid; 2],
) -> Result<()> {
    dispatch::exercise_quota_race(config, account, devices)
}

#[cfg(test)]
pub(super) fn exercise_actual_db_calls(
    cfg: &PostgresConfig,
    auth: &mut crate::oauth_db::AuthDb,
    relay: &crate::db::Db,
    account: AccountId,
    other: AccountId,
    device: Uuid,
    subject: &str,
) -> Result<()> {
    use crate::{
        calls::{CallOrigin, RecordedCall},
        db::{ClusterAdmission, ClusterCallAdmissionMode, ForwardObservation},
        oauth_db::{SavedToken, TenantSavedToken},
        oauth_issuer::TransferGrant,
        usage::Period,
    };
    let mut node = Registry::connect(cfg)?;
    let mut peer = Registry::connect(cfg)?;
    assert!(node.activate()?);
    assert!(peer.activate()?);
    let route = node.claim(account, device, Uuid::new_v4())?.unwrap();
    let family = Uuid::new_v4();
    let grant = TransferGrant {
        account,
        client_id: "fixture-client".into(),
        family,
    };
    let now = chrono::Utc::now().timestamp();
    let token = |kind, expires| TenantSavedToken {
        account_id: account,
        oauth_subject: subject.to_owned(),
        token: SavedToken {
            kind,
            hash: crate::wire::digest(&crate::wire::secret()),
            family,
            expires,
            client_id: Some(grant.client_id.clone()),
            redirect: Some("http://127.0.0.1:7777/callback".into()),
        },
    };
    let access = token(0, now + 600);
    let refresh = token(1, now + 3600);
    assert!(auth.issue_pair_sql(&access, &refresh, now, None)?);
    let make_call = || {
        let mut call = RecordedCall::new(Uuid::new_v4(), device, "read_file".into());
        call.ephemeral_result = true;
        call.origin = Some(CallOrigin::from_grant(&grant));
        call
    };
    let period = Period {
        start: 7000,
        end: 8000,
    };
    let mut call = make_call();
    let observe = |id, exact_route, tool, hash: &[u8; 32]| {
        relay.tenant_observe_forward_call(&grant, id, device, exact_route, None, tool, hash)
    };
    assert_eq!(
        observe(call.id, route, "read_file", &access.token.hash)?,
        ForwardObservation::UnprovenAbsent
    );
    assert_eq!(
        observe(call.id, route, "read_file", &refresh.token.hash)?,
        ForwardObservation::Denied
    );
    // Force the real admission route SELECT FOR UPDATE to wait behind a
    // concurrent heartbeat-style row-version writer. The writer preserves
    // every route field. A serializable rollback must recheck the complete
    // admission metadata before the single durable reservation is committed.
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(0);
    let (admitted, observed_conflict) = std::thread::scope(|scope| {
        let device_id = device.to_string();
        let writer = scope.spawn(move || -> Result<bool> {
            let mut lock = cfg.connect()?;
            let pid = lock
                .query_one("SELECT pg_backend_pid()", &[])?
                .get::<_, i32>(0);
            let mut observe = cfg.connect()?;
            let mut tx = lock.transaction()?;
            assert_eq!(
                tx.execute(
                    "UPDATE aic_cluster.device_routes SET expires_at=expires_at WHERE device_id=$1",
                    &[&device_id],
                )?,
                1
            );
            ready_tx.send(())?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut blocked = false;
            while std::time::Instant::now() < deadline {
                blocked = observe.query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
                       AND query LIKE 'SELECT device_id FROM aic_cluster.device_routes%'
                       AND $1=ANY(pg_blocking_pids(pid)))",
                    &[&pid],
                )?.get(0);
                if blocked {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            tx.commit()?;
            Ok(blocked)
        });
        ready_rx.recv().expect("concurrent route writer ready");
        let admitted = relay.tenant_insert_cluster_call(&grant, &call, route, Some(period), false);
        (admitted, writer.join().unwrap())
    });
    assert!(
        observed_conflict?,
        "actual serializable admission waited on concurrent route writer"
    );
    assert_eq!(admitted?, ClusterAdmission::Admitted);
    assert_eq!(
        relay.tenant_insert_cluster_call(&grant, &call, route, Some(period), false)?,
        ClusterAdmission::Duplicate
    );
    assert_eq!(relay.usage(account, period)?.reserved, 1);
    assert_eq!(
        observe(call.id, route, "read_file", &access.token.hash)?,
        ForwardObservation::Recorded
    );
    assert_eq!(
        observe(call.id, route, "write_file", &access.token.hash)?,
        ForwardObservation::Denied
    );
    let wrong = Route {
        fence: route.fence + 1,
        ..route
    };
    assert_eq!(
        observe(call.id, wrong, "read_file", &access.token.hash)?,
        ForwardObservation::Denied
    );
    assert_eq!(
        observe(Uuid::new_v4(), wrong, "read_file", &access.token.hash)?,
        ForwardObservation::FencedAbsent
    );
    assert!(!relay.tenant_save_cluster_call(&grant, &call, wrong, None)?);
    call.status = "executing".into();
    assert!(relay.tenant_save_cluster_call(&grant, &call, route, None)?);
    call.status = "completed".into();
    call.finish_metadata(Some(5));
    // Force a real PostgreSQL 40001 in the actual settlement transaction.
    // The independent writer changes the same row version, locks it until
    // the settlement's UPDATE is demonstrably waiting, then commits.
    // No mock error, no native replay and no changed business value.
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(0);
    let (settled, observed_conflict) = std::thread::scope(|scope| {
        let id = call.id.to_string();
        let writer = scope.spawn(move || -> Result<bool> {
            let mut lock = cfg.connect()?;
            let pid = lock.query_one("SELECT pg_backend_pid()", &[])?.get::<_, i32>(0);
            let mut observe = cfg.connect()?;
            let mut tx = lock.transaction()?;
            assert_eq!(
                tx.execute("UPDATE aic_relay.remote_calls SET status=status WHERE id=$1", &[&id])?,
                1
            );
            ready_tx.send(())?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut blocked = false;
            while std::time::Instant::now() < deadline {
                blocked = observe.query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
                       AND query LIKE 'UPDATE remote_calls SET status=%' AND $1=ANY(pg_blocking_pids(pid)))",
                    &[&pid],
                )?.get(0);
                if blocked { break; }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            tx.commit()?;
            Ok(blocked)
        });
        ready_rx.recv().expect("concurrent row writer ready");
        let settled = relay.tenant_save_cluster_call(&grant, &call, route, Some(true));
        (settled, writer.join().unwrap())
    });
    assert!(
        observed_conflict?,
        "actual serializable settlement waited on concurrent row writer"
    );
    assert!(
        settled?,
        "rolled-back metadata settles successfully after retry"
    );
    assert!(!relay.tenant_save_cluster_call(&grant, &call, route, Some(true))?);
    assert_eq!(
        observe(call.id, route, "read_file", &access.token.hash)?,
        ForwardObservation::Recorded
    );
    assert_eq!(relay.usage(account, period)?.used, 1);
    assert_eq!(relay.usage(account, period)?.reserved, 0);
    let mut verify = cfg.connect()?;
    assert_eq!(
        verify
            .query_one(
                "SELECT phase FROM aic_cluster.dispatches WHERE id=$1",
                &[&call.id.to_string()]
            )?
            .get::<_, String>(0),
        "settled"
    );
    assert_eq!(
        relay.tenant_call(account, call.id)?.unwrap().status,
        "completed"
    );
    assert!(relay.tenant_call(other, call.id)?.is_none());
    // Only the negotiated exact live connection can accept a new normal
    // request while draining. Legacy existing-handle mode stays restricted.
    assert!(node.begin_drain_with_peer(peer.node())?);
    let mut standby_call = make_call();
    standby_call.tool = "get_file_info".into();
    assert_eq!(
        relay.tenant_insert_cluster_call_mode(
            &grant,
            &standby_call,
            route,
            None,
            ClusterCallAdmissionMode::ReadyOnly
        )?,
        ClusterAdmission::Unavailable
    );
    assert_eq!(
        relay.tenant_insert_cluster_call_mode(
            &grant,
            &standby_call,
            route,
            None,
            ClusterCallAdmissionMode::ExistingHandle
        )?,
        ClusterAdmission::Unavailable
    );
    assert_eq!(
        relay.tenant_insert_cluster_call_mode(
            &grant,
            &standby_call,
            wrong,
            None,
            ClusterCallAdmissionMode::NegotiatedStandbyConnection
        )?,
        ClusterAdmission::Unavailable
    );
    assert_eq!(
        relay.tenant_insert_cluster_call_mode(
            &grant,
            &standby_call,
            route,
            None,
            ClusterCallAdmissionMode::NegotiatedStandbyConnection
        )?,
        ClusterAdmission::Admitted
    );
    assert_eq!(
        relay.tenant_insert_cluster_call_mode(
            &grant,
            &standby_call,
            route,
            None,
            ClusterCallAdmissionMode::NegotiatedStandbyConnection
        )?,
        ClusterAdmission::Duplicate
    );
    standby_call.status = "completed".into();
    standby_call.finish_metadata(Some(1));
    assert!(relay.tenant_save_cluster_call(&grant, &standby_call, route, None)?);
    assert!(node.cancel_drain()?);
    let mut lost = make_call();
    assert_eq!(
        relay.tenant_insert_cluster_call(&grant, &lost, route, Some(period), false)?,
        ClusterAdmission::Admitted
    );
    lost.status = "executing".into();
    assert!(relay.tenant_save_cluster_call(&grant, &lost, route, None)?);
    assert!(auth.revoke_token_sql(&access.token.hash, &grant.client_id, now + 1, false)?);
    assert_eq!(
        observe(lost.id, route, "read_file", &access.token.hash)?,
        ForwardObservation::Denied
    );
    assert_eq!(
        relay.tenant_insert_cluster_call(&grant, &make_call(), route, Some(period), false)?,
        ClusterAdmission::Unavailable
    );
    assert!(!relay.tenant_save_cluster_call(&grant, &lost, route, None)?);
    assert!(!relay.tenant_recover_cluster_call(account, device, lost.id, route)?);
    assert!(
        !relay
            .tenant_cluster_orphans()?
            .iter()
            .any(|(_, _, id, _)| *id == lost.id)
    );
    node.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&node.node().to_string()],
    )?;
    assert!(
        relay
            .tenant_cluster_orphans()?
            .contains(&(account, device, lost.id, route))
    );
    assert!(relay.tenant_recover_cluster_call(account, device, lost.id, route)?);
    assert!(!relay.tenant_recover_cluster_call(account, device, lost.id, route)?);
    let recovered = relay.tenant_call(account, lost.id)?.unwrap();
    assert_eq!(recovered.status, "interrupted");
    assert!(recovered.outcome_uncertain && recovered.result.is_none());
    let usage = relay.usage(account, period)?;
    assert_eq!((usage.used, usage.reserved), (1, 0));
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_call_retention(
    cfg: &PostgresConfig,
    a: &crate::db::Db,
    b: &crate::db::Db,
    account: AccountId,
    device: Uuid,
) -> Result<()> {
    use crate::calls::{CallOrigin, RecordedCall};
    let mut node = Registry::connect(cfg)?;
    let mut peer = Registry::connect(cfg)?;
    assert!(node.activate()? && peer.activate()?);
    let id = Uuid::new_v4();
    let mut call = RecordedCall::new(id, device, "read_file".into());
    call.created = 1;
    call.ephemeral_result = true;
    call.origin = Some(CallOrigin {
        family: Uuid::new_v4(),
        client_id_digest: [7; 32],
    });
    assert!(a.tenant_insert_call(account, &call)?);
    call.status = "completed".into();
    call.finished_at = Some(1);
    a.tenant_save_call(account, &call)?;
    let source = node.node();
    node.client.execute(
        "INSERT INTO aic_cluster.dispatches(id,account_id,device_id,node_id,generation,fence,phase,metered,settled_at)
         VALUES($1,$2,$3,$4,$5,1,'settled',FALSE,to_timestamp(1))",
        &[&id.to_string(),&account.db(),&device.to_string(),&source.to_string(),&Uuid::new_v4().to_string()],
    )?;
    let now = 7 * 86400 + 2;
    assert_eq!(
        b.prune_ordinary_calls(now, Some(peer.node()), |_| false)?.0,
        0
    );
    assert_eq!(
        a.prune_ordinary_calls(now, Some(source), |key| key == id)?
            .0,
        0
    );
    node.client.execute(
        "INSERT INTO aic_cluster.retained_result_routes(id,node_id,expires_at)
         VALUES($1,$2,clock_timestamp()+INTERVAL '600 seconds')",
        &[&id.to_string(), &peer.node().to_string()],
    )?;
    assert_eq!(a.prune_ordinary_calls(now, Some(source), |_| false)?.0, 0);
    node.client.execute(
        "DELETE FROM aic_cluster.retained_result_routes WHERE id=$1",
        &[&id.to_string()],
    )?;
    assert_eq!(a.prune_ordinary_calls(now, Some(source), |_| false)?.0, 1);
    assert!(b.tenant_call(account, id)?.is_none());
    assert_eq!(
        node.client
            .query_one(
                "SELECT phase FROM aic_cluster.dispatches WHERE id=$1",
                &[&id.to_string()]
            )?
            .get::<_, String>(0),
        "settled"
    );
    Ok(())
}
