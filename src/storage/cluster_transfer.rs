//! Exact transient transfer coordinator routes. Binary payloads and
//! capability secrets never enter the cluster database.
use super::*;
use crate::oauth_issuer::TransferGrant;

// An exact source/destination pair; no capability or caller-controlled network address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopyEndpoint {
    pub(crate) device: Uuid,
    pub(crate) route: Route,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopySink {
    pub(crate) parent: Uuid,
    pub(crate) child: Uuid,
    pub(crate) source: CopyEndpoint,
    pub(crate) destination: CopyEndpoint,
}

impl Registry {
    pub(crate) fn publish_http_endpoint(
        &mut self,
        addr: std::net::SocketAddr,
        fixture: bool,
    ) -> Result<bool> {
        ensure!(
            super::data::private_endpoint(addr, fixture),
            "invalid cluster HTTP endpoint"
        );
        let changed = self.client.execute(
            "UPDATE aic_cluster.nodes SET http_endpoint=$1 WHERE id=$2 AND phase='starting' AND http_endpoint IS NULL",
            &[&addr.to_string(), &self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        if changed == 1 {
            self.fixture_peer_loopback = fixture;
        }
        Ok(changed == 1)
    }

    pub(crate) fn transfer_data_owner(
        &mut self,
        id: Uuid,
    ) -> Result<Option<(Uuid, std::net::SocketAddr)>> {
        let row = self.client.query_opt(
            "SELECT r.node_id,n.http_endpoint FROM aic_cluster.transfer_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
             WHERE r.id=$1 AND r.retired_at IS NULL AND n.http_endpoint IS NOT NULL
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')",
            &[&id.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let node: String = row.get(0);
            let endpoint: String = row.get(1);
            let addr = endpoint.parse()?;
            ensure!(
                super::data::private_endpoint(addr, self.fixture_peer_loopback),
                "invalid cluster data endpoint"
            );
            Ok((Uuid::parse_str(&node)?, addr))
        })
        .transpose()
    }

    pub(crate) fn register_transfer(
        &mut self,
        id: Uuid,
        grant: &TransferGrant,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        if id.is_nil() || route.node != self.node || grant.family.is_nil() {
            return Ok(false);
        }
        let changed = self.client.execute(
            "INSERT INTO aic_cluster.transfer_routes(id,account_id,client_id,family_id,device_id,node_id,generation,fence)
             SELECT $1,$2,$3,$4,r.device_id,r.node_id,r.generation,r.fence
             FROM aic_cluster.device_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
             JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
             WHERE r.account_id=$2 AND r.device_id=$5 AND r.node_id=$6 AND r.generation=$7
               AND r.fence=$8 AND r.ready AND NOT (d.revoked<>0) AND r.expires_at>clock_timestamp()
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')
             ON CONFLICT(id) DO NOTHING",
            &[&id.to_string(), &grant.account.db(), &grant.client_id, &grant.family.to_string(),
                &device.to_string(), &route.node.to_string(), &route.generation.to_string(), &route.fence],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn transfer_owner(
        &mut self,
        id: Uuid,
        grant: &TransferGrant,
    ) -> Result<Option<(Uuid, Route)>> {
        let row = self.client.query_opt(
            "SELECT r.device_id,r.node_id,r.generation,r.fence FROM aic_cluster.transfer_routes r
             JOIN aic_cluster.nodes n ON n.id=r.node_id
             WHERE r.id=$1 AND r.account_id=$2 AND r.client_id=$3 AND r.family_id=$4
               AND r.retired_at IS NULL AND n.expires_at>clock_timestamp()
               AND n.phase IN ('ready','draining')",
            &[&id.to_string(), &grant.account.db(), &grant.client_id, &grant.family.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let device: String = row.get(0);
            let node: String = row.get(1);
            let generation: String = row.get(2);
            Ok((
                Uuid::parse_str(&device)?,
                Route {
                    node: Uuid::parse_str(&node)?,
                    generation: Uuid::parse_str(&generation)?,
                    fence: row.get(3),
                },
            ))
        })
        .transpose()
    }

    pub(crate) fn retire_transfer(&mut self, id: Uuid) -> Result<bool> {
        let changed = self
            .client
            .execute(
                "UPDATE aic_cluster.transfer_routes SET retired_at=clock_timestamp()
             WHERE id=$1 AND node_id=$2 AND retired_at IS NULL",
                &[&id.to_string(), &self.node.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // The destination owner registers exactly one child for the parent,
    // after admitting its own transfer guard and rechecking the original
    // OAuth grant. Current routes, not claimed addresses, determine peers.
    pub(crate) fn register_copy_sink(
        &mut self,
        sink: CopySink,
        grant: &TransferGrant,
    ) -> Result<bool> {
        let source = sink.source;
        let dest = sink.destination;
        if sink.parent.is_nil()
            || sink.child.is_nil()
            || sink.parent == sink.child
            || source.device == dest.device
            || source.route.node == dest.route.node
            || dest.route.node != self.node
            || grant.family.is_nil()
        {
            return Ok(false);
        }
        let changed=self.client.execute(
            "INSERT INTO aic_cluster.transfer_sinks(parent_id,child_id,device_id,node_id,generation,fence)
             SELECT p.id,$1,d.device_id,d.node_id,d.generation,d.fence
             FROM aic_cluster.transfer_routes p
             JOIN aic_cluster.device_routes s ON s.device_id=p.device_id AND s.account_id=p.account_id
                AND s.node_id=p.node_id AND s.generation=p.generation AND s.fence=p.fence
             JOIN aic_cluster.device_routes d ON d.account_id=p.account_id AND d.device_id=$10
             JOIN aic_relay.devices sd ON sd.id=s.device_id AND sd.account_id=p.account_id
             JOIN aic_relay.devices dd ON dd.id=d.device_id AND dd.account_id=p.account_id
             JOIN aic_cluster.nodes sn ON sn.id=s.node_id
             JOIN aic_cluster.nodes dn ON dn.id=d.node_id
             WHERE p.id=$2 AND p.account_id=$3 AND p.client_id=$4 AND p.family_id=$5 AND p.retired_at IS NULL
                AND p.device_id=$6 AND p.node_id=$7 AND p.generation=$8 AND p.fence=$9
                AND d.node_id=$11 AND d.generation=$12 AND d.fence=$13
                AND s.ready AND d.ready AND sd.revoked=0 AND dd.revoked=0
                AND s.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp()
                AND sn.expires_at>clock_timestamp() AND dn.expires_at>clock_timestamp()
                AND sn.phase IN ('ready','draining') AND dn.phase='ready'
             ON CONFLICT DO NOTHING",
            &[&sink.child.to_string(),&sink.parent.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
              &source.device.to_string(),&source.route.node.to_string(),&source.route.generation.to_string(),&source.route.fence,
              &dest.device.to_string(),&dest.route.node.to_string(),&dest.route.generation.to_string(),&dest.route.fence],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    // Each data/control continuation must prove both current exact routes.
    // A dead/replaced source, sink, revoked device, retired parent or foreign
    // family cannot renew the child. The ephemeral native session separately
    // holds and revalidates the same grant; database metadata grants no I/O.
    pub(crate) fn copy_sink_current(
        &mut self,
        sink: CopySink,
        grant: &TransferGrant,
    ) -> Result<bool> {
        let source = sink.source;
        let dest = sink.destination;
        let row=self.client.query_opt(
            "SELECT c.child_id FROM aic_cluster.transfer_sinks c
             JOIN aic_cluster.transfer_routes p ON p.id=c.parent_id
             JOIN aic_cluster.device_routes s ON s.device_id=p.device_id AND s.account_id=p.account_id
                AND s.node_id=p.node_id AND s.generation=p.generation AND s.fence=p.fence
             JOIN aic_cluster.device_routes d ON d.device_id=c.device_id AND d.account_id=p.account_id
                AND d.node_id=c.node_id AND d.generation=c.generation AND d.fence=c.fence
             JOIN aic_relay.devices sd ON sd.id=s.device_id AND sd.account_id=p.account_id
             JOIN aic_relay.devices dd ON dd.id=d.device_id AND dd.account_id=p.account_id
             JOIN aic_cluster.nodes sn ON sn.id=s.node_id
             JOIN aic_cluster.nodes dn ON dn.id=d.node_id
             WHERE c.child_id=$1 AND p.id=$2 AND p.account_id=$3 AND p.client_id=$4 AND p.family_id=$5
                AND p.retired_at IS NULL AND c.retired_at IS NULL
                AND p.device_id=$6 AND p.node_id=$7 AND p.generation=$8 AND p.fence=$9
                AND c.device_id=$10 AND c.node_id=$11 AND c.generation=$12 AND c.fence=$13
                AND s.ready AND d.ready AND sd.revoked=0 AND dd.revoked=0
                AND s.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp()
                AND sn.expires_at>clock_timestamp() AND dn.expires_at>clock_timestamp()
                AND sn.phase IN ('ready','draining') AND dn.phase IN ('ready','draining')",
            &[&sink.child.to_string(),&sink.parent.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
              &source.device.to_string(),&source.route.node.to_string(),&source.route.generation.to_string(),&source.route.fence,
              &dest.device.to_string(),&dest.route.node.to_string(),&dest.route.generation.to_string(),&dest.route.fence],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(row.is_some())
    }

    pub(crate) fn copy_data_endpoint(
        &mut self,
        sink: CopySink,
        grant: &TransferGrant,
    ) -> Result<Option<std::net::SocketAddr>> {
        if sink.source.route.node != self.node || !self.copy_sink_current(sink, grant)? {
            return Ok(None);
        }
        let row=self.client.query_opt(
            "SELECT http_endpoint FROM aic_cluster.nodes WHERE id=$1 AND expires_at>clock_timestamp() AND phase IN ('ready','draining')",
            &[&sink.destination.route.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        let Some(endpoint) = row.and_then(|r| r.get::<_, Option<String>>(0)) else {
            return Ok(None);
        };
        let addr = endpoint.parse()?;
        ensure!(
            super::data::private_endpoint(addr, self.fixture_peer_loopback),
            "invalid copy data endpoint"
        );
        Ok(Some(addr))
    }

    // Only the exact destination incarnation may close its child. Keep the
    // tombstone to prevent a second staging open after uncertain completion.
    pub(crate) fn retire_copy_sink(&mut self, sink: CopySink) -> Result<bool> {
        if sink.destination.route.node != self.node {
            return Ok(false);
        }
        let changed = self
            .client
            .execute(
                "UPDATE aic_cluster.transfer_sinks SET retired_at=clock_timestamp()
             WHERE parent_id=$1 AND child_id=$2 AND device_id=$3 AND node_id=$4
                AND generation=$5 AND fence=$6 AND retired_at IS NULL",
                &[
                    &sink.parent.to_string(),
                    &sink.child.to_string(),
                    &sink.destination.device.to_string(),
                    &self.node.to_string(),
                    &sink.destination.route.generation.to_string(),
                    &sink.destination.route.fence,
                ],
            )
            .map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn prune_transfers(&mut self) -> Result<u64> {
        self.client.execute(
            "DELETE FROM aic_cluster.transfer_routes WHERE id IN (
             SELECT r.id FROM aic_cluster.transfer_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
             WHERE r.retired_at < clock_timestamp()-INTERVAL '1 hour'
                OR n.expires_at < clock_timestamp()-INTERVAL '1 hour'
             ORDER BY r.id LIMIT 256)",
            &[],
        ).map_err(|e| redact_error(e.into()))
    }
}
