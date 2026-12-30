//! Exact transient transfer coordinator routes. Binary payloads and
//! capability secrets never enter the cluster database.
use super::*;
use crate::oauth_issuer::TransferGrant;

impl Registry {
    pub(crate) fn publish_http_endpoint(&mut self, addr: std::net::SocketAddr) -> Result<bool> {
        ensure!(
            super::data::private_endpoint(addr),
            "invalid cluster HTTP endpoint"
        );
        let changed = self.client.execute(
            "UPDATE aic_cluster.nodes SET http_endpoint=$1 WHERE id=$2 AND phase='starting' AND http_endpoint IS NULL",
            &[&addr.to_string(), &self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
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
                super::data::private_endpoint(addr),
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
