//! Exact transient transfer coordinator routes. Binary payloads and
//! capability secrets never enter the cluster database.
use super::*;
use crate::oauth_issuer::TransferGrant;
use anyhow::Context;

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

/// Exact immutable physical identity for a delegated endpoint. The digest
/// covers the complete typed receipt (including its access grant); it is
/// metadata, not a bearer credential or a substitute for local consent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopySharedSelector {
    pub(crate) space_id: Uuid,
    pub(crate) member_epoch: Uuid,
    pub(crate) share_epoch: Uuid,
    pub(crate) local_consent_id: Uuid,
    pub(crate) consent_digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExactCopyEndpoint {
    pub(crate) endpoint: CopyEndpoint,
    pub(crate) owner: Uuid,
    pub(crate) shared: Option<CopySharedSelector>,
}
fn consent_digest(
    consent: &ai_commander_protocol::shared_space::SharedDeviceConsent,
) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    Ok(Sha256::digest(serde_json::to_vec(consent)?).into())
}
fn digest_text(digest: [u8; 32]) -> String {
    digest.iter().map(|v| format!("{v:02x}")).collect()
}
impl ExactCopyEndpoint {
    pub(crate) fn owned(owner: AccountId, endpoint: CopyEndpoint) -> Self {
        Self {
            endpoint,
            owner: owner.as_uuid(),
            shared: None,
        }
    }
    pub(crate) fn delegated(
        access: &crate::shared_spaces::MemberDeviceAccess,
        endpoint: CopyEndpoint,
    ) -> Result<Self> {
        ensure!(
            access.consent.valid()
                && access.consent.device_id == endpoint.device
                && access.consent.owner_account_id == access.owner.as_uuid()
                && access.consent.space_id == access.space.id
                && !access.member_epoch.is_nil(),
            "invalid shared copy endpoint"
        );
        Ok(Self {
            endpoint,
            owner: access.owner.as_uuid(),
            shared: Some(CopySharedSelector {
                space_id: access.space.id,
                member_epoch: access.member_epoch,
                share_epoch: access.consent.share_epoch,
                local_consent_id: access.consent.local_consent_id,
                consent_digest: consent_digest(&access.consent)?,
            }),
        })
    }
    pub(crate) fn owner_account(&self) -> Result<AccountId> {
        AccountId::from_db(&self.owner.to_string())
    }
    pub(crate) fn matches_member_access(
        &self,
        access: &crate::shared_spaces::MemberDeviceAccess,
    ) -> Result<bool> {
        Ok(self.shared.is_some() && *self == Self::delegated(access, self.endpoint)?)
    }
    fn valid_for(&self, actor: AccountId) -> bool {
        let e = self.endpoint;
        !e.device.is_nil()
            && !e.route.node.is_nil()
            && !e.route.generation.is_nil()
            && e.route.fence > 0
            && !self.owner.is_nil()
            && match self.shared {
                None => self.owner == actor.as_uuid(),
                Some(s) => {
                    self.owner != actor.as_uuid()
                        && !s.space_id.is_nil()
                        && !s.member_epoch.is_nil()
                        && !s.share_epoch.is_nil()
                        && !s.local_consent_id.is_nil()
                        && s.consent_digest != [0; 32]
                }
            }
    }
}
/// An exact one-file delegated HTTP coordinator. The capability itself never
/// enters the registry. Authority is revalidated under the actor's bearer
/// transaction at ingress, and independently with the native receipt at target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SharedHttpBinding {
    pub(crate) id: Uuid,
    pub(crate) selector: ExactCopyEndpoint,
    pub(crate) download: bool,
}
impl SharedHttpBinding {
    pub(crate) fn direction(self) -> &'static str {
        if self.download { "download" } else { "upload" }
    }
    pub(crate) fn valid_for(self, grant: &TransferGrant) -> bool {
        !self.id.is_nil()
            && !grant.family.is_nil()
            && self.selector.shared.is_some()
            && self.selector.valid_for(grant.account)
    }
}

#[derive(Clone)]
pub(crate) struct SharedHttpRoute {
    pub(crate) binding: SharedHttpBinding,
    pub(crate) grant: TransferGrant,
}
pub(crate) struct TransferDataRoute {
    pub(crate) node: Uuid,
    pub(crate) address: std::net::SocketAddr,
    pub(crate) shared: Option<SharedHttpRoute>,
}

fn parse_digest(raw: &str) -> Result<[u8; 32]> {
    ensure!(
        raw.len() == 64
            && raw
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid receipt digest"
    );
    let mut digest = [0u8; 32];
    for (i, out) in digest.iter_mut().enumerate() {
        *out = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16)?;
    }
    Ok(digest)
}

/// A single immutable parent/child pair, known before any source native I/O.
/// Legacy owned copies retain their existing CopySink descriptor and SQL.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CopyPairAuthority {
    pub(crate) parent: Uuid,
    pub(crate) child: Uuid,
    pub(crate) source: ExactCopyEndpoint,
    pub(crate) destination: ExactCopyEndpoint,
}
impl CopyPairAuthority {
    pub(crate) fn sink(&self) -> CopySink {
        CopySink {
            parent: self.parent,
            child: self.child,
            source: self.source.endpoint,
            destination: self.destination.endpoint,
        }
    }
    pub(crate) fn valid_for(&self, grant: &TransferGrant) -> bool {
        !self.parent.is_nil()
            && !self.child.is_nil()
            && self.parent != self.child
            && self.source.endpoint.device != self.destination.endpoint.device
            && self.source.endpoint.route.node != self.destination.endpoint.route.node
            && !grant.family.is_nil()
            && self.source.valid_for(grant.account)
            && self.destination.valid_for(grant.account)
            && (self.source.shared.is_some() || self.destination.shared.is_some())
    }
    fn digest(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        Ok(digest_text(
            Sha256::digest(serde_json::to_vec(self)?).into(),
        ))
    }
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
            "UPDATE aic_cluster.nodes SET http_endpoint=$1,shared_http_v1=TRUE WHERE id=$2 AND phase='starting' AND http_endpoint IS NULL",
            &[&addr.to_string(), &self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        if changed == 1 {
            self.fixture_peer_loopback = fixture;
        }
        Ok(changed == 1)
    }

    pub(crate) fn transfer_data_owner(&mut self, id: Uuid) -> Result<Option<TransferDataRoute>> {
        let row = self.client.query_opt(
            "SELECT r.node_id,n.http_endpoint,r.account_id,r.client_id,r.family_id,r.device_id,r.generation,r.fence,
                    b.owner_id,b.space_id,b.member_epoch,b.share_epoch,b.receipt_id,b.consent_digest,b.direction
             FROM aic_cluster.transfer_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
             LEFT JOIN aic_cluster.transfer_http_bindings b ON b.transfer_id=r.id
             WHERE r.id=$1 AND r.retired_at IS NULL AND n.http_endpoint IS NOT NULL
               AND (b.transfer_id IS NULL OR b.closed_at IS NULL)
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')",
            &[&id.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            let node = Uuid::parse_str(row.get::<_, &str>(0))?;
            let addr = row.get::<_, &str>(1).parse()?;
            ensure!(
                super::data::private_endpoint(addr, self.fixture_peer_loopback),
                "invalid cluster data endpoint"
            );
            let shared = if let Some(owner) = row.get::<_, Option<&str>>(8) {
                let grant = TransferGrant {
                    account: AccountId::from_db(row.get::<_, &str>(2))?,
                    client_id: row.get(3),
                    family: Uuid::parse_str(row.get::<_, &str>(4))?,
                };
                let binding = SharedHttpBinding {
                    id,
                    selector: ExactCopyEndpoint {
                        endpoint: CopyEndpoint {
                            device: Uuid::parse_str(row.get::<_, &str>(5))?,
                            route: Route {
                                node,
                                generation: Uuid::parse_str(row.get::<_, &str>(6))?,
                                fence: row.get(7),
                            },
                        },
                        owner: Uuid::parse_str(owner)?,
                        shared: Some(CopySharedSelector {
                            space_id: Uuid::parse_str(row.get::<_, &str>(9))?,
                            member_epoch: Uuid::parse_str(row.get::<_, &str>(10))?,
                            share_epoch: Uuid::parse_str(row.get::<_, &str>(11))?,
                            local_consent_id: Uuid::parse_str(row.get::<_, &str>(12))?,
                            consent_digest: parse_digest(row.get::<_, &str>(13))?,
                        }),
                    },
                    download: match row.get::<_, &str>(14) {
                        "download" => true,
                        "upload" => false,
                        _ => anyhow::bail!("invalid HTTP transfer direction"),
                    },
                };
                ensure!(binding.valid_for(&grant), "invalid HTTP transfer authority");
                Some(SharedHttpRoute { binding, grant })
            } else {
                None
            };
            Ok(TransferDataRoute {
                node,
                address: addr,
                shared,
            })
        })
        .transpose()
    }

    /// A rolling cluster may still have v0.5.0 nodes that cannot preserve
    /// the second capability header. Do not create delegated HTTP operations
    /// until every live routing incarnation understands the new path.
    pub(crate) fn shared_http_ready(&mut self) -> Result<bool> {
        Ok(self
            .client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM aic_cluster.nodes
              WHERE id=$1 AND shared_http_v1 AND http_endpoint IS NOT NULL
                AND expires_at>clock_timestamp() AND phase IN ('ready','draining'))
             AND NOT EXISTS(SELECT 1 FROM aic_cluster.nodes
              WHERE NOT shared_http_v1 AND expires_at>clock_timestamp()
                AND phase IN ('starting','ready','draining'))",
                &[&self.node.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?
            .get(0))
    }

    pub(crate) fn register_shared_http(
        &mut self,
        binding: SharedHttpBinding,
        grant: &TransferGrant,
    ) -> Result<bool> {
        if !binding.valid_for(grant) || binding.selector.endpoint.route.node != self.node {
            return Ok(false);
        }
        let ep = binding.selector.endpoint;
        let share = binding
            .selector
            .shared
            .context("missing HTTP transfer receipt")?;
        // The metadata row and coordinator route become visible atomically.
        // No partially registered row can be mistaken for a personal route.
        let changed = self.client.execute(
            "WITH inserted AS (
                INSERT INTO aic_cluster.transfer_routes(id,account_id,client_id,family_id,device_id,node_id,generation,fence)
                SELECT $1,$2,$3,$4,r.device_id,r.node_id,r.generation,r.fence
                FROM aic_cluster.device_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
                JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
                WHERE r.account_id=$9 AND r.device_id=$5 AND r.node_id=$6 AND r.generation=$7
                   AND r.fence=$8 AND r.ready AND d.revoked=0 AND r.expires_at>clock_timestamp()
                   AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')
                   AND n.shared_http_v1 AND n.http_endpoint IS NOT NULL
                   AND NOT EXISTS(SELECT 1 FROM aic_cluster.nodes mixed
                     WHERE NOT mixed.shared_http_v1 AND mixed.expires_at>clock_timestamp()
                       AND mixed.phase IN ('starting','ready','draining'))
                ON CONFLICT(id) DO NOTHING RETURNING id
             )
             INSERT INTO aic_cluster.transfer_http_bindings
               (transfer_id,owner_id,space_id,member_epoch,share_epoch,receipt_id,consent_digest,direction)
             SELECT id,$9,$10,$11,$12,$13,$14,$15 FROM inserted",
            &[&binding.id.to_string(), &grant.account.db(), &grant.client_id, &grant.family.to_string(),
              &ep.device.to_string(), &ep.route.node.to_string(), &ep.route.generation.to_string(), &ep.route.fence,
              &binding.selector.owner.to_string(), &share.space_id.to_string(), &share.member_epoch.to_string(),
              &share.share_epoch.to_string(), &share.local_consent_id.to_string(), &digest_text(share.consent_digest), &binding.direction()],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn close_shared_http(&mut self, id: Uuid) -> Result<bool> {
        let changed = self.client.execute(
            "UPDATE aic_cluster.transfer_http_bindings b SET closed_at=clock_timestamp()
             FROM aic_cluster.transfer_routes r
             WHERE b.transfer_id=$1 AND r.id=b.transfer_id AND r.node_id=$2 AND b.closed_at IS NULL",
            &[&id.to_string(), &self.node.to_string()],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    pub(crate) fn register_transfer(
        &mut self,
        id: Uuid,
        grant: &TransferGrant,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        self.register_transfer_for_owner(id, grant, grant.account, device, route)
    }

    // Metadata routing only. The caller holds exact member/receipt authority
    // on local native entry; grant.account remains actual OAuth actor.
    pub(crate) fn register_transfer_for_owner(
        &mut self,
        id: Uuid,
        grant: &TransferGrant,
        owner: AccountId,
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
             WHERE r.account_id=$9 AND r.device_id=$5 AND r.node_id=$6 AND r.generation=$7
               AND r.fence=$8 AND r.ready AND NOT (d.revoked<>0) AND r.expires_at>clock_timestamp()
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')
             ON CONFLICT(id) DO NOTHING",
            &[&id.to_string(), &grant.account.db(), &grant.client_id, &grant.family.to_string(),
                &device.to_string(), &route.node.to_string(), &route.generation.to_string(), &route.fence,&owner.db()],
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

    /// Register the actor-owned parent and its immutable two-physical-owner
    /// descriptor in one transaction. This is route metadata only; callers
    /// must independently hold the exact shared grant/receipt PG fence before
    /// every native frame and result, including the source's first OpenRead.
    pub(crate) fn register_shared_copy_parent(
        &mut self,
        pair: CopyPairAuthority,
        grant: &TransferGrant,
    ) -> Result<bool> {
        if !pair.valid_for(grant) || pair.source.endpoint.route.node != self.node {
            return Ok(false);
        }
        let s = pair.source.endpoint;
        let d = pair.destination.endpoint;
        let digest = pair.digest()?;
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        let changed = tx.execute(
            "INSERT INTO aic_cluster.transfer_routes(id,account_id,client_id,family_id,device_id,node_id,generation,fence)
             SELECT $1,$2,$3,$4,s.device_id,s.node_id,s.generation,s.fence
             FROM aic_cluster.device_routes s JOIN aic_cluster.nodes sn ON sn.id=s.node_id
             JOIN aic_relay.devices sd ON sd.id=s.device_id AND sd.account_id=s.account_id
             JOIN aic_cluster.device_routes d ON d.device_id=$10 AND d.account_id=$11
             JOIN aic_cluster.nodes dn ON dn.id=d.node_id
             JOIN aic_relay.devices dd ON dd.id=d.device_id AND dd.account_id=d.account_id
             WHERE s.device_id=$5 AND s.account_id=$6 AND s.node_id=$7 AND s.generation=$8 AND s.fence=$9
                AND d.node_id=$12 AND d.generation=$13 AND d.fence=$14
                AND s.ready AND d.ready AND sd.revoked=0 AND dd.revoked=0
                AND s.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp()
                AND sn.expires_at>clock_timestamp() AND dn.expires_at>clock_timestamp()
                AND sn.phase IN ('ready','draining') AND dn.phase='ready'
             ON CONFLICT(id) DO NOTHING",
            &[&pair.parent.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
              &s.device.to_string(),&pair.source.owner.to_string(),&s.route.node.to_string(),&s.route.generation.to_string(),&s.route.fence,
              &d.device.to_string(),&pair.destination.owner.to_string(),&d.route.node.to_string(),&d.route.generation.to_string(),&d.route.fence],
        ).map_err(|e| redact_error(e.into()))?;
        if changed != 1 {
            return Ok(false);
        }
        let ss = pair.source.shared;
        let ds = pair.destination.shared;
        let changed=tx.execute(
            "INSERT INTO aic_cluster.transfer_copy_bindings
             (parent_id,child_id,source_owner,destination_owner,source_device,destination_device,
              destination_node,destination_generation,destination_fence,pair_digest,
              source_space,source_member_epoch,source_share_epoch,source_receipt_id,source_consent_digest,
              destination_space,destination_member_epoch,destination_share_epoch,destination_receipt_id,destination_consent_digest)
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
             ON CONFLICT DO NOTHING",
            &[&pair.parent.to_string(),&pair.child.to_string(),&pair.source.owner.to_string(),&pair.destination.owner.to_string(),
              &s.device.to_string(),&d.device.to_string(),&d.route.node.to_string(),&d.route.generation.to_string(),&d.route.fence,&digest,
              &ss.map(|v|v.space_id.to_string()),&ss.map(|v|v.member_epoch.to_string()),&ss.map(|v|v.share_epoch.to_string()),
              &ss.map(|v|v.local_consent_id.to_string()),&ss.map(|v|digest_text(v.consent_digest)),
              &ds.map(|v|v.space_id.to_string()),&ds.map(|v|v.member_epoch.to_string()),&ds.map(|v|v.share_epoch.to_string()),
              &ds.map(|v|v.local_consent_id.to_string()),&ds.map(|v|digest_text(v.consent_digest))],
        ).map_err(|e| redact_error(e.into()))?;
        if changed != 1 {
            return Ok(false);
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }

    /// Register only the destination child already pinned by its actor-owned
    /// parent. Never infer either physical owner from the actor's account.
    pub(crate) fn register_shared_copy_sink(
        &mut self,
        pair: CopyPairAuthority,
        grant: &TransferGrant,
    ) -> Result<bool> {
        let s = pair.source.endpoint;
        let d = pair.destination.endpoint;
        if !pair.valid_for(grant) || d.route.node != self.node {
            return Ok(false);
        }
        let changed=self.client.execute(
            "INSERT INTO aic_cluster.transfer_sinks(parent_id,child_id,device_id,node_id,generation,fence)
             SELECT p.id,$1,d.device_id,d.node_id,d.generation,d.fence
             FROM aic_cluster.transfer_routes p
             JOIN aic_cluster.transfer_copy_bindings b ON b.parent_id=p.id AND b.child_id=$1
             JOIN aic_cluster.device_routes s ON s.device_id=p.device_id AND s.account_id=b.source_owner
                AND s.node_id=p.node_id AND s.generation=p.generation AND s.fence=p.fence
             JOIN aic_cluster.device_routes d ON d.device_id=b.destination_device AND d.account_id=b.destination_owner
                AND d.node_id=b.destination_node AND d.generation=b.destination_generation AND d.fence=b.destination_fence
             JOIN aic_relay.devices sd ON sd.id=s.device_id AND sd.account_id=b.source_owner
             JOIN aic_relay.devices dd ON dd.id=d.device_id AND dd.account_id=b.destination_owner
             JOIN aic_cluster.nodes sn ON sn.id=s.node_id
             JOIN aic_cluster.nodes dn ON dn.id=d.node_id
             WHERE p.id=$2 AND p.account_id=$3 AND p.client_id=$4 AND p.family_id=$5 AND p.retired_at IS NULL
                AND p.device_id=$6 AND p.node_id=$7 AND p.generation=$8 AND p.fence=$9
                AND d.device_id=$10 AND d.node_id=$11 AND d.generation=$12 AND d.fence=$13
                AND b.pair_digest=$14 AND b.source_device=s.device_id
                AND s.ready AND d.ready AND sd.revoked=0 AND dd.revoked=0
                AND s.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp()
                AND sn.expires_at>clock_timestamp() AND dn.expires_at>clock_timestamp()
                AND sn.phase IN ('ready','draining') AND dn.phase='ready'
             ON CONFLICT DO NOTHING",
            &[&pair.child.to_string(),&pair.parent.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
              &s.device.to_string(),&s.route.node.to_string(),&s.route.generation.to_string(),&s.route.fence,
              &d.device.to_string(),&d.route.node.to_string(),&d.route.generation.to_string(),&d.route.fence,&pair.digest()?],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(changed == 1)
    }

    /// Registry route checks are deliberately not an authorization decision.
    /// The source and destination Entry each hold the same immutable pair and
    /// independently run the actor/member/receipt PG fence on native I/O.
    pub(crate) fn shared_copy_sink_current(
        &mut self,
        pair: CopyPairAuthority,
        grant: &TransferGrant,
    ) -> Result<bool> {
        let s = pair.source.endpoint;
        let d = pair.destination.endpoint;
        if !pair.valid_for(grant) {
            return Ok(false);
        }
        let row=self.client.query_opt(
            "SELECT c.child_id FROM aic_cluster.transfer_sinks c
             JOIN aic_cluster.transfer_routes p ON p.id=c.parent_id
             JOIN aic_cluster.transfer_copy_bindings b ON b.parent_id=p.id AND b.child_id=c.child_id
             JOIN aic_cluster.device_routes s ON s.device_id=p.device_id AND s.account_id=b.source_owner
                AND s.node_id=p.node_id AND s.generation=p.generation AND s.fence=p.fence
             JOIN aic_cluster.device_routes d ON d.device_id=c.device_id AND d.account_id=b.destination_owner
                AND d.node_id=c.node_id AND d.generation=c.generation AND d.fence=c.fence
             JOIN aic_relay.devices sd ON sd.id=s.device_id AND sd.account_id=b.source_owner
             JOIN aic_relay.devices dd ON dd.id=d.device_id AND dd.account_id=b.destination_owner
             JOIN aic_cluster.nodes sn ON sn.id=s.node_id
             JOIN aic_cluster.nodes dn ON dn.id=d.node_id
             WHERE c.child_id=$1 AND p.id=$2 AND p.account_id=$3 AND p.client_id=$4 AND p.family_id=$5
                AND p.retired_at IS NULL AND c.retired_at IS NULL
                AND p.device_id=$6 AND p.node_id=$7 AND p.generation=$8 AND p.fence=$9
                AND c.device_id=$10 AND c.node_id=$11 AND c.generation=$12 AND c.fence=$13
                AND b.pair_digest=$14 AND b.source_device=s.device_id AND b.destination_device=d.device_id
                AND b.destination_node=d.node_id AND b.destination_generation=d.generation AND b.destination_fence=d.fence
                AND s.ready AND d.ready AND sd.revoked=0 AND dd.revoked=0
                AND s.expires_at>clock_timestamp() AND d.expires_at>clock_timestamp()
                AND sn.expires_at>clock_timestamp() AND dn.expires_at>clock_timestamp()
                AND sn.phase IN ('ready','draining') AND dn.phase IN ('ready','draining')",
            &[&pair.child.to_string(),&pair.parent.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
              &s.device.to_string(),&s.route.node.to_string(),&s.route.generation.to_string(),&s.route.fence,
              &d.device.to_string(),&d.route.node.to_string(),&d.route.generation.to_string(),&d.route.fence,&pair.digest()?],
        ).map_err(|e| redact_error(e.into()))?;
        Ok(row.is_some())
    }

    /// The cleanup-only branch ignores a retired/revoked source but still
    /// requires the exact recorded actor identity, descriptor, child and
    /// physical destination generation. The destination's one-child secret
    /// independently gates its abort endpoint. No data/Finish can use this.
    pub(crate) fn shared_copy_data_endpoint(
        &mut self,
        pair: CopyPairAuthority,
        grant: &TransferGrant,
        cleanup: bool,
    ) -> Result<Option<std::net::SocketAddr>> {
        if !pair.valid_for(grant) || pair.source.endpoint.route.node != self.node {
            return Ok(None);
        }
        let s = pair.source.endpoint;
        let d = pair.destination.endpoint;
        let row = if cleanup {
            self.client.query_opt(
                "SELECT n.http_endpoint FROM aic_cluster.transfer_sinks c
                 JOIN aic_cluster.transfer_routes p ON p.id=c.parent_id
                 JOIN aic_cluster.transfer_copy_bindings b ON b.parent_id=p.id AND b.child_id=c.child_id
                 JOIN aic_cluster.device_routes r ON r.device_id=c.device_id AND r.account_id=b.destination_owner
                    AND r.node_id=c.node_id AND r.generation=c.generation AND r.fence=c.fence
                 JOIN aic_cluster.nodes n ON n.id=r.node_id
                 WHERE p.id=$1 AND c.child_id=$2 AND p.account_id=$3 AND p.client_id=$4 AND p.family_id=$5
                    AND p.device_id=$6 AND p.node_id=$7 AND p.generation=$8 AND p.fence=$9
                    AND c.device_id=$10 AND c.node_id=$11 AND c.generation=$12 AND c.fence=$13
                    AND b.pair_digest=$14 AND c.retired_at IS NULL
                    AND r.ready AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp()
                    AND n.phase IN ('ready','draining')",
                &[&pair.parent.to_string(),&pair.child.to_string(),&grant.account.db(),&grant.client_id,&grant.family.to_string(),
                  &s.device.to_string(),&s.route.node.to_string(),&s.route.generation.to_string(),&s.route.fence,
                  &d.device.to_string(),&d.route.node.to_string(),&d.route.generation.to_string(),&d.route.fence,&pair.digest()?],
            ).map_err(|e|redact_error(e.into()))?
        } else {
            if !self.shared_copy_sink_current(pair, grant)? {
                return Ok(None);
            }
            self.client.query_opt(
                "SELECT http_endpoint FROM aic_cluster.nodes WHERE id=$1 AND expires_at>clock_timestamp() AND phase IN ('ready','draining')",
                &[&d.route.node.to_string()],
            ).map_err(|e|redact_error(e.into()))?
        };
        let Some(endpoint) = row.and_then(|r| r.get::<_, Option<String>>(0)) else {
            return Ok(None);
        };
        let addr = endpoint.parse()?;
        ensure!(
            super::data::private_endpoint(addr, self.fixture_peer_loopback),
            "invalid shared copy data endpoint"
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
        // The existing bounded cluster maintenance performs independent
        // shared-call metadata expiry even without future user requests.
        // No results or commands ever enter this table.
        self.client
            .execute(
                "DELETE FROM aic_cluster.shared_dispatches WHERE id IN (
             SELECT id FROM aic_cluster.shared_dispatches WHERE expires_at<=clock_timestamp()
             ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED)",
                &[],
            )
            .map_err(|e| redact_error(e.into()))?;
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
