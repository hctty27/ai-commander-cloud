//! Result ownership is independent of the immutable execution dispatch.
//! PostgreSQL stores only route, deadline and SHA-256 metadata. Bytes are
//! exchanged once over the registered peer HTTPS endpoint, never via SQL.
use super::*;
use std::net::SocketAddr;

#[derive(Clone)]
pub(crate) struct Offer {
    pub(crate) id: Uuid,
    pub(crate) account: AccountId,
    pub(crate) device: Uuid,
    pub(crate) attempt: Uuid,
    pub(crate) target: Uuid,
    pub(crate) token_hash: [u8; 32],
    pub(crate) authority_hash: [u8; 32],
    pub(crate) payload_hash: [u8; 32],
    pub(crate) size: i64,
    pub(crate) ttl_ms: i64,
}
pub(crate) struct Ticket {
    pub(crate) account: AccountId,
    pub(crate) device: Uuid,
    pub(crate) source: Uuid,
    pub(crate) authority_hash: [u8; 32],
    pub(crate) payload_hash: [u8; 32],
    pub(crate) size: usize,
    pub(crate) ttl_ms: u64,
    pub(crate) committed: bool,
}
fn compatible(tx: &mut impl GenericClient) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT NOT EXISTS(SELECT 1 FROM aic_cluster.nodes
          WHERE phase IN ('starting','ready','draining') AND expires_at>clock_timestamp()
            AND NOT retained_result_handoff_v1)",
            &[],
        )
        .map_err(|e| redact_error(e.into()))?
        .get(0))
}
fn current_nodes(tx: &mut impl GenericClient, source: &str, target: &str) -> Result<bool> {
    // Serialize the exact ready/draining phase with concurrent operator
    // transitions; neither destination readiness nor source drain is inferred.
    Ok(tx
        .query(
            "SELECT id FROM aic_cluster.nodes WHERE
        ((id=$1 AND phase='draining') OR (id=$2 AND phase='ready' AND http_endpoint IS NOT NULL))
        AND expires_at>clock_timestamp() AND retained_result_handoff_v1 ORDER BY id FOR UPDATE",
            &[&source, &target],
        )
        .map_err(|e| redact_error(e.into()))?
        .len()
        == 2)
}
impl Registry {
    pub(crate) fn result_owner(
        &mut self,
        account: AccountId,
        id: Uuid,
    ) -> Result<Option<(Uuid, Route)>> {
        // The historical generation and fence stay immutable. The result
        // route changes only after a settled payload is installed by its peer.
        let row = self
            .client
            .query_opt(
                "SELECT d.device_id,COALESCE(r.node_id,d.node_id),d.generation,d.fence
             FROM aic_cluster.dispatches d LEFT JOIN aic_cluster.retained_result_routes r
             ON r.id=d.id AND d.phase='settled'
             WHERE d.account_id=$1 AND d.id=$2",
                &[&account.db(), &id.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        row.map(|row| {
            Ok((
                Uuid::parse_str(&row.get::<_, String>(0))?,
                Route {
                    node: Uuid::parse_str(&row.get::<_, String>(1))?,
                    generation: Uuid::parse_str(&row.get::<_, String>(2))?,
                    fence: row.get(3),
                },
            ))
        })
        .transpose()
    }

    pub(crate) fn result_handoff_peer(&mut self, peer: Uuid) -> Result<bool> {
        if peer == self.node {
            return Ok(false);
        }
        let source = self.node.to_string();
        let target = peer.to_string();
        Ok(compatible(&mut self.client)? && current_nodes(&mut self.client, &source, &target)?)
    }

    pub(crate) fn prepare_result_handoff(&mut self, offer: &Offer) -> Result<Option<SocketAddr>> {
        ensure!(
            !offer.id.is_nil()
                && !offer.attempt.is_nil()
                && offer.target != self.node
                && (1..=crate::call_results::MAX_RESULT_BYTES as i64).contains(&offer.size)
                && (1..=600_000).contains(&offer.ttl_ms),
            "invalid retained result offer"
        );
        let source = self.node.to_string();
        let target = offer.target.to_string();
        let id = offer.id.to_string();
        let attempt = offer.attempt.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        if !compatible(&mut tx)? || !current_nodes(&mut tx, &source, &target)? {
            return Ok(None);
        }
        let row=tx.query_opt(
            "SELECT d.node_id, r.node_id FROM aic_cluster.dispatches d
             LEFT JOIN aic_cluster.retained_result_routes r ON r.id=d.id
             WHERE d.id=$1 AND d.account_id=$2 AND d.device_id=$3 AND d.phase='settled' FOR UPDATE OF d",
            &[&id,&offer.account.db(),&offer.device.to_string()]
        ).map_err(|e|redact_error(e.into()))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let owner = row
            .get::<_, Option<String>>(1)
            .unwrap_or_else(|| row.get(0));
        // Retrying an exact uncertain ACK never extends TTL or rewrites its
        // identity. A new migration may only originate at the effective owner.
        let same=tx.query_opt(
            "SELECT committed FROM aic_cluster.retained_result_handoffs
             WHERE id=$1 AND attempt=$2 AND source_node=$3 AND target_node=$4 AND token_hash=$5
                AND authority_hash=$6 AND payload_hash=$7 AND payload_size=$8 AND expires_at>clock_timestamp()",
            &[&id,&attempt,&source,&target,&offer.token_hash.as_slice(),&offer.authority_hash.as_slice(),
                &offer.payload_hash.as_slice(),&offer.size]
        ).map_err(|e|redact_error(e.into()))?;
        if let Some(same) = same {
            let committed: bool = same.get(0);
            if (committed && owner != target) || (!committed && owner != source) {
                return Ok(None);
            }
        } else {
            if owner != source {
                return Ok(None);
            }
            // Do not revive an expired exact ticket. Source will retain the
            // original entry and fall back to idle expiry.
            if tx
                .query_opt(
                    "SELECT id FROM aic_cluster.retained_result_handoffs WHERE attempt=$1",
                    &[&attempt],
                )
                .map_err(|e| redact_error(e.into()))?
                .is_some()
            {
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO aic_cluster.retained_result_handoffs
                    (id,attempt,source_node,target_node,token_hash,authority_hash,payload_hash,payload_size,expires_at)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+($9::bigint * INTERVAL '1 millisecond'))
                 ON CONFLICT(id) DO UPDATE SET attempt=EXCLUDED.attempt,source_node=EXCLUDED.source_node,
                    target_node=EXCLUDED.target_node,token_hash=EXCLUDED.token_hash,authority_hash=EXCLUDED.authority_hash,
                    payload_hash=EXCLUDED.payload_hash,payload_size=EXCLUDED.payload_size,expires_at=EXCLUDED.expires_at,committed=FALSE",
                &[&id,&attempt,&source,&target,&offer.token_hash.as_slice(),&offer.authority_hash.as_slice(),
                  &offer.payload_hash.as_slice(),&offer.size,&offer.ttl_ms]
            ).map_err(|e|redact_error(e.into()))?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        self.existing_ready_peer_endpoint(offer.target)
    }

    pub(crate) fn read_result_ticket(
        &mut self,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
    ) -> Result<Option<Ticket>> {
        let target = self.node.to_string();
        read_ticket(&mut self.client, &target, id, attempt, hash)
    }

    pub(crate) fn commit_result_ticket(
        &mut self,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
    ) -> Result<bool> {
        let target = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        if !compatible(&mut tx)? {
            return Ok(false);
        }
        let Some(ticket) = read_ticket(&mut tx, &target, id, attempt, hash)? else {
            return Ok(false);
        };
        if ticket.committed {
            return Ok(true);
        }
        let source = ticket.source.to_string();
        if !current_nodes(&mut tx, &source, &target)? {
            return Ok(false);
        }
        // Lock the immutable execution row to serialize owner movement.
        let Some(row) = tx
            .query_opt(
                "SELECT d.node_id,r.node_id FROM aic_cluster.dispatches d
             LEFT JOIN aic_cluster.retained_result_routes r ON r.id=d.id
             WHERE d.id=$1 AND d.phase='settled' FOR UPDATE OF d",
                &[&id.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?
        else {
            return Ok(false);
        };
        if row
            .get::<_, Option<String>>(1)
            .unwrap_or_else(|| row.get(0))
            != source
        {
            return Ok(false);
        }
        let changed = tx
            .execute(
                "INSERT INTO aic_cluster.retained_result_routes(id,node_id,expires_at)
             SELECT id,target_node,expires_at FROM aic_cluster.retained_result_handoffs
             WHERE id=$1 AND attempt=$2 AND NOT committed AND expires_at>clock_timestamp()
             ON CONFLICT(id) DO UPDATE SET node_id=EXCLUDED.node_id,expires_at=EXCLUDED.expires_at",
                &[&id.to_string(), &attempt.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?;
        if changed != 1 {
            return Ok(false);
        }
        if tx
            .execute(
                "UPDATE aic_cluster.retained_result_handoffs SET committed=TRUE
             WHERE id=$1 AND attempt=$2 AND NOT committed",
                &[&id.to_string(), &attempt.to_string()],
            )
            .map_err(|e| redact_error(e.into()))?
            != 1
        {
            return Ok(false);
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }

    // Successful reads of handed-off results extend the compatibility lease,
    // not the command's original dispatch/node/generation/fence.
    // The source still owns a complete local payload after an unknown ACK.
    // Recover only a confirmed dead destination incarnation, never one with
    // a live lease, and only the exact committed attempt and current owner.
    pub(crate) fn recover_result_handoff(
        &mut self,
        account: AccountId,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
        ttl_ms: i64,
    ) -> Result<bool> {
        if !(1..=600_000).contains(&ttl_ms) {
            return Ok(false);
        }
        let source = self.node.to_string();
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        if !node_current(&mut tx, &source, false)? {
            return Ok(false);
        }
        let row=tx.query_opt(
            "SELECT h.target_node,h.committed,COALESCE(r.node_id,d.node_id)
             FROM aic_cluster.retained_result_handoffs h JOIN aic_cluster.dispatches d ON d.id=h.id
             LEFT JOIN aic_cluster.retained_result_routes r ON r.id=h.id
             WHERE h.id=$1 AND h.attempt=$2 AND h.source_node=$3 AND h.token_hash=$4 AND d.account_id=$5
                 AND d.phase='settled' FOR UPDATE OF d,h",
            &[&id.to_string(),&attempt.to_string(),&source,&hash.as_slice(),&account.db()]
        ).map_err(|e|redact_error(e.into()))?;
        let Some(row) = row else {
            return Ok(false);
        };
        let target: String = row.get(0);
        let committed: bool = row.get(1);
        let owner: String = row.get(2);
        if tx.query_opt("SELECT id FROM aic_cluster.nodes WHERE id=$1 AND phase IN ('starting','ready','draining') AND expires_at>clock_timestamp() FOR UPDATE",&[&target]).map_err(|e|redact_error(e.into()))?.is_some(){return Ok(false);}
        if committed {
            if owner != target {
                return Ok(false);
            }
            if tx.execute("UPDATE aic_cluster.retained_result_routes SET node_id=$1,expires_at=clock_timestamp()+($2::bigint*INTERVAL '1 millisecond') WHERE id=$3 AND node_id=$4",
                &[&source,&ttl_ms,&id.to_string(),&target]).map_err(|e|redact_error(e.into()))?!=1{return Ok(false);}
        } else if owner != source {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM aic_cluster.retained_result_handoffs WHERE id=$1 AND attempt=$2",
            &[&id.to_string(), &attempt.to_string()],
        )
        .map_err(|e| redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }

    pub(crate) fn cancel_uncommitted_result_ticket(
        &mut self,
        account: AccountId,
        id: Uuid,
    ) -> Result<()> {
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        tx.execute("DELETE FROM aic_cluster.retained_result_handoffs h USING aic_cluster.dispatches d
                    WHERE d.id=h.id AND d.account_id=$1 AND h.id=$2 AND h.source_node=$3 AND NOT h.committed",
            &[&account.db(),&id.to_string(),&self.node.to_string()]).map_err(|e|redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(())
    }
    pub(crate) fn touch_result_route(&mut self, account: AccountId, id: Uuid) -> Result<()> {
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
            .map_err(|e| redact_error(e.into()))?;
        if tx.query_opt("SELECT r.id FROM aic_cluster.retained_result_routes r JOIN aic_cluster.dispatches d ON d.id=r.id WHERE r.id=$1 AND r.node_id=$2 AND d.account_id=$3",
            &[&id.to_string(),&self.node.to_string(),&account.db()]).map_err(|e|redact_error(e.into()))?.is_some(){
            ensure!(compatible(&mut tx)?,"result route compatibility unavailable");
            tx.execute("UPDATE aic_cluster.retained_result_routes r SET expires_at=clock_timestamp()+INTERVAL '600 seconds'
             FROM aic_cluster.dispatches d WHERE r.id=d.id AND r.id=$1 AND r.node_id=$2 AND d.account_id=$3",
            &[&id.to_string(),&self.node.to_string(),&account.db()]).map_err(|e|redact_error(e.into()))?;
        }
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(())
    }
}

fn read_ticket(
    tx: &mut impl GenericClient,
    target: &str,
    id: Uuid,
    attempt: Uuid,
    hash: [u8; 32],
) -> Result<Option<Ticket>> {
    let row=tx.query_opt(
        "SELECT d.account_id,d.device_id,h.source_node,h.authority_hash,h.payload_hash,h.payload_size,
            FLOOR(EXTRACT(EPOCH FROM (h.expires_at-clock_timestamp()))*1000)::bigint,h.committed
         FROM aic_cluster.retained_result_handoffs h JOIN aic_cluster.dispatches d ON d.id=h.id
         LEFT JOIN aic_cluster.retained_result_routes r ON r.id=h.id
         JOIN aic_cluster.nodes s ON s.id=h.source_node JOIN aic_cluster.nodes t ON t.id=h.target_node
         WHERE h.id=$1 AND h.attempt=$2 AND h.target_node=$3 AND h.token_hash=$4 AND h.expires_at>clock_timestamp()
           AND d.phase='settled' AND s.phase='draining' AND t.phase='ready'
           AND s.expires_at>clock_timestamp() AND t.expires_at>clock_timestamp()
           AND s.retained_result_handoff_v1 AND t.retained_result_handoff_v1
           AND COALESCE(r.node_id,d.node_id)=CASE WHEN h.committed THEN h.target_node ELSE h.source_node END",
        &[&id.to_string(),&attempt.to_string(),&target,&hash.as_slice()]
    ).map_err(|e|redact_error(e.into()))?;
    row.map(|r| {
        let ttl: i64 = r.get(6);
        ensure!((1..=600_000).contains(&ttl), "result ticket expired");
        Ok(Ticket {
            account: AccountId::from_db(&r.get::<_, String>(0))?,
            device: Uuid::parse_str(&r.get::<_, String>(1))?,
            source: Uuid::parse_str(&r.get::<_, String>(2))?,
            authority_hash: r
                .get::<_, Vec<u8>>(3)
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid result ticket"))?,
            payload_hash: r
                .get::<_, Vec<u8>>(4)
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid result ticket"))?,
            size: usize::try_from(r.get::<_, i64>(5))?,
            ttl_ms: ttl as u64,
            committed: r.get(7),
        })
    })
    .transpose()
}

#[cfg(test)]
pub(super) fn exercise(config: &PostgresConfig, account: AccountId, device: Uuid) -> Result<()> {
    let mut a = Registry::connect(config)?;
    let mut b = Registry::connect(config)?;
    assert!(a.publish_http_endpoint("127.0.0.1:15001".parse()?, true)?);
    assert!(b.publish_http_endpoint("127.0.0.1:15002".parse()?, true)?);
    assert!(a.activate()? && b.activate()?);
    let route = a.claim(account, device, Uuid::new_v4())?.unwrap();
    let id = Uuid::new_v4();
    assert_eq!(
        a.admit_dispatch(account, device, route, id, None)?,
        super::dispatch::Admission::Admitted
    );
    assert!(a.settle_dispatch(account, device, route, id, true)?);
    assert!(a.begin_drain()?);
    let offer = Offer {
        id,
        account,
        device,
        attempt: Uuid::new_v4(),
        target: b.node(),
        token_hash: [1; 32],
        authority_hash: [2; 32],
        payload_hash: [3; 32],
        size: 512,
        ttl_ms: 30_000,
    };
    assert_eq!(a.result_owner(account, id)?, Some((device, route)));
    // An earlier compatible protocol node has no result-routing support.
    let old = Uuid::new_v4().to_string();
    a.client.execute("INSERT INTO aic_cluster.nodes(id,phase,expires_at,protocol_epoch,shared_space_delete_v1,owner_managed_sharing_v1) VALUES($1,'ready',clock_timestamp()+INTERVAL '30 seconds',$2,TRUE,TRUE)",&[&old,&CLUSTER_PROTOCOL_EPOCH])?;
    assert!(a.prepare_result_handoff(&offer)?.is_none());
    a.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&old],
    )?;
    assert!(a.prepare_result_handoff(&offer)?.is_some());
    assert!(b.read_result_ticket(id, offer.attempt, [9; 32])?.is_none());
    assert!(
        b.read_result_ticket(id, Uuid::new_v4(), offer.token_hash)?
            .is_none()
    );
    let before = b
        .read_result_ticket(id, offer.attempt, offer.token_hash)?
        .unwrap();
    assert!(!before.committed);
    assert!(a.prepare_result_handoff(&offer)?.is_some());
    assert!(
        b.read_result_ticket(id, offer.attempt, offer.token_hash)?
            .unwrap()
            .ttl_ms
            <= before.ttl_ms
    );
    // An authorized local read can invalidate an uncommitted move, so a
    // delayed stage on the peer cannot steal newly refreshed source data.
    a.cancel_uncommitted_result_ticket(account, id)?;
    assert!(!b.commit_result_ticket(id, offer.attempt, offer.token_hash)?);
    let next = Offer {
        attempt: Uuid::new_v4(),
        ..offer
    };
    assert!(a.prepare_result_handoff(&next)?.is_some());
    assert!(b.commit_result_ticket(id, next.attempt, next.token_hash)?);
    // Lost ACK: source still has original cache; exact retry proves outcome.
    assert!(a.prepare_result_handoff(&next)?.is_some());
    assert!(
        b.read_result_ticket(id, next.attempt, next.token_hash)?
            .unwrap()
            .committed
    );
    assert!(b.commit_result_ticket(id, next.attempt, next.token_hash)?);
    let moved = Route {
        node: b.node(),
        ..route
    };
    assert_eq!(a.result_owner(account, id)?, Some((device, moved)));
    assert_eq!(b.result_owner(account, id)?, Some((device, moved)));
    assert_eq!(b.dispatch_owner(account, id)?, Some((device, route)));
    assert!(b.result_owner(AccountId::new(), id)?.is_none());
    assert!(a.client.execute("INSERT INTO aic_cluster.nodes(id,phase,expires_at,protocol_epoch,shared_space_delete_v1,owner_managed_sharing_v1) VALUES($1,'ready',clock_timestamp()+INTERVAL '30 seconds',$2,TRUE,TRUE)",&[&Uuid::new_v4().to_string(),&CLUSTER_PROTOCOL_EPOCH]).is_err());
    assert!(!a.recover_result_handoff(account, id, next.attempt, next.token_hash, 20_000)?);
    // Confirmed destination lease loss never reassigns execution; the
    // retained original source may safely reclaim its local payload route.
    a.client.execute(
        "UPDATE aic_cluster.nodes SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",
        &[&b.node().to_string()],
    )?;
    assert!(a.recover_result_handoff(account, id, next.attempt, next.token_hash, 20_000)?);
    assert_eq!(a.result_owner(account, id)?, Some((device, route)));
    assert_eq!(a.dispatch_owner(account, id)?, Some((device, route)));
    let mut c = Registry::connect(config)?;
    assert!(c.publish_http_endpoint("127.0.0.1:15003".parse()?, true)?);
    assert!(c.activate()?);
    let final_offer = Offer {
        target: c.node(),
        attempt: Uuid::new_v4(),
        ..next
    };
    assert!(a.prepare_result_handoff(&final_offer)?.is_some());
    assert!(c.commit_result_ticket(id, final_offer.attempt, final_offer.token_hash)?);
    assert!(a.release(account, device, route)?);
    assert!(a.finish_drain()?);
    c.client.execute("UPDATE aic_cluster.retained_result_handoffs SET expires_at=clock_timestamp()-INTERVAL '1 second' WHERE id=$1",&[&id.to_string()])?;
    assert!(
        c.read_result_ticket(id, final_offer.attempt, final_offer.token_hash)?
            .is_none()
    );
    assert!(c.begin_drain()?);
    assert!(c.finish_drain()?);
    Ok(())
}
