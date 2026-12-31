//! Exact owner-scoped web update observations and logical attempt reservation.
//! The authenticated socket remains the only signed update executor.
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OfferMetadata {
    pub(crate) id: Uuid,
    pub(crate) version: String,
    pub(crate) manifest_hash: String,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Observation {
    pub(crate) binding_hash: [u8; 32],
    pub(crate) offer: Option<OfferMetadata>,
    pub(crate) manual_version: Option<String>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Admitting,
    Updating,
    Busy,
    Rejected,
    Unknown,
    Success,
}
impl Phase {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Admitting => "admitting",
            Self::Updating => "updating",
            Self::Busy => "busy",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
            Self::Success => "success",
        }
    }
    fn parse(raw: &str) -> Result<Self> {
        Ok(match raw {
            "admitting" => Self::Admitting,
            "updating" => Self::Updating,
            "busy" => Self::Busy,
            "rejected" => Self::Rejected,
            "unknown" => Self::Unknown,
            "success" => Self::Success,
            _ => anyhow::bail!("invalid update attempt phase"),
        })
    }
}
pub(crate) enum Admission {
    Reserved(String),
    Existing(String, Phase),
    Busy,
    Unavailable,
}
pub(crate) struct UpdateView {
    pub(crate) route: Option<Route>,
    pub(crate) known: bool,
    pub(crate) observed_binding: Option<Vec<u8>>,
    pub(crate) attempt_binding: Option<Vec<u8>>,
    pub(crate) offer: Option<Value>,
    pub(crate) manual_version: Option<String>,
    pub(crate) progress: Option<Value>,
}
fn version(v: &str) -> bool {
    ai_commander_protocol::official_update::StableVersion::parse(v)
        .is_ok_and(|x| x.canonical() == v)
}
fn manifest_hash(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn observation_valid(o: &Observation) -> bool {
    o.offer
        .as_ref()
        .is_none_or(|o| !o.id.is_nil() && version(&o.version) && manifest_hash(&o.manifest_hash))
        && o.manual_version.as_deref().is_none_or(version)
}
fn route_current(
    tx: &mut impl GenericClient,
    account: AccountId,
    device: Uuid,
    route: Route,
    ready_only: bool,
) -> Result<bool> {
    let node = route.node.to_string();
    let a = account.db();
    let d = device.to_string();
    if !node_current(tx, &node, ready_only)? || !device_current(tx, &a, &d)? {
        return Ok(false);
    }
    Ok(tx.query_opt(
        "SELECT r.device_id FROM aic_cluster.device_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
         WHERE r.account_id=$1 AND r.device_id=$2 AND r.node_id=$3 AND r.generation=$4 AND r.fence=$5
         AND r.ready AND r.expires_at>clock_timestamp() AND n.web_update_v1 FOR UPDATE OF r",
        &[&a,&d,&node,&route.generation.to_string(),&route.fence]
    ).map_err(|e|redact_error(e.into()))?.is_some())
}
impl Registry {
    pub(crate) fn publish_web_update(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        o: Observation,
    ) -> Result<bool> {
        if route.node != self.node || !observation_valid(&o) {
            return Ok(false);
        }
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !route_current(&mut tx, account, device, route, false)? {
            return Ok(false);
        }
        let (offer, version, manifest) = o
            .offer
            .as_ref()
            .map(|v| {
                (
                    Some(v.id.to_string()),
                    Some(v.version.as_str()),
                    Some(v.manifest_hash.as_str()),
                )
            })
            .unwrap_or((None, None, None));
        tx.execute("INSERT INTO aic_cluster.web_update_observations(device_id,account_id,node_id,generation,fence,binding_hash,offer_id,offer_version,manifest_hash,manual_version)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
            ON CONFLICT(device_id) DO UPDATE SET account_id=EXCLUDED.account_id,node_id=EXCLUDED.node_id,
            generation=EXCLUDED.generation,fence=EXCLUDED.fence,binding_hash=EXCLUDED.binding_hash,offer_id=EXCLUDED.offer_id,
            offer_version=EXCLUDED.offer_version,manifest_hash=EXCLUDED.manifest_hash,manual_version=EXCLUDED.manual_version,observed_at=clock_timestamp()",
            &[&device.to_string(),&account.db(),&route.node.to_string(),&route.generation.to_string(),&route.fence,
              &o.binding_hash.as_slice(),&offer,&version,&manifest,&o.manual_version]).map_err(|e|redact_error(e.into()))?;
        // Installation success requires a strictly newer authenticated
        // connection's exact published release, same durable account/device
        // and binding. Neither Commit nor a closed socket proves success.
        tx.execute("UPDATE aic_cluster.web_update_attempts a SET phase='success',changed_at=clock_timestamp()
           FROM aic_cluster.device_routes r WHERE a.device_id=r.device_id AND a.account_id=r.account_id
           AND r.device_id=$1 AND r.account_id=$2 AND r.node_id=$3 AND r.generation=$4 AND r.fence=$5
           AND r.release_seen_generation=r.generation AND r.release_seen_fence=r.fence
           AND r.release_version=a.target_version AND r.fence>a.fence AND a.binding_hash=$6
           AND a.phase IN('admitting','updating','unknown') AND a.started_at>clock_timestamp()-INTERVAL '420 seconds'",
           &[&device.to_string(),&account.db(),&route.node.to_string(),&route.generation.to_string(),&route.fence,&o.binding_hash.as_slice()]
        ).map_err(|e|redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(true)
    }
    pub(crate) fn web_update_supported(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        Ok(self.client.query_opt("SELECT r.device_id FROM aic_cluster.device_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
            WHERE r.device_id=$1 AND r.account_id=$2 AND r.node_id=$3 AND r.generation=$4 AND r.fence=$5 AND r.ready
             AND r.expires_at>clock_timestamp() AND n.phase='ready' AND n.expires_at>clock_timestamp() AND n.web_update_v1 AND d.revoked=0",
            &[&device.to_string(),&account.db(),&route.node.to_string(),&route.generation.to_string(),&route.fence]).map_err(|e|redact_error(e.into()))?.is_some())
    }
    pub(crate) fn reserve_web_update(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        offer_id: Uuid,
        binding_hash: [u8; 32],
    ) -> Result<Admission> {
        if route.node != self.node || offer_id.is_nil() {
            return Ok(Admission::Unavailable);
        }
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !route_current(&mut tx, account, device, route, true)? {
            return Ok(Admission::Unavailable);
        }
        // The route row lock serializes both local and remotely forwarded
        // requests. A duplicate observes the exact prior attempt; never queues.
        if let Some(r)=tx.query_opt("SELECT offer_id,target_version,phase,started_at>clock_timestamp()-INTERVAL '120 seconds',binding_hash
             FROM aic_cluster.web_update_attempts WHERE account_id=$1 AND device_id=$2 FOR UPDATE",
             &[&account.db(),&device.to_string()]).map_err(|e|redact_error(e.into()))?{
            let previous:String=r.get(0); let v:String=r.get(1);let phase=Phase::parse(&r.get::<_,String>(2))?;
            let active:bool=r.get(3);
            if r.get::<_,Vec<u8>>(4)==binding_hash && previous==offer_id.to_string(){
                let phase=if matches!(phase,Phase::Admitting|Phase::Updating)&&!active{Phase::Unknown}else{phase};
                return Ok(Admission::Existing(v,phase));
            }
            if r.get::<_,Vec<u8>>(4)==binding_hash && matches!(phase,Phase::Admitting|Phase::Updating)&&active{
                return Ok(Admission::Busy);
            }
        }
        let Some(r)=tx.query_opt("SELECT offer_version,manifest_hash FROM aic_cluster.web_update_observations WHERE account_id=$1 AND device_id=$2 AND node_id=$3
            AND generation=$4 AND fence=$5 AND offer_id=$6 AND binding_hash=$7 AND observed_at>clock_timestamp()-INTERVAL '20 seconds'",
            &[&account.db(),&device.to_string(),&route.node.to_string(),&route.generation.to_string(),&route.fence,&offer_id.to_string(),&binding_hash.as_slice()]).map_err(|e|redact_error(e.into()))? else{return Ok(Admission::Unavailable);};
        let v: String = r.get(0);
        let manifest: String = r.get(1);
        if !version(&v) || !manifest_hash(&manifest) {
            return Ok(Admission::Unavailable);
        }
        tx.execute("INSERT INTO aic_cluster.web_update_attempts(device_id,account_id,node_id,generation,fence,binding_hash,offer_id,target_version,manifest_hash,phase)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'admitting')
            ON CONFLICT(device_id) DO UPDATE SET account_id=EXCLUDED.account_id,node_id=EXCLUDED.node_id,generation=EXCLUDED.generation,
            fence=EXCLUDED.fence,binding_hash=EXCLUDED.binding_hash,offer_id=EXCLUDED.offer_id,target_version=EXCLUDED.target_version,manifest_hash=EXCLUDED.manifest_hash,phase='admitting',started_at=clock_timestamp(),changed_at=clock_timestamp()",
            &[&device.to_string(),&account.db(),&route.node.to_string(),&route.generation.to_string(),&route.fence,&binding_hash.as_slice(),&offer_id.to_string(),&v,&manifest]).map_err(|e|redact_error(e.into()))?;
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(Admission::Reserved(v))
    }
    pub(crate) fn web_update_current(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        offer: OfferMetadata,
    ) -> Result<bool> {
        if route.node != self.node {
            return Ok(false);
        }
        let mut tx = self
            .client
            .transaction()
            .map_err(|e| redact_error(e.into()))?;
        if !route_current(&mut tx, account, device, route, false)? {
            return Ok(false);
        }
        let current=tx.query_opt("SELECT offer_id FROM aic_cluster.web_update_attempts WHERE account_id=$1 AND device_id=$2 AND node_id=$3 AND generation=$4 AND fence=$5
            AND offer_id=$6 AND target_version=$7 AND manifest_hash=$8 AND phase IN('admitting','updating') AND started_at>clock_timestamp()-INTERVAL '120 seconds'",
            &[&account.db(),&device.to_string(),&route.node.to_string(),&route.generation.to_string(),&route.fence,&offer.id.to_string(),&offer.version,&offer.manifest_hash]).map_err(|e|redact_error(e.into()))?.is_some();
        tx.commit().map_err(|e| redact_error(e.into()))?;
        Ok(current)
    }
    pub(crate) fn set_web_update_phase(
        &mut self,
        account: AccountId,
        device: Uuid,
        route: Route,
        offer: Uuid,
        phase: Phase,
    ) -> Result<bool> {
        if route.node != self.node
            || !matches!(
                phase,
                Phase::Updating | Phase::Busy | Phase::Rejected | Phase::Unknown
            )
        {
            return Ok(false);
        }
        // A late native result cannot overwrite a newer attempt, an observed
        // success or the terminal state of the exact current attempt.
        let changed=self.client.execute("UPDATE aic_cluster.web_update_attempts SET phase=$7,changed_at=clock_timestamp()
            WHERE account_id=$1 AND device_id=$2 AND node_id=$3 AND generation=$4 AND fence=$5 AND offer_id=$6
              AND phase IN('admitting','updating') AND phase<>$7",
            &[&account.db(),&device.to_string(),&route.node.to_string(),&route.generation.to_string(),&route.fence,&offer.to_string(),&phase.as_str()]).map_err(|e|redact_error(e.into()))?;
        Ok(changed == 1)
    }
    pub(crate) fn account_web_updates(
        &mut self,
        account: AccountId,
    ) -> Result<Vec<(Uuid, UpdateView)>> {
        let rows=self.client.query("SELECT d.id,
            CASE WHEN r.ready AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp() AND n.phase IN('ready','draining') THEN r.node_id END,
            r.generation,r.fence,
            (COALESCE(r.ready,FALSE) AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp()
               AND n.phase='ready' AND n.web_update_v1 AND o.node_id=r.node_id AND o.generation=r.generation AND o.fence=r.fence
               AND o.observed_at>clock_timestamp()-INTERVAL '20 seconds') AS known,
            o.offer_id,o.offer_version,o.manual_version,a.offer_id,a.target_version,
            CASE WHEN a.phase IN('admitting','updating') AND a.started_at>clock_timestamp()-INTERVAL '120 seconds' THEN 'updating'
                 WHEN a.phase IN('admitting','updating') AND a.started_at>clock_timestamp()-INTERVAL '420 seconds' THEN 'unknown'
                 WHEN a.phase='success' AND a.changed_at>clock_timestamp()-INTERVAL '10 seconds' THEN 'success'
                 WHEN a.phase IN('busy','rejected','unknown') AND a.changed_at>clock_timestamp()-INTERVAL '300 seconds' THEN a.phase END, o.binding_hash,a.binding_hash
            FROM aic_relay.devices d LEFT JOIN aic_cluster.device_routes r ON r.device_id=d.id AND r.account_id=d.account_id
            LEFT JOIN aic_cluster.nodes n ON n.id=r.node_id
            LEFT JOIN aic_cluster.web_update_observations o ON o.device_id=d.id AND o.account_id=d.account_id
            LEFT JOIN aic_cluster.web_update_attempts a ON a.device_id=d.id AND a.account_id=d.account_id
               AND (o.binding_hash IS NULL OR a.binding_hash=o.binding_hash)
            WHERE d.account_id=$1 AND d.revoked=0",&[&account.db()]).map_err(|e|redact_error(e.into()))?;
        rows.into_iter()
            .map(|r| {
                let id = Uuid::parse_str(&r.get::<_, String>(0))?;
                let route = r
                    .get::<_, Option<String>>(1)
                    .map(|node| -> Result<Route> {
                        Ok(Route {
                            node: Uuid::parse_str(&node)?,
                            generation: Uuid::parse_str(&r.get::<_, String>(2))?,
                            fence: r.get(3),
                        })
                    })
                    .transpose()?;
                let known = r.get::<_, Option<bool>>(4).unwrap_or(false);
                let offer = if known {
                    r.get::<_, Option<String>>(5)
                        .zip(r.get::<_, Option<String>>(6))
                        .and_then(|(id, v)| {
                            Uuid::parse_str(&id)
                                .ok()
                                .filter(|id| !id.is_nil() && version(&v))
                                .map(|id| json!({"id":id,"version":v}))
                        })
                } else {
                    None
                };
                let manual_version = if known {
                    r.get::<_, Option<String>>(7).filter(|v| version(v))
                } else {
                    None
                };
                let progress = r
                    .get::<_, Option<String>>(8)
                    .zip(r.get::<_, Option<String>>(9))
                    .zip(r.get::<_, Option<String>>(10))
                    .and_then(|((id, v), phase)| {
                        Uuid::parse_str(&id)
                            .ok()
                            .filter(|id| !id.is_nil() && version(&v))
                            .map(|id| json!({"id":id,"version":v,"phase":phase}))
                    });
                Ok((
                    id,
                    UpdateView {
                        route,
                        known,
                        observed_binding: r.get(11),
                        attempt_binding: r.get(12),
                        offer,
                        manual_version,
                        progress,
                    },
                ))
            })
            .collect()
    }
}

#[cfg(test)]
pub(super) fn exercise(
    config: &PostgresConfig,
    account: AccountId,
    other: AccountId,
    device: Uuid,
) -> Result<()> {
    let mut a = Registry::connect(config)?;
    let mut b = Registry::connect(config)?;
    assert!(a.activate()? && b.activate()?);
    // Legacy Windows requires a manual upgrade; observations must not
    // manufacture an automatic offer just because a version is known.
    let legacy = a.claim_pending(account, device, Uuid::new_v4())?.unwrap();
    assert!(a.publish_with_sharing(account, device, legacy, None, Some("v0.3.2".into()))?);
    assert!(a.publish_web_update(
        account,
        device,
        legacy,
        Observation {
            binding_hash: [7; 32],
            offer: None,
            manual_version: Some("v0.3.3".into()),
        },
    )?);
    for node in [&mut a, &mut b] {
        let v = node
            .account_web_updates(account)?
            .into_iter()
            .find(|(id, _)| *id == device)
            .unwrap()
            .1;
        assert!(v.known && v.route == Some(legacy) && v.offer.is_none());
        assert_eq!(v.manual_version.as_deref(), Some("v0.3.3"));
    }
    assert!(matches!(
        a.reserve_web_update(account, device, legacy, Uuid::new_v4(), [7; 32])?,
        Admission::Unavailable
    ));
    assert!(a.release(account, device, legacy)?);

    // A currently capable Windows Agent uses this same exact signed-offer
    // metadata path (the actual native signed integration uses Linux).
    let route = a.claim_pending(account, device, Uuid::new_v4())?.unwrap();
    assert!(a.publish_with_sharing(account, device, route, None, Some("v0.5.1".into()))?);
    let offer = OfferMetadata {
        id: Uuid::new_v4(),
        version: "v0.5.2".into(),
        manifest_hash: "a".repeat(64),
    };
    let obs = Observation {
        binding_hash: [7; 32],
        offer: Some(offer.clone()),
        manual_version: None,
    };
    assert!(a.publish_web_update(account, device, route, obs.clone())?);
    for node in [&mut a, &mut b] {
        let v = node
            .account_web_updates(account)?
            .into_iter()
            .find(|(id, _)| *id == device)
            .unwrap()
            .1;
        assert!(v.known && v.route == Some(route) && v.offer.unwrap()["id"] == json!(offer.id));
        assert!(
            !node
                .account_web_updates(other)?
                .iter()
                .any(|(id, _)| *id == device)
        );
    }
    assert!(a.web_update_supported(account, device, route)?);
    assert!(!b.web_update_supported(other, device, route)?);
    assert!(matches!(
        a.reserve_web_update(account, device, route, Uuid::new_v4(), [7; 32])?,
        Admission::Unavailable
    ));
    assert!(matches!(
        b.reserve_web_update(account, device, route, offer.id, [7; 32])?,
        Admission::Unavailable
    ));
    assert!(matches!(
        a.reserve_web_update(account, device, route, offer.id, [8; 32])?,
        Admission::Unavailable
    ));
    assert!(
        matches!(a.reserve_web_update(account,device,route,offer.id,[7;32])?,Admission::Reserved(v) if v==offer.version)
    );
    assert!(matches!(
        a.reserve_web_update(account, device, route, offer.id, [7; 32])?,
        Admission::Existing(_, Phase::Admitting)
    ));
    assert!(a.web_update_current(account, device, route, offer.clone())?);
    let mut wrong = offer.clone();
    wrong.manifest_hash = "b".repeat(64);
    assert!(!a.web_update_current(account, device, route, wrong)?);
    assert!(a.set_web_update_phase(account, device, route, offer.id, Phase::Updating)?);
    assert!(matches!(
        a.reserve_web_update(account, device, route, offer.id, [7; 32])?,
        Admission::Existing(_, Phase::Updating)
    ));
    assert!(a.release(account, device, route)?);
    let new = b.claim_pending(account, device, Uuid::new_v4())?.unwrap();
    assert!(b.publish_with_sharing(account, device, new, None, Some(offer.version.clone()))?);
    assert!(!a.publish_web_update(account, device, route, obs.clone())?);
    assert!(b.publish_web_update(
        account,
        device,
        new,
        Observation {
            binding_hash: [8; 32],
            offer: None,
            manual_version: None
        }
    )?);
    assert!(b.publish_web_update(
        account,
        device,
        new,
        Observation {
            binding_hash: [7; 32],
            offer: None,
            manual_version: None
        }
    )?);
    for node in [&mut a, &mut b] {
        let v = node
            .account_web_updates(account)?
            .into_iter()
            .find(|(id, _)| *id == device)
            .unwrap()
            .1;
        assert!(v.known && v.offer.is_none() && v.progress.unwrap()["phase"] == "success");
    }
    assert!(!a.set_web_update_phase(account, device, route, offer.id, Phase::Unknown)?);
    b.client.execute(
        "UPDATE aic_cluster.nodes SET web_update_v1=FALSE WHERE id=$1",
        &[&new.node.to_string()],
    )?;
    assert!(!a.web_update_supported(account, device, new)?);
    assert!(
        !a.account_web_updates(account)?
            .into_iter()
            .find(|(id, _)| *id == device)
            .unwrap()
            .1
            .known
    );
    assert!(b.release(account, device, new)?);
    Ok(())
}
