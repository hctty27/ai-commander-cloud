//! Planned drain only. The original command is never replayed; its immutable
//! terminal record and OAuth/device authority fence remain the source of truth.
use super::*;
use crate::call_results::RESULT_IDLE;
use crate::resources;
use crate::storage::cluster_retained_results::{Offer, Ticket};
use axum::{
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use sha2::{Digest, Sha256};

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl Relay {
    pub(crate) fn cluster_operator_authority_ready(&self) -> bool {
        self.tenant
            && self.cluster.is_some()
            && self.pairing_issuer.is_some()
            && self.oauth.is_some()
            && self.admin_session.is_some()
    }

    fn handoff_authority(
        &self,
        account: AccountId,
        id: Uuid,
        device: Uuid,
    ) -> Option<ResultAuthority> {
        let call = {
            let mut i = self.inner.lock().ok()?;
            if !i.refresh_cluster_device(account, device).ok()? {
                return None;
            }
            i.call(Scope::Tenant(account), id).ok().flatten()?
        };
        if !call.ephemeral_result
            || !call.terminal()
            || call.device != device
            || call.outcome_uncertain
        {
            return None;
        }
        let authority = Self::result_authority(&call)?;
        let grant = self
            .pairing_issuer
            .as_ref()?
            .current_result_grant(account, &authority.origin)
            .ok()
            .flatten()?;
        let access = Access {
            scope: Scope::Tenant(account),
            client: Some(grant.client_id.clone()),
            grant: Some(grant),
            forward_digest: None,
        };
        self.with_current_access(&access, |i| {
            let current = Self::authorized_call(i, id, &access, true).ok()?;
            if !current.terminal() || !current.ephemeral_result || current.outcome_uncertain {
                return None;
            }
            Self::result_authority(&current).filter(|current| current == &authority)
        })
        .flatten()
    }

    // Caller holds only the exact cache gate. A peer crash cannot steal
    // the source copy retained after an unconfirmed ACK.
    pub(super) async fn recover_retained_source(&self, account: AccountId, id: Uuid) -> bool {
        let Some(cluster) = self.cluster.as_ref() else {
            return false;
        };
        let Some((authority, attempt, expires)) = self.result_cache.pending_move(id) else {
            return false;
        };
        if authority.account != account {
            return false;
        }
        let ttl = expires
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(RESULT_IDLE.as_millis()) as i64;
        if matches!(
            cluster
                .recover_result_handoff(account, id, attempt.id, token_hash(&attempt.token), ttl)
                .await,
            Ok(true)
        ) {
            self.result_cache.clear_move(id, attempt.id);
            return true;
        }
        false
    }

    pub(crate) async fn cluster_migrate_results(&self, peer: Uuid) {
        let Some(cluster) = self.cluster.as_ref() else {
            return;
        };
        if !self.cluster_operator_authority_ready() {
            eprintln!("cluster retained result stage=operator_authority_unavailable");
            return;
        }
        let eligible = matches!(cluster.retained_result_peer(peer).await, Ok(true));
        let mut stages = std::collections::BTreeSet::new();
        // Run a bounded batch on the serialized local operator request; a
        // timed-out HTTP/CAS never releases its source entry.
        let timed=tokio::time::timeout(Duration::from_secs(8),async{
            for id in self.result_cache.candidates(32){
                let _gate=self.result_cache.gate(id).await;
                if let Some((authority,old,_))=self.result_cache.pending_move(id){
                    if matches!(cluster.peer_live(old.peer).await,Ok(false)){
                        let _=self.recover_retained_source(authority.account,id).await;
                    }
                }
                if !eligible {stages.insert("peer_unavailable");continue;}
                let Some(snapshot)=self.result_cache.snapshot_move(id,peer) else{continue;};
                // A definitively ended original OAuth family cannot ever
                // read this payload again. Drop only after a successful
                // authoritative query, never on a DB/transport error.
                if self.pairing_issuer.as_ref().is_some_and(|issuer|
                    matches!(issuer.current_result_grant(snapshot.authority.account,&snapshot.authority.origin),Ok(None))) {
                    self.result_cache.remove_exact(id,&snapshot.data);
                    continue;
                }
                if self.handoff_authority(snapshot.authority.account,id,snapshot.authority.device).as_ref()!=Some(&snapshot.authority){stages.insert("source_authority_unavailable");continue;}
                let Ok((bytes,_working))=snapshot.data.export() else{stages.insert("export_unavailable");continue;};
                let payload_hash:[u8;32]=Sha256::digest(&bytes).into();
                let Ok(authority_hash)=snapshot.authority.digest() else{stages.insert("authority_digest_unavailable");continue;};
                let ttl_ms=snapshot.expires.saturating_duration_since(Instant::now()).as_millis().min(RESULT_IDLE.as_millis()) as i64;
                if ttl_ms==0 {continue;}
                let offer=Offer{id,account:snapshot.authority.account,device:snapshot.authority.device,
                    attempt:snapshot.attempt.id,target:peer,token_hash:token_hash(&snapshot.attempt.token),
                    authority_hash,payload_hash,size:bytes.len() as i64,ttl_ms};
                let Ok(Some(addr))=cluster.prepare_result_offer(offer,snapshot.expires).await else{stages.insert("offer_unavailable");continue;};
                let ack=cluster.send_retained_result(addr,id,snapshot.attempt.id,&snapshot.attempt.token,bytes).await;
                if !matches!(ack,Ok(digest) if digest==payload_hash){stages.insert("peer_ack_unavailable");continue;}
                if matches!(cluster.result_owner(snapshot.authority.account,id).await,Ok(Some((device,route))) if device==snapshot.authority.device && route.node==peer){
                    self.result_cache.remove_exact(id,&snapshot.data);
                } else { stages.insert("owner_unconfirmed"); }
            }
        }).await;
        if timed.is_err() {
            stages.insert("batch_timeout");
        }
        for stage in stages {
            eprintln!("cluster retained result stage={stage}");
        }
    }
}

pub(super) fn routes() -> Router<Relay> {
    Router::new().route("/internal/retained-result/{id}/{attempt}", post(receive))
}
fn denied() -> Response {
    StatusCode::NOT_FOUND.into_response()
}
fn denied_authenticated(stage: &'static str) -> Response {
    eprintln!("cluster retained result stage={stage}");
    denied()
}
fn exact_token(headers: &HeaderMap) -> Option<&str> {
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1 {
        return None;
    }
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .filter(|v| {
            v.len() >= 32
                && v.len() <= 128
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}
async fn receive(
    State(relay): State<Relay>,
    Path((id, attempt)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(cluster) = relay.cluster.as_ref() else {
        return denied();
    };
    let Some(token) = exact_token(&headers) else {
        return denied();
    };
    let hash = token_hash(token);
    let Some(_guard) = cluster.admit(crate::storage::ClusterWork::Transfer) else {
        return denied();
    };
    let query_started = Instant::now();
    let Ok(Some(ticket)) = cluster.read_result_ticket(id, attempt, hash).await else {
        return denied();
    };
    if ticket.size == 0 || ticket.size > MAX_RESULT_BYTES {
        return denied_authenticated("receiver_size");
    }
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        != Some(ticket.size)
    {
        return denied_authenticated("receiver_content_length");
    }
    let Some(authority) = relay.handoff_authority(ticket.account, id, ticket.device) else {
        return denied_authenticated("receiver_authority_unavailable");
    };
    if !matches!(authority.digest(),Ok(digest) if digest==ticket.authority_hash) {
        return denied_authenticated("receiver_authority_mismatch");
    }
    // Exact bounded allocation, before reading untrusted body data.
    let Ok(_working) = resources::global_memory_budget().reserve(
        (ticket.size as u64)
            .saturating_mul(4)
            .saturating_add(resources::METADATA_BYTES),
    ) else {
        return denied_authenticated("receiver_memory_budget");
    };
    let Ok(Ok(bytes)) =
        tokio::time::timeout(Duration::from_secs(5), to_bytes(body, ticket.size)).await
    else {
        return denied_authenticated("receiver_body_unavailable");
    };
    if bytes.len() != ticket.size || <[u8; 32]>::from(Sha256::digest(&bytes)) != ticket.payload_hash
    {
        return denied_authenticated("receiver_checksum_mismatch");
    }
    let deadline = query_started + Duration::from_millis(ticket.ttl_ms);
    if deadline <= Instant::now() {
        return denied();
    }
    // Recheck exact authority after the bounded stream, before staging.
    if relay
        .handoff_authority(ticket.account, id, ticket.device)
        .as_ref()
        != Some(&authority)
    {
        return denied();
    }
    // A retry after a lost ACK may only acknowledge the exact still-resident
    // payload. A committed ticket can never resurrect an expired entry.
    let _gate = relay.result_cache.gate(id).await;
    if let Some(current) = relay.result_cache.lookup_received(id, &authority, attempt) {
        if !matches!(relay.result_cache.lookup_received(id,&authority,attempt),Some(data) if Arc::ptr_eq(&current,&data))
            || !matches!(current.checksum(),Ok(digest) if digest==ticket.payload_hash)
        {
            return denied();
        }
        return ack_if_committed(cluster, id, attempt, hash, &ticket).await;
    }
    if ticket.committed {
        return denied();
    }
    // A newer ticket confirms the old uncommitted stage never became the
    // owner; discard it so an authorized source read can retry with refreshed TTL.
    if !matches!(cluster.read_result_ticket(id,attempt,hash).await,Ok(Some(t)) if !t.committed) {
        return denied();
    }
    relay
        .result_cache
        .discard_stale_received(id, &authority, attempt);
    // Source originally staged valid MCP JSON; ensure exact syntactic
    // representation without accepting an oversized or malformed cache.
    if serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err() {
        return denied();
    }
    let data = if authority.binding.as_ref().is_some_and(|b| b.is_android()) {
        PreparedResult::stage_memory_only(bytes.to_vec())
    } else {
        PreparedResult::stage(bytes.to_vec())
    };
    let Some(data) = data else {
        return denied();
    };
    let Some(staged) = relay
        .result_cache
        .insert_received(id, authority, data, deadline, attempt)
    else {
        return denied();
    };
    let committed = cluster.commit_result_ticket(id, attempt, hash).await;
    match committed {
        Ok(true) => (StatusCode::OK, ticket.payload_hash.to_vec()).into_response(),
        Ok(false) => {
            relay.result_cache.remove_exact(id, &staged);
            denied()
        }
        // Unknown DB outcome: retain the bounded stage until expiration. It
        // is inaccessible unless the exact durable ownership CAS committed.
        Err(_) => denied(),
    }
}
async fn ack_if_committed(
    cluster: &crate::storage::cluster_runtime::Runtime,
    id: Uuid,
    attempt: Uuid,
    hash: [u8; 32],
    ticket: &Ticket,
) -> Response {
    if matches!(
        cluster.commit_result_ticket(id, attempt, hash).await,
        Ok(true)
    ) {
        (StatusCode::OK, ticket.payload_hash.to_vec()).into_response()
    } else {
        denied()
    }
}
