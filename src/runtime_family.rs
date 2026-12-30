//! Current authenticated device generation + OAuth family runtime ownership.
//! Retention is process-memory only and never represents authorization by itself.
use super::*;
use crate::oauth_issuer::TransferGrant;
use ai_commander_protocol::runtime_family::{
    FAMILY_CONTROL_MAX_FRAME, FAMILY_DATA_MAX_FRAME, FAMILY_LEASE_SECS, FAMILY_RENEW_INTERVAL_SECS,
    FamilyLeaseBinding, FamilyOperation, FamilyResumeOffer, FamilyStamp,
    RUNTIME_FAMILY_LEASE_HEADER, RUNTIME_FAMILY_LEASE_VERSION, RuntimeFamilyAuthority,
    RuntimeFamilyFrame as Frame, parse_runtime_family_frame,
};
use std::collections::HashSet;

#[derive(Debug)]
struct TransportLost;
impl std::fmt::Display for TransportLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("family transport interrupted")
    }
}
impl std::error::Error for TransportLost {}
pub(super) fn transport_lost(error: &anyhow::Error) -> bool {
    error.is::<TransportLost>()
}
pub(super) fn transport_error() -> anyhow::Error {
    TransportLost.into()
}
pub(super) fn retryable_close(close: &Option<CloseFrame>) -> bool {
    close
        .as_ref()
        .is_some_and(|frame| matches!(frame.code, 1012 | 1013))
}

const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
const LEASE: Duration = Duration::from_secs(FAMILY_LEASE_SECS);
const RENEW: Duration = Duration::from_secs(FAMILY_RENEW_INTERVAL_SECS);

pub(super) fn negotiated(h: &HeaderMap) -> bool {
    let mut values = h.get_all(RUNTIME_FAMILY_LEASE_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(RUNTIME_FAMILY_LEASE_VERSION)
        && values.next().is_none()
}

pub(super) fn advertise(response: &mut Response) {
    response.headers_mut().insert(
        RUNTIME_FAMILY_LEASE_HEADER,
        axum::http::HeaderValue::from_static(RUNTIME_FAMILY_LEASE_VERSION),
    );
}

fn authority(grant: &TransferGrant) -> RuntimeFamilyAuthority {
    RuntimeFamilyAuthority {
        account_id: grant.account.as_uuid(),
        client_id_digest: RuntimeFamilyAuthority::client_digest(&grant.client_id),
        oauth_family_id: grant.family,
    }
}

fn access(grant: &TransferGrant) -> Access {
    Access {
        scope: Scope::Tenant(grant.account),
        client: Some(grant.client_id.clone()),
        grant: Some(grant.clone()),
        forward_digest: None,
    }
}

struct Lease {
    binding: FamilyLeaseBinding,
    grant: TransferGrant,
    // Cloud's conservative lease bound starts at send, not receive, and
    // only advances after an exact acknowledgement. Native time cannot
    // be extended by an unacknowledged or replayed renewal.
    expires: Instant,
    renew_due: Instant,
    job_issued: u64,
    job_acked: u64,
    renew_issued: u64,
    renew_acked: u64,
    pending_renew: Option<(u64, Instant)>,
    withdraw_sent: Option<Instant>,
    _memory: MemoryReservation,
}
impl Lease {
    fn current(&self, s: &Relay, stamp: &FullRuntimeStamp) -> bool {
        self.withdraw_sent.is_none()
            && self.expires > Instant::now()
            && self.binding.matches(stamp)
            && s.with_current_access(&access(&self.grant), |i| {
                Relay::runtime_caller_current(i, stamp, &access(&self.grant))
            }) == Some(true)
    }
    fn resumable(&self, s: &Relay, stamp: &FullRuntimeStamp, token_hash: &[u8; 32]) -> bool {
        self.withdraw_sent.is_none()
            && self.expires > Instant::now()
            && self
                .binding
                .stamp
                .same_device_grant(&FamilyStamp::from_stamp(stamp))
            && s.with_current_access(&access(&self.grant), |i| {
                bound_full_snapshot(i, stamp.device_id(), token_hash, false).is_some_and(
                    |(scope, _, g)| {
                        scope == Scope::Tenant(self.grant.account)
                            && g == *stamp.access_grant()
                            && i.full_handshake_slots.get(&stamp.device_id())
                                == Some(&(scope, stamp.session_generation()))
                            && i.devices
                                .get(&stamp.device_id())
                                .is_some_and(|d| d.allows(&access(&self.grant)))
                    },
                )
            }) == Some(true)
    }
    fn matches_resume(&self, offer: &FamilyResumeOffer) -> bool {
        self.binding == offer.previous
            && self.job_acked <= offer.last_job_sequence
            && offer.last_job_sequence <= self.job_issued
            && self.renew_acked <= offer.last_renewal_sequence
            && offer.last_renewal_sequence <= self.renew_issued
    }
}

struct Retained {
    generation: Uuid,
    leases: HashMap<Uuid, Lease>,
}

#[derive(Default)]
pub(super) struct Registry {
    retained: Mutex<HashMap<Uuid, Retained>>,
}
impl Registry {
    pub(super) fn retained_live(&self) -> usize {
        let now = Instant::now();
        self.retained
            .lock()
            .unwrap()
            .values()
            .map(|r| r.leases.values().filter(|l| l.expires > now).count())
            .sum()
    }
    fn take(&self, device: Uuid) -> HashMap<Uuid, Lease> {
        self.retained
            .lock()
            .unwrap()
            .remove(&device)
            .map_or_else(HashMap::new, |r| r.leases)
    }
    pub(super) fn forget(&self, device: Uuid) {
        self.retained.lock().unwrap().remove(&device);
    }
    // Presentation only: no device is marked online. Revalidate the exact
    // grant under the existing issuer->relay order, without holding the
    // retained registry or caller's relay guard across that check.
    pub(super) fn annotate(&self, s: &Relay, rows: &mut Value, scope: Scope, mcp: Option<&Access>) {
        let Some(rows) = rows.as_array_mut() else {
            return;
        };
        for row in rows {
            if row["status"] != "offline" {
                continue;
            }
            let Some(id) = row["id"].as_str().and_then(|v| Uuid::parse_str(v).ok()) else {
                continue;
            };
            let candidates: Vec<_> = {
                let entries = self.retained.lock().unwrap();
                entries
                    .get(&id)
                    .into_iter()
                    .flat_map(|r| r.leases.values())
                    .filter(|l| {
                        l.expires > Instant::now()
                            && l.withdraw_sent.is_none()
                            && Scope::Tenant(l.grant.account) == scope
                            && mcp.is_none_or(|caller| caller.grant.as_ref() == Some(&l.grant))
                    })
                    .map(|l| {
                        (
                            l.grant.clone(),
                            l.binding.stamp.access_grant.clone(),
                            l.expires,
                        )
                    })
                    .collect()
            };
            if candidates.into_iter().any(|(grant, binding, expires)| {
                expires > Instant::now()
                    && s.with_current_access(&access(&grant), |i| {
                        i.healthy
                            && i.devices.get(&id).is_some_and(|d| {
                                d.scope == scope
                                    && !d.revoked
                                    && d.conn.is_none()
                                    && d.allows(&access(&grant))
                                    && d.binding.as_ref().and_then(|b| b.access_grant()).as_ref()
                                        == Some(&binding)
                            })
                    }) == Some(true)
            }) {
                row["reconnecting"] = json!(true);
            }
        }
    }

    pub(super) fn retain(
        self: &Arc<Self>,
        s: &Relay,
        stamp: &FullRuntimeStamp,
        mut session: Session,
    ) {
        // Do not retain revoked or expired origin leases, or anything not
        // already established by the current authenticated generation.
        session.leases.retain(|_, l| l.current(s, stamp));
        let Some(deadline) = session.leases.values().map(|l| l.expires).max() else {
            return;
        };
        let device = stamp.device_id();
        let generation = stamp.session_generation();
        self.retained.lock().unwrap().insert(
            device,
            Retained {
                generation,
                leases: session.leases,
            },
        );
        let registry = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            if let Some(registry) = registry.upgrade() {
                let mut entries = registry.retained.lock().unwrap();
                if entries
                    .get(&device)
                    .is_some_and(|r| r.generation == generation)
                {
                    entries.remove(&device);
                }
            }
        });
    }
}

pub(super) struct Session {
    leases: HashMap<Uuid, Lease>,
    open_sequence: u64,
}
impl Session {
    fn empty() -> Self {
        Self {
            leases: HashMap::new(),
            open_sequence: 0,
        }
    }
    pub(super) fn discard_uncertain(&mut self, lease_id: Uuid) {
        // A foreground invocation lost on the transport may have side
        // effects, and the native working family context is not coherent.
        // Never advertise or accept this old lease on the next generation.
        self.leases.remove(&lease_id);
    }
}

async fn send_frame(socket: &mut WebSocket, frame: Frame) -> Result<()> {
    ensure!(frame.valid(), "invalid family frame");
    let max = if frame.is_control() {
        FAMILY_CONTROL_MAX_FRAME
    } else {
        FAMILY_DATA_MAX_FRAME
    };
    let raw = serde_json::to_string(&frame)?;
    ensure!(raw.len() <= max, "family frame bound");
    tokio::time::timeout(CONTROL_TIMEOUT, socket.send(Message::Text(raw.into())))
        .await
        .map_err(|_| TransportLost)?
        .map_err(|_| TransportLost)?;
    Ok(())
}

fn logical_size(value: &impl Serialize) -> Result<()> {
    // Count serialized logical bytes without a second full-size payload
    // allocation; the only full buffer is the actual outbound frame.
    struct Bound(usize);
    impl std::io::Write for Bound {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .filter(|n| *n <= FULL_RUNTIME_MAX_FRAME)
                .ok_or_else(|| std::io::Error::other("logical runtime frame too large"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Bound(0), value)?;
    Ok(())
}
fn parse(raw: &[u8]) -> Result<Frame> {
    parse_runtime_family_frame(raw).map_err(|_| anyhow::anyhow!("invalid family frame"))
}

async fn receive_frame(socket: &mut WebSocket) -> Result<Frame> {
    while let Some(frame) = socket.next().await {
        match frame.map_err(|_| TransportLost)? {
            Message::Text(text) => return parse(text.as_bytes()),
            Message::Ping(p) => socket
                .send(Message::Pong(p))
                .await
                .map_err(|_| TransportLost)?,
            Message::Pong(_) => {}
            Message::Close(close) if retryable_close(&close) => return Err(TransportLost.into()),
            Message::Close(_) => anyhow::bail!("intentional family connection close"),
            _ => anyhow::bail!("unexpected family transport frame"),
        }
    }
    Err(TransportLost.into())
}

pub(super) async fn resume(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    token_hash: &[u8; 32],
) -> Result<Session> {
    // Unknown state after Cloud restart never recreates an accepted lease.
    let mut retained = s.runtime_families.take(stamp.device_id());
    let current = FamilyStamp::from_stamp(stamp);
    let mut session = Session::empty();
    let mut seen_leases = HashSet::new();
    let mut seen_authorities = HashSet::new();
    let mut seen_nonces = HashSet::new();
    let mut seen_reservations = Vec::new();
    let mut sequence = 1u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    tokio::time::timeout_at(deadline, async {
        loop {
            let Frame::ResumeOffer {
                stamp: offered_stamp,
                batch_sequence,
                last,
                offers,
            } = receive_frame(socket).await?
            else {
                anyhow::bail!("expected family resume offer");
            };
            ensure!(
                offered_stamp == current && batch_sequence == sequence,
                "family resume batch mismatch"
            );
            // Exact duplicate detection across batches is bounded by actual
            // host memory, even for stale or rejected peer-provided offers.
            if !offers.is_empty() {
                seen_reservations.push(global_memory_budget().reserve(METADATA_BYTES)?);
            }
            let mut accepted = Vec::new();
            for offer in offers {
                ensure!(
                    seen_leases.insert(offer.previous.lease_id)
                        && seen_authorities.insert(offer.previous.authority.clone())
                        && seen_nonces.insert(offer.next_nonce.clone()),
                    "duplicate family resume tuple"
                );
                let id = offer.previous.lease_id;
                if retained
                    .get(&id)
                    .is_some_and(|l| l.matches_resume(&offer) && l.resumable(s, stamp, token_hash))
                {
                    accepted.push(offer);
                }
            }
            send_frame(
                socket,
                Frame::ResumeDecision {
                    stamp: current.clone(),
                    batch_sequence: sequence,
                    last,
                    accepted: accepted.clone(),
                },
            )
            .await?;
            let Frame::ResumeReady {
                stamp: echoed_stamp,
                batch_sequence,
                last: echoed_last,
                accepted: echoed,
            } = receive_frame(socket).await?
            else {
                anyhow::bail!("expected family resume ready");
            };
            ensure!(
                echoed_stamp == current
                    && batch_sequence == sequence
                    && echoed_last == last
                    && echoed == accepted,
                "family resume ready mismatch"
            );
            for offer in accepted {
                let mut lease = retained
                    .remove(&offer.previous.lease_id)
                    .ok_or_else(|| anyhow::anyhow!("retained family disappeared"))?;
                lease.binding = offer
                    .rebound(&current)
                    .ok_or_else(|| anyhow::anyhow!("invalid family nonce rotation"))?;
                lease.pending_renew = None;
                lease.renew_due = Instant::now();
                lease.job_acked = offer.last_job_sequence;
                lease.renew_acked = offer.last_renewal_sequence;
                session.leases.insert(lease.binding.lease_id, lease);
            }
            if last {
                // A family revoked after its batch decision must not cause
                // unrelated still-authorized siblings to be discarded. The
                // peer is now in its control loop after exact final ready;
                // withdraw only the stale agreed tuple before publishing.
                loop {
                    let mut stale = false;
                    for entry in session.leases.values_mut() {
                        if !entry.resumable(s, stamp, token_hash) {
                            stale = true;
                            entry.withdraw_sent = Some(Instant::now());
                            send_frame(
                                socket,
                                Frame::Withdraw {
                                    lease: entry.binding.clone(),
                                },
                            )
                            .await?;
                        }
                    }
                    if !stale {
                        return Ok(session);
                    }
                    session.quiesce(socket).await?;
                }
            }
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("family resume sequence exhausted"))?;
        }
    })
    .await?
}

pub(super) enum JobResponse {
    Reply(FullRuntimeReply),
    Unavailable,
}

impl Session {
    fn acknowledge(&mut self, frame: Frame) -> Result<Option<Frame>> {
        match frame {
            Frame::Renewed {
                lease,
                renewal_sequence,
            } => {
                let entry = self
                    .leases
                    .get_mut(&lease.lease_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown family renewal"))?;
                let (expected, sent) = entry
                    .pending_renew
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("unsolicited family renewal"))?;
                ensure!(
                    entry.binding == lease && expected == renewal_sequence,
                    "family renewal mismatch"
                );
                entry.renew_acked = renewal_sequence;
                if entry.withdraw_sent.is_none() {
                    entry.expires = sent + LEASE;
                    entry.renew_due = sent + RENEW;
                }
                Ok(None)
            }
            Frame::Withdrawn { lease } => {
                let entry = self
                    .leases
                    .get(&lease.lease_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown family withdrawal"))?;
                ensure!(
                    entry.binding == lease
                        && entry.withdraw_sent.is_some()
                        && entry.pending_renew.is_none(),
                    "family withdrawal mismatch"
                );
                self.leases.remove(&lease.lease_id);
                Ok(None)
            }
            Frame::Unavailable {
                lease,
                operation: FamilyOperation::Renew,
                sequence,
            } => {
                let entry = self
                    .leases
                    .get_mut(&lease.lease_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown family renewal"))?;
                ensure!(
                    entry.binding == lease
                        && entry
                            .pending_renew
                            .is_some_and(|(seq, _)| Some(seq) == sequence),
                    "family renewal mismatch"
                );
                entry.pending_renew = None;
                if entry.withdraw_sent.is_none() {
                    self.leases.remove(&lease.lease_id);
                }
                Ok(None)
            }
            Frame::Unavailable {
                lease,
                operation: FamilyOperation::Withdraw,
                sequence: None,
            } => {
                let entry = self
                    .leases
                    .get(&lease.lease_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown family withdrawal"))?;
                ensure!(
                    entry.binding == lease
                        && entry.withdraw_sent.is_some()
                        && entry.pending_renew.is_none(),
                    "family withdrawal mismatch"
                );
                self.leases.remove(&lease.lease_id);
                Ok(None)
            }
            frame => Ok(Some(frame)),
        }
    }

    pub(super) fn control_text(&mut self, raw: &[u8]) -> Result<bool> {
        let Ok(frame) = parse_runtime_family_frame(raw) else {
            return Ok(false);
        };
        ensure!(
            self.acknowledge(frame)?.is_none(),
            "unexpected family frame outside job/control exchange"
        );
        Ok(true)
    }

    async fn retire(entry: &mut Lease, socket: &mut WebSocket) -> Result<()> {
        if entry.withdraw_sent.is_none() {
            entry.withdraw_sent = Some(Instant::now());
            send_frame(
                socket,
                Frame::Withdraw {
                    lease: entry.binding.clone(),
                },
            )
            .await?;
        }
        Ok(())
    }
    async fn maintain_entry(
        entry: &mut Lease,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
    ) -> Result<()> {
        let now = Instant::now();
        if let Some(sent) = entry.withdraw_sent {
            ensure!(
                now.duration_since(sent) < RENEW,
                "family withdrawal acknowledgement timed out"
            );
            return Ok(());
        }
        if !entry.current(s, stamp) {
            Self::retire(entry, socket).await?;
        } else if let Some((_, sent)) = entry.pending_renew {
            ensure!(
                now.duration_since(sent) < RENEW,
                "family renewal acknowledgement timed out"
            );
        } else if now >= entry.renew_due {
            let sequence = entry
                .renew_issued
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("family renewal sequence exhausted"))?;
            entry.renew_issued = sequence;
            entry.pending_renew = Some((sequence, now));
            send_frame(
                socket,
                Frame::Renew {
                    lease: entry.binding.clone(),
                    renewal_sequence: sequence,
                },
            )
            .await?;
        }
        Ok(())
    }
    pub(super) async fn maintain(
        &mut self,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
    ) -> Result<()> {
        // No issuer or relay mutex crosses socket awaits. At most one
        // renewal and one withdrawal await their exact acknowledgement
        // per resource-admitted family, including during long transfer SHA.
        for entry in self.leases.values_mut() {
            Self::maintain_entry(entry, s, socket, stamp).await?;
        }
        Ok(())
    }

    // Signed update owns a separate strict frame exchange. Drain exact
    // previously issued acknowledgements first; do not renew idle contexts
    // during a prepared update, whose native aggregate busy gate protects
    // all active owner work.
    pub(super) fn has_pending_controls(&self) -> bool {
        self.leases
            .values()
            .any(|entry| entry.pending_renew.is_some() || entry.withdraw_sent.is_some())
    }
    pub(super) async fn quiesce(&mut self, socket: &mut WebSocket) -> Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.has_pending_controls() {
            let frame = tokio::time::timeout_at(deadline, receive_frame(socket)).await??;
            ensure!(
                self.acknowledge(frame)?.is_none(),
                "unexpected family control before update"
            );
        }
        Ok(())
    }

    // Before sending a new tool request, verify that actual captured MCP
    // family and device authority still exist. Capacity refusal never sends
    // an unscoped fallback. The caller has not yet marked the tool executing.
    pub(super) fn allocate_open_sequence(&mut self) -> Result<u64> {
        let sequence = self
            .open_sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("family open sequence exhausted"))?;
        self.open_sequence = sequence;
        Ok(sequence)
    }

    pub(super) async fn open(
        &mut self,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
        caller: &Access,
        existing_only: bool,
    ) -> Result<Option<Uuid>> {
        let Some(grant) = caller.grant.clone() else {
            return Ok(None);
        };
        if caller.scope != Scope::Tenant(grant.account)
            || caller.client_id() != Some(grant.client_id.as_str())
            || s.with_current_access(caller, |i| Relay::runtime_caller_current(i, stamp, caller))
                != Some(true)
        {
            return Ok(None);
        }
        let auth = authority(&grant);
        if let Some(id) = self
            .leases
            .values()
            .find(|entry| entry.binding.authority == auth)
            .map(|entry| entry.binding.lease_id)
        {
            // Ordinary calls check only their own lease, not every sibling's
            // durable family. The periodic loop maintains other contexts.
            let entry = self
                .leases
                .get_mut(&id)
                .ok_or_else(|| anyhow::anyhow!("family lease unavailable"))?;
            Self::maintain_entry(entry, s, socket, stamp).await?;
            // If a renewal is already in flight beside an expiring lease,
            // consume its exact acknowledgement before new admission.
            let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
            while self.leases.get(&id).is_some_and(|entry| {
                entry.pending_renew.is_some()
                    && entry.expires <= Instant::now() + Duration::from_secs(8)
                    && entry.withdraw_sent.is_none()
            }) {
                let frame = tokio::time::timeout_at(deadline, receive_frame(socket)).await??;
                ensure!(
                    self.acknowledge(frame)?.is_none(),
                    "unexpected family control while awaiting renewal"
                );
            }
            return Ok(self
                .leases
                .get(&id)
                .filter(|entry| {
                    entry.current(s, stamp)
                        && entry.expires > Instant::now() + Duration::from_secs(8)
                })
                .map(|_| id));
        }
        if existing_only {
            return Ok(None);
        }
        let Ok(memory) = global_memory_budget().reserve(METADATA_BYTES) else {
            return Ok(None);
        };
        let sequence = self.allocate_open_sequence()?;
        let id = Uuid::new_v4();
        let current = FamilyStamp::from_stamp(stamp);
        let sent = Instant::now();
        send_frame(
            socket,
            Frame::Open {
                stamp: current.clone(),
                authority: auth.clone(),
                lease_id: id,
                open_sequence: sequence,
            },
        )
        .await?;
        let deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
        loop {
            let frame = tokio::time::timeout_at(deadline, receive_frame(socket)).await??;
            let Some(frame) = self.acknowledge(frame)? else {
                continue;
            };
            match frame {
                Frame::Opened {
                    lease,
                    open_sequence,
                } => {
                    ensure!(
                        lease.matches(stamp)
                            && lease.authority == auth
                            && lease.lease_id == id
                            && open_sequence == sequence,
                        "family open mismatch"
                    );
                    let entry = Lease {
                        binding: lease,
                        grant,
                        expires: sent + LEASE,
                        renew_due: sent + RENEW,
                        job_issued: 0,
                        job_acked: 0,
                        renew_issued: 0,
                        renew_acked: 0,
                        pending_renew: None,
                        withdraw_sent: None,
                        _memory: memory,
                    };
                    let live = entry.current(s, stamp);
                    self.leases.insert(id, entry);
                    if !live {
                        let entry = self
                            .leases
                            .get_mut(&id)
                            .ok_or_else(|| anyhow::anyhow!("family lease unavailable"))?;
                        Self::maintain_entry(entry, s, socket, stamp).await?;
                        return Ok(None);
                    }
                    return Ok(Some(id));
                }
                Frame::OpenRejected {
                    stamp: echoed,
                    authority: echoed_auth,
                    lease_id,
                    open_sequence,
                    ..
                } if echoed == current
                    && echoed_auth == auth
                    && lease_id == id
                    && open_sequence == sequence =>
                {
                    return Ok(None);
                }
                _ => anyhow::bail!("unexpected family open acknowledgement"),
            }
        }
    }

    pub(super) async fn job(
        &mut self,
        s: &Relay,
        stamp: &FullRuntimeStamp,
        socket: &mut WebSocket,
        lease_id: Uuid,
        job: FullRuntimeJob,
    ) -> Result<JobResponse> {
        let id = job.id;
        let entry = self
            .leases
            .get_mut(&lease_id)
            .ok_or_else(|| anyhow::anyhow!("family lease unavailable"))?;
        ensure!(
            entry.withdraw_sent.is_none() && entry.expires > Instant::now(),
            "family lease unavailable"
        );
        let sequence = entry
            .job_issued
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("family job sequence exhausted"))?;
        entry.job_issued = sequence;
        let binding = entry.binding.clone();
        // The inner logical job remains at the existing transport bound.
        logical_size(&job)?;
        send_frame(
            socket,
            Frame::Job {
                lease: binding.clone(),
                job_sequence: sequence,
                job,
            },
        )
        .await?;
        let mut authority_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        );
        loop {
            let frame = tokio::select! {
                _=authority_tick.tick()=>{
                    // Native dispatch is independently cancellable. A live
                    // revoke during a synchronous request retires exactly
                    // this family without waiting for the foreground reply.
                    if let Some(entry)=self.leases.get_mut(&lease_id) { Self::maintain_entry(entry,s,socket,stamp).await?; }
                    continue;
                }
                frame=receive_frame(socket)=>frame?,
            };
            let Some(frame) = self.acknowledge(frame)? else {
                continue;
            };
            match frame {
                Frame::Reply {
                    lease,
                    job_sequence,
                    reply,
                } => {
                    ensure!(
                        lease == binding
                            && job_sequence == sequence
                            && binding.stamp.matches_reply(id, &reply),
                        "family reply mismatch"
                    );
                    logical_size(&reply)?;
                    // An exact reply can race the already-issued withdrawal
                    // on the same transport. Never return stale payload or
                    // close unrelated siblings merely because that expected
                    // command finished first. Keep its one outstanding
                    // withdrawal/renew acknowledgement until exact cleanup.
                    let Some(entry) = self.leases.get_mut(&lease_id) else {
                        return Ok(JobResponse::Unavailable);
                    };
                    ensure!(entry.binding == binding, "family reply binding disappeared");
                    entry.job_acked = sequence;
                    if !entry.current(s, stamp) {
                        Self::retire(entry, socket).await?;
                        return Ok(JobResponse::Unavailable);
                    }
                    return Ok(JobResponse::Reply(reply));
                }
                Frame::Unavailable {
                    lease,
                    operation: FamilyOperation::Job,
                    sequence: Some(echoed),
                } if lease == binding && echoed == sequence => {
                    if let Some(entry) = self.leases.get_mut(&lease_id) {
                        ensure!(
                            entry.binding == binding,
                            "family unavailable binding mismatch"
                        );
                        entry.job_acked = sequence;
                        Self::retire(entry, socket).await?;
                    }
                    return Ok(JobResponse::Unavailable);
                }
                _ => anyhow::bail!("unexpected family job reply"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lease() -> Lease {
        let grant = TransferGrant {
            account: AccountId::new(),
            client_id: "synthetic-client".into(),
            family: Uuid::new_v4(),
        };
        let binding = FamilyLeaseBinding {
            stamp: FamilyStamp {
                device_id: Uuid::new_v4(),
                access_grant: AccessGrant::new(
                    crate::wire::AccessMode::FullCurrentAccountV1,
                    Uuid::new_v4(),
                    1,
                    "ab".repeat(32),
                )
                .unwrap(),
                session_generation: Uuid::new_v4(),
            },
            authority: authority(&grant),
            lease_id: Uuid::new_v4(),
            retention_nonce: secret(),
        };
        let now = Instant::now();
        Lease {
            binding,
            grant,
            expires: now + LEASE,
            renew_due: now + RENEW,
            job_issued: 8,
            job_acked: 6,
            renew_issued: 4,
            renew_acked: 3,
            pending_renew: None,
            withdraw_sent: None,
            _memory: global_memory_budget().reserve(METADATA_BYTES).unwrap(),
        }
    }
    #[test]
    fn resume_requires_exact_native_nonce_origin_and_issued_high_waters() {
        let l = lease();
        let mut offer = FamilyResumeOffer {
            previous: l.binding.clone(),
            next_nonce: secret(),
            last_job_sequence: 7,
            last_renewal_sequence: 4,
        };
        assert!(l.matches_resume(&offer));
        offer.last_job_sequence = 5;
        assert!(!l.matches_resume(&offer));
        offer.last_job_sequence = 9;
        assert!(!l.matches_resume(&offer));
        offer.last_job_sequence = 8;
        offer.last_renewal_sequence = 2;
        assert!(!l.matches_resume(&offer));
        offer.last_renewal_sequence = 5;
        assert!(!l.matches_resume(&offer));
        offer.last_renewal_sequence = 4;
        offer.previous.retention_nonce = secret();
        assert!(!l.matches_resume(&offer));
        offer.previous = l.binding.clone();
        offer.previous.authority.oauth_family_id = Uuid::new_v4();
        assert!(!l.matches_resume(&offer));
        offer.previous = l.binding.clone();
        offer.previous.authority.client_id_digest =
            RuntimeFamilyAuthority::client_digest("foreign-client");
        assert!(!l.matches_resume(&offer));
    }
    #[test]
    fn exact_ack_advances_once_and_withdrawn_family_does_not_extend_or_affect_sibling() {
        let mut session = Session::empty();
        let mut l = lease();
        let sibling = lease();
        let sibling_id = sibling.binding.lease_id;
        let id = l.binding.lease_id;
        let binding = l.binding.clone();
        let sent = Instant::now();
        l.expires = sent + Duration::from_secs(15);
        l.pending_renew = Some((4, sent));
        session.leases.insert(id, l);
        session.leases.insert(sibling_id, sibling);
        assert!(
            session
                .acknowledge(Frame::Renewed {
                    lease: binding.clone(),
                    renewal_sequence: 4
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(session.leases[&id].expires, sent + LEASE);
        assert!(
            session
                .acknowledge(Frame::Renewed {
                    lease: binding.clone(),
                    renewal_sequence: 4
                })
                .is_err()
        );
        let expires = session.leases[&id].expires;
        let entry = session.leases.get_mut(&id).unwrap();
        entry.pending_renew = Some((5, sent + Duration::from_secs(1)));
        entry.withdraw_sent = Some(sent);
        assert!(
            session
                .acknowledge(Frame::Renewed {
                    lease: binding.clone(),
                    renewal_sequence: 5
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(session.leases[&id].expires, expires);
        assert!(
            session
                .acknowledge(Frame::Withdrawn { lease: binding })
                .unwrap()
                .is_none()
        );
        assert!(!session.leases.contains_key(&id));
        assert!(session.leases.contains_key(&sibling_id));
    }
    #[test]
    fn uncertain_foreground_discards_only_exact_family_candidate() {
        let mut session = Session::empty();
        let working = lease();
        let sibling = lease();
        let working_id = working.binding.lease_id;
        let sibling_id = sibling.binding.lease_id;
        session.leases.insert(working_id, working);
        session.leases.insert(sibling_id, sibling);
        session.discard_uncertain(working_id);
        assert!(!session.leases.contains_key(&working_id));
        assert!(session.leases.contains_key(&sibling_id));
    }

    #[test]
    fn only_exact_retryable_close_codes_retain_and_header_requires_singleton() {
        assert!(!retryable_close(&None));
        assert!(!retryable_close(&Some(CloseFrame {
            code: 1000,
            reason: "".into()
        })));
        assert!(!retryable_close(&Some(CloseFrame {
            code: CLOSE_REVOKED,
            reason: "".into()
        })));
        assert!(retryable_close(&Some(CloseFrame {
            code: 1012,
            reason: "".into()
        })));
        let mut h = HeaderMap::new();
        assert!(!negotiated(&h));
        h.insert(
            RUNTIME_FAMILY_LEASE_HEADER,
            axum::http::HeaderValue::from_static(RUNTIME_FAMILY_LEASE_VERSION),
        );
        assert!(negotiated(&h));
        h.append(
            RUNTIME_FAMILY_LEASE_HEADER,
            axum::http::HeaderValue::from_static(RUNTIME_FAMILY_LEASE_VERSION),
        );
        assert!(!negotiated(&h));
    }
}
