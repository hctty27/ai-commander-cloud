//! Memory-only delegated call results. Neither a call ID nor a retained
//! payload represents execution authority. Every publish/read is fenced by
//! the exact current OAuth family, local receipt, member and device generation.
use super::*;
use std::io::{self, Write};
use tokio::sync::Notify;

const PENDING_TTL: Duration = Duration::from_secs(120);
const READY_TTL: Duration = Duration::from_secs(600);
const SHORT_WAIT: Duration = Duration::from_millis(500);
// An immediate forwarded reply previously had no retrievable cache. Keep a
// short recovery grace only for a lost response; deferred results keep READY_TTL.
const IMMEDIATE_RECOVERY: Duration = Duration::from_secs(30);
const UNKNOWN: &str = "unknown or expired call_id";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::relay) enum Outcome {
    Completed,
    Failed,
    Denied,
    Revoked,
    Interrupted,
}
impl Outcome {
    pub(in crate::relay) fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Revoked => "revoked",
            Self::Interrupted => "interrupted",
        }
    }
}
pub(in crate::relay) struct Completion {
    pub value: Value,
    pub outcome: Outcome,
    pub uncertain: bool,
}

/// Count before allocating serialized bytes. Never spill shared output to
/// disk, and never reserve unbounded or caller-reported payload capacity.
#[derive(Default)]
struct Count(usize);
impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .filter(|n| *n <= MAX_RESULT_BYTES)
            .ok_or_else(|| io::Error::other("delegated result exceeds bound"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct Payload {
    bytes: Vec<u8>,
    _capacity: MemoryReservation,
    _overflow: Option<MemoryReservation>,
}
impl Payload {
    fn stage(value: &Value) -> Option<Arc<Self>> {
        if !value.is_object() {
            return None;
        }
        let mut count = Count::default();
        serde_json::to_writer(&mut count, value).ok()?;
        let budget = global_memory_budget();
        let capacity = budget.reserve(count.0 as u64).ok()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(count.0).ok()?;
        let overflow = if bytes.capacity() > count.0 {
            Some(budget.reserve((bytes.capacity() - count.0) as u64).ok()?)
        } else {
            None
        };
        serde_json::to_writer(&mut bytes, value).ok()?;
        if bytes.len() != count.0 {
            return None;
        }
        Some(Arc::new(Self {
            bytes,
            _capacity: capacity,
            _overflow: overflow,
        }))
    }

    // Decode outside the authority/registry locks. Reserve headroom for
    // JSON representation plus the compatible MCP polling projection.
    fn read(&self) -> Option<(Value, MemoryReservation)> {
        let memory = global_memory_budget()
            .reserve(
                (self.bytes.len() as u64)
                    .saturating_mul(24)
                    .saturating_add(METADATA_BYTES),
            )
            .ok()?;
        Some((serde_json::from_slice(&self.bytes).ok()?, memory))
    }
}

enum State {
    Pending {
        deadline: Instant,
    },
    Ready {
        deadline: Instant,
        outcome: Outcome,
        uncertain: bool,
        data: Option<Arc<Payload>>,
    },
    Removed,
}
impl State {
    fn deadline(&self) -> Option<Instant> {
        match self {
            Self::Pending { deadline } | Self::Ready { deadline, .. } => Some(*deadline),
            Self::Removed => None,
        }
    }
}
#[derive(Clone)]
enum Snapshot {
    Pending,
    Ready {
        outcome: Outcome,
        uncertain: bool,
        data: Option<Arc<Payload>>,
    },
}
impl Snapshot {
    fn of(state: &State, now: Instant) -> Option<Self> {
        if state.deadline().is_none_or(|deadline| deadline <= now) {
            return None;
        }
        match state {
            State::Pending { .. } => Some(Self::Pending),
            State::Ready {
                outcome,
                uncertain,
                data,
                ..
            } => Some(Self::Ready {
                outcome: *outcome,
                uncertain: *uncertain,
                data: data.clone(),
            }),
            State::Removed => None,
        }
    }
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Pending, Self::Pending) => true,
            (
                Self::Ready {
                    outcome: a,
                    uncertain: ua,
                    data: da,
                },
                Self::Ready {
                    outcome: b,
                    uncertain: ub,
                    data: db,
                },
            ) => {
                a == b
                    && ua == ub
                    && match (da, db) {
                        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                        (None, None) => true,
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

pub(in crate::relay) struct Entry {
    id: Uuid,
    actor: TransferGrant,
    access: MemberDeviceAccess,
    stamp: FullRuntimeStamp,
    state: Mutex<State>,
    changed: Arc<Notify>,
    immediate_recovery: std::sync::atomic::AtomicBool,
    _metadata: MemoryReservation,
}
impl Entry {
    fn matches_access(&self, caller: &Access) -> bool {
        caller.scope == Scope::Tenant(self.actor.account)
            && caller.client_id() == Some(self.actor.client_id.as_str())
            && caller.grant.as_ref() == Some(&self.actor)
    }
    // Called under registry lock. Purge also invalidates an entry held by a
    // running dispatcher or waiting HTTP request; no stale payload remains.
    fn invalidate(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = State::Removed;
        self.changed.notify_waiters();
    }
}

#[derive(Default)]
pub(in crate::relay) struct Registry {
    rows: Mutex<HashMap<Uuid, Arc<Entry>>>,
}
impl Registry {
    pub(in crate::relay) fn create(
        self: &Arc<Self>,
        id: Uuid,
        actor: TransferGrant,
        access: MemberDeviceAccess,
        stamp: FullRuntimeStamp,
    ) -> Result<Arc<Entry>> {
        ensure!(
            !id.is_nil()
                && !actor.family.is_nil()
                && !actor.client_id.is_empty()
                && actor.account != access.owner
                && !access.member_epoch.is_nil()
                && access.space.id == access.consent.space_id
                && access.owner.as_uuid() == access.consent.owner_account_id
                && access
                    .consent
                    .matches_device(&FamilyStamp::from_stamp(&stamp)),
            "invalid delegated call identity"
        );
        let handle = tokio::runtime::Handle::try_current()?;
        let metadata = global_memory_budget().reserve(
            METADATA_BYTES
                .saturating_add(actor.client_id.len() as u64)
                .saturating_add(access.space.name.len() as u64),
        )?;
        let entry = Arc::new(Entry {
            id,
            actor,
            access,
            stamp,
            state: Mutex::new(State::Pending {
                deadline: Instant::now() + PENDING_TTL,
            }),
            changed: Arc::new(Notify::new()),
            immediate_recovery: std::sync::atomic::AtomicBool::new(false),
            _metadata: metadata,
        });
        {
            let mut rows = self
                .rows
                .lock()
                .map_err(|_| anyhow::anyhow!("shared results unavailable"))?;
            ensure!(!rows.contains_key(&id), "duplicate delegated call");
            rows.insert(id, entry.clone());
        }
        // One bounded expiry waiter per admitted entry. It holds only weak
        // registry identity and a notifier, not retained output or authority.
        // Purge wakes it immediately. Notifications are armed before checking
        // the registry to avoid a lost completion/withdrawal wakeup.
        let weak = Arc::downgrade(self);
        let exact = Arc::downgrade(&entry);
        let changed = entry.changed.clone();
        handle.spawn(async move {
            loop {
                let notified = changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let deadline = match (weak.upgrade(), exact.upgrade()) {
                    (Some(registry), Some(current)) => match registry.deadline_or_purge(&current) {
                        Some(deadline) => deadline,
                        None => return,
                    },
                    _ => return,
                };
                tokio::select! {
                    _ = &mut notified => {},
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {},
                }
            }
        });
        Ok(entry)
    }

    fn deadline_or_purge(&self, expected: &Arc<Entry>) -> Option<Instant> {
        let mut rows = self.rows.lock().ok()?;
        let entry = rows.get(&expected.id)?;
        if !Arc::ptr_eq(entry, expected) {
            return None;
        }
        let deadline = entry.state.lock().ok()?.deadline();
        if deadline.is_none_or(|d| d <= Instant::now()) {
            if let Some(entry) = rows.remove(&expected.id) {
                entry.invalidate();
            }
            None
        } else {
            deadline
        }
    }
    fn snapshot(&self, entry: &Arc<Entry>) -> Option<Snapshot> {
        let rows = self.rows.lock().ok()?;
        if !rows.get(&entry.id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            return None;
        }
        let state = entry.state.lock().ok()?;
        Snapshot::of(&state, Instant::now())
    }

    /// The dispatcher can check this before admission; a queued operation
    /// that lost its result identity due to TTL/purge must not begin.
    pub(in crate::relay) fn is_pending(&self, entry: &Arc<Entry>) -> bool {
        matches!(self.snapshot(entry), Some(Snapshot::Pending))
    }

    /// Execute the synchronous socket admission while the exact pending
    /// reservation is pinned. Caller must already hold the authority fence;
    /// never acquire an issuer or relay lock from this callback.
    pub(in crate::relay) fn while_pending<T>(
        &self,
        entry: &Arc<Entry>,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        let rows = self
            .rows
            .lock()
            .map_err(|_| anyhow::anyhow!("shared results unavailable"))?;
        if !rows.get(&entry.id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            return Ok(None);
        }
        let state = entry
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("shared result unavailable"))?;
        if !matches!(&*state, State::Pending { deadline } if *deadline > Instant::now()) {
            return Ok(None);
        }
        operation().map(Some)
    }

    /// Discard only this exact captured entry, not another call or an
    /// unrelated member/device. No authority lock is acquired here.
    pub(in crate::relay) fn discard(&self, entry: &Arc<Entry>) {
        if let Ok(mut rows) = self.rows.lock() {
            if rows.get(&entry.id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
                rows.remove(&entry.id);
                entry.invalidate();
            }
        }
    }

    // Only call this while the exact authority fence is held. The state is
    // immutable after first publication. No registry lock ever enters a
    // relay/issuer/store lock; the sole nested order is fence -> registry.
    fn publish(
        &self,
        entry: &Arc<Entry>,
        outcome: Outcome,
        uncertain: bool,
        data: Option<Arc<Payload>>,
    ) -> bool {
        let Ok(rows) = self.rows.lock() else {
            return false;
        };
        if !rows.get(&entry.id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            return false;
        }
        let Ok(mut state) = entry.state.lock() else {
            return false;
        };
        if !matches!(&*state, State::Pending { deadline } if *deadline > Instant::now()) {
            return false;
        }
        *state = State::Ready {
            deadline: Instant::now() + READY_TTL,
            outcome,
            uncertain,
            data,
        };
        entry.changed.notify_waiters();
        true
    }

    pub(in crate::relay) fn finish(
        &self,
        s: &Relay,
        entry: &Arc<Entry>,
        completion: Completion,
    ) -> bool {
        if !self.is_pending(entry) {
            return false;
        }
        let data = if !completion.uncertain
            && matches!(
                completion.outcome,
                Outcome::Completed | Outcome::Failed | Outcome::Denied
            ) {
            Payload::stage(&completion.value)
        } else {
            None
        };
        let published =
            with_current_shared(s, &entry.actor, &entry.access, &entry.stamp, false, |_| {
                Ok(self.publish(entry, completion.outcome, completion.uncertain, data))
            });
        match published {
            Ok(Some(true)) => true,
            Ok(Some(false)) => false, // another terminal outcome/expiry won
            _ => {
                self.discard(entry);
                false
            }
        }
    }

    /// Build payload projection before locking authority, then compare the
    /// original snapshot and map identity *inside* a fresh exact fence. A
    /// purge or revocation between decode and output cannot leak the result.
    fn project(&self, s: &Relay, entry: &Arc<Entry>, raw: bool) -> Option<(Value, bool)> {
        for _ in 0..2 {
            let snapshot = self.snapshot(entry)?;
            let (value, pending, _read_memory) = render(entry, &snapshot, raw);
            match with_current_shared(s, &entry.actor, &entry.access, &entry.stamp, false, |_| {
                Ok(self
                    .snapshot(entry)
                    .is_some_and(|current| snapshot.same(&current)))
            }) {
                Ok(Some(true)) => return Some((value, pending)),
                Ok(Some(false)) => continue,
                _ => {
                    self.discard(entry);
                    return None;
                }
            }
        }
        None
    }

    fn immediate_recovery_lease(&self, entry: &Arc<Entry>, recovered: bool) {
        use std::sync::atomic::Ordering;
        let Ok(rows) = self.rows.lock() else {
            return;
        };
        if !rows.get(&entry.id).is_some_and(|e| Arc::ptr_eq(e, entry)) {
            return;
        }
        let Ok(mut state) = entry.state.lock() else {
            return;
        };
        if let State::Ready { deadline, .. } = &mut *state {
            let now = Instant::now();
            if *deadline <= now {
                return;
            }
            if recovered {
                if entry.immediate_recovery.swap(false, Ordering::AcqRel) {
                    *deadline = now + READY_TTL;
                    entry.changed.notify_waiters();
                }
            } else if !entry.immediate_recovery.swap(true, Ordering::AcqRel) {
                *deadline = (*deadline).min(now + IMMEDIATE_RECOVERY);
                entry.changed.notify_waiters();
            }
        }
    }

    pub(in crate::relay) async fn short_wait(&self, s: &Relay, entry: &Arc<Entry>) -> Value {
        self.short_wait_retained(s, entry, false).await
    }

    /// A forwarded reply may be lost after the command executes. Keep its
    /// exact terminal entry on the original generation, under the existing
    /// authorization and bounded TTL, so read-only recovery can retrieve it.
    pub(in crate::relay) async fn short_wait_retained(
        &self,
        s: &Relay,
        entry: &Arc<Entry>,
        retain_immediate: bool,
    ) -> Value {
        let deadline = tokio::time::Instant::now() + SHORT_WAIT;
        loop {
            let notified = entry.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.project(s, entry, true) {
                Some((value, false)) => {
                    if retain_immediate {
                        self.immediate_recovery_lease(entry, false);
                    } else {
                        self.discard(entry);
                    }
                    return value;
                }
                Some((value, true)) if tokio::time::Instant::now() >= deadline => return value,
                Some(_) => {}
                None => return fail(UNKNOWN),
            }
            if tokio::time::timeout_at(deadline, &mut notified)
                .await
                .is_err()
            {
                return match self.project(s, entry, true) {
                    Some((value, pending)) => {
                        if !pending {
                            if retain_immediate {
                                self.immediate_recovery_lease(entry, false);
                            } else {
                                self.discard(entry);
                            }
                        }
                        value
                    }
                    None => fail(UNKNOWN),
                };
            }
        }
    }

    /// Unknown, foreign, expired and revoked are indistinguishable. A caller
    /// with the same client ID but a different OAuth family is not this actor.
    pub(in crate::relay) fn get(&self, s: &Relay, caller: &Access, id: Uuid) -> Option<Value> {
        let entry = self.rows.lock().ok()?.get(&id)?.clone();
        if !entry.matches_access(caller) {
            return None;
        }
        self.project(s, &entry, false).map(|(value, pending)| {
            if !pending {
                self.immediate_recovery_lease(&entry, true);
            }
            value
        })
    }

    pub(in crate::relay) fn live_count(&self) -> Option<usize> {
        let now = Instant::now();
        Some(
            self.rows
                .lock()
                .ok()?
                .values()
                .filter(|entry| {
                    entry
                        .state
                        .lock()
                        .ok()
                        .and_then(|state| state.deadline())
                        .is_some_and(|deadline| deadline > now)
                })
                .count(),
        )
    }
    pub(in crate::relay) fn has_generation(&self, device: Uuid, generation: Uuid) -> bool {
        let Ok(rows) = self.rows.lock() else {
            return true;
        };
        let now = Instant::now();
        rows.values().any(|entry| {
            entry.stamp.device_id() == device
                && entry.stamp.session_generation() == generation
                && entry
                    .state
                    .lock()
                    .ok()
                    .and_then(|state| state.deadline())
                    .is_some_and(|deadline| deadline > now)
        })
    }

    fn purge_where(&self, mut matches: impl FnMut(&Entry) -> bool) -> usize {
        let Ok(mut rows) = self.rows.lock() else {
            return 0;
        };
        let old = rows.len();
        rows.retain(|_, entry| {
            if matches(entry) {
                entry.invalidate();
                false
            } else {
                true
            }
        });
        old - rows.len()
    }
    pub(in crate::relay) fn purge_generation(&self, device: Uuid, generation: Uuid) -> usize {
        self.purge_where(|e| {
            e.stamp.device_id() == device && e.stamp.session_generation() == generation
        })
    }
    pub(in crate::relay) fn purge_member(
        &self,
        space: Uuid,
        actor: AccountId,
        epoch: Uuid,
    ) -> usize {
        self.purge_where(|e| {
            e.access.space.id == space && e.actor.account == actor && e.access.member_epoch == epoch
        })
    }
    pub(in crate::relay) fn purge_share(&self, space: Uuid, epoch: Uuid) -> usize {
        self.purge_where(|e| e.access.space.id == space && e.access.consent.share_epoch == epoch)
    }
    pub(in crate::relay) fn purge_family(&self, actor: &TransferGrant) -> usize {
        self.purge_where(|e| &e.actor == actor)
    }
}

fn render(
    entry: &Entry,
    snapshot: &Snapshot,
    raw: bool,
) -> (Value, bool, Option<MemoryReservation>) {
    match snapshot {
        Snapshot::Pending => (wrapper(entry, "pending", false, None), true, None),
        Snapshot::Ready {
            outcome,
            uncertain,
            data,
        } => {
            let retained = data.as_ref().and_then(|p| p.read());
            let (result, memory) = match retained {
                Some((value, memory)) => (Some(value), Some(memory)),
                None => (None, None),
            };
            let value = if raw {
                result.unwrap_or_else(|| fail(if *uncertain {
                    "shared execution interrupted; outcome uncertain; do not automatically retry"
                } else {
                    "shared result unavailable; do not automatically repeat the operation"
                }))
            } else {
                wrapper(entry, outcome.as_str(), *uncertain, result)
            };
            (value, false, memory)
        }
    }
}

fn plain_text(block: &Value) -> Option<&str> {
    if block.as_object().is_some_and(|fields| fields.len() == 2) && block["type"] == "text" {
        block["text"].as_str()
    } else {
        None
    }
}

fn wrapper(entry: &Entry, status: &str, uncertain: bool, result: Option<Value>) -> Value {
    let mut text = format!("Remote call {}: {}", entry.id, status);
    let mut blocks = Vec::new();
    let available = result.is_some();
    if let Some(value) = &result {
        let native = value.get("content").and_then(Value::as_array);
        if let Some(native) = native {
            // Common text-only output needs no second JSON decode. Reject
            // malformed/unsupported blocks while retaining structured result.
            if native.iter().all(|block| plain_text(block).is_some())
                || serde_json::from_value::<Vec<rmcp::model::ContentBlock>>(json!(native)).is_ok()
            {
                if let Some(first) = native.first().and_then(plain_text) {
                    text.push_str("\n\n");
                    text.push_str(first);
                    blocks.extend(native.iter().skip(1).cloned());
                } else {
                    blocks.extend(native.iter().cloned());
                }
            }
        }
        if let Some(structured) = value.get("structuredContent").filter(|v| !v.is_null()) {
            let rendered = structured.to_string();
            if !native.is_some_and(|blocks| {
                blocks
                    .iter()
                    .any(|block| plain_text(block) == Some(rendered.as_str()))
            }) {
                text.push_str("\n\nStructured result: ");
                text.push_str(&rendered);
            }
        }
    } else if status != "pending" {
        text.push_str(if uncertain {
            ". Execution was interrupted; outcome may be uncertain. Do not automatically retry."
        } else {
            ". The ephemeral result is unavailable. Do not automatically repeat the operation."
        });
    }
    blocks.insert(0, json!({"type":"text","text":text}));
    let mut value = json!({
        "content": blocks,
        "structuredContent": {
            "call_id": entry.id, "device_id": entry.stamp.device_id(),
            "status": status, "result": result,
        }
    });
    if uncertain {
        value["structuredContent"]["outcome_uncertain"] = json!(true);
    }
    if status != "pending" {
        value["structuredContent"]["result_availability"] = json!(if available {
            "available"
        } else {
            "expired_or_unavailable"
        });
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_spaces::SharedSpaceLabel;
    use ai_commander_protocol::wire::{
        AccessGrant, AccessMode, FullRuntimeContract, FullRuntimeFrame, FullRuntimeTranscript,
    };

    fn fixture() -> (TransferGrant, MemberDeviceAccess, FullRuntimeStamp) {
        let device_id = Uuid::new_v4();
        let owner = AccountId::new();
        let access_grant = AccessGrant::new(
            AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            1,
            "a".repeat(64),
        )
        .unwrap();
        let client_nonce = ai_commander_protocol::wire::secret();
        let execution_contract = FullRuntimeContract::OsUserNativeV1;
        let mut transcript = FullRuntimeTranscript::begin(&FullRuntimeFrame::Hello {
            device_id,
            access_grant: access_grant.clone(),
            client_nonce: client_nonce.clone(),
            execution_contract,
        })
        .unwrap();
        transcript
            .observe(&FullRuntimeFrame::Challenge {
                device_id,
                access_grant: access_grant.clone(),
                client_nonce,
                execution_contract,
                server_nonce: ai_commander_protocol::wire::secret(),
                session_generation: Uuid::new_v4(),
            })
            .unwrap();
        let stamp = transcript.challenge_stamp().unwrap();
        let actor = TransferGrant {
            account: AccountId::new(),
            client_id: "synthetic".into(),
            family: Uuid::new_v4(),
        };
        let space = SharedSpaceLabel {
            id: Uuid::new_v4(),
            name: "synthetic".into(),
        };
        let access = MemberDeviceAccess {
            consent: SharedDeviceConsent {
                device_id,
                access_grant,
                owner_account_id: owner.as_uuid(),
                space_id: space.id,
                share_epoch: Uuid::new_v4(),
                local_consent_id: Uuid::new_v4(),
            },
            space,
            owner,
            member_epoch: Uuid::new_v4(),
        };
        (actor, access, stamp)
    }

    #[test]
    fn serialized_payload_is_bounded_and_memory_only() {
        let value = json!({"content":[{"type":"text","text":"synthetic"}]});
        let payload = Payload::stage(&value).unwrap();
        assert_eq!(payload.read().unwrap().0, value);
        assert!(Payload::stage(&json!({"large":"x".repeat(MAX_RESULT_BYTES)})).is_none());
        assert!(Payload::stage(&json!("not an MCP object")).is_none());
    }

    #[tokio::test]
    async fn immutable_terminal_and_exact_purge_never_cross_sibling() {
        let registry = Arc::new(Registry::default());
        let (actor, share, stamp) = fixture();
        let first = registry
            .create(Uuid::new_v4(), actor.clone(), share.clone(), stamp.clone())
            .unwrap();
        let mut other = share.clone();
        other.space.id = Uuid::new_v4();
        other.consent.space_id = other.space.id;
        other.consent.share_epoch = Uuid::new_v4();
        other.consent.local_consent_id = Uuid::new_v4();
        other.member_epoch = Uuid::new_v4();
        let sibling = registry
            .create(Uuid::new_v4(), actor.clone(), other, stamp.clone())
            .unwrap();
        let mut foreign = actor.clone();
        foreign.family = Uuid::new_v4();
        assert!(!first.matches_access(&Access {
            scope: Scope::Tenant(foreign.account),
            client: Some(foreign.client_id.clone()),
            grant: Some(foreign),
            forward_digest: None,
        }));
        assert!(first.matches_access(&Access {
            scope: Scope::Tenant(actor.account),
            client: Some(actor.client_id.clone()),
            grant: Some(actor.clone()),
            forward_digest: None,
        }));
        let payload =
            Payload::stage(&json!({"content":[{"type":"text","text":"synthetic"}]})).unwrap();
        assert!(registry.publish(&first, Outcome::Completed, false, Some(payload)));
        assert!(!registry.publish(&first, Outcome::Failed, true, None));
        let snapshot = registry.snapshot(&first).unwrap();
        let (result, pending, _memory) = render(&first, &snapshot, false);
        assert!(!pending);
        assert_eq!(result["structuredContent"]["status"], "completed");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("synthetic")
        );
        assert_eq!(
            registry.purge_member(share.space.id, actor.account, share.member_epoch),
            1
        );
        assert!(registry.snapshot(&first).is_none());
        assert!(matches!(*first.state.lock().unwrap(), State::Removed));
        assert!(!registry.publish(&first, Outcome::Completed, false, None));
        assert!(registry.is_pending(&sibling));
        assert_eq!(
            registry.purge_generation(stamp.device_id(), stamp.session_generation()),
            1
        );
        assert!(!registry.is_pending(&sibling));
    }

    #[tokio::test]
    async fn expired_pending_and_ready_are_not_published_or_replayed() {
        let registry = Arc::new(Registry::default());
        let (actor, share, stamp) = fixture();
        let first = registry
            .create(Uuid::new_v4(), actor.clone(), share.clone(), stamp.clone())
            .unwrap();
        *first.state.lock().unwrap() = State::Pending {
            deadline: Instant::now(),
        };
        assert!(!registry.is_pending(&first));
        assert!(!registry.publish(&first, Outcome::Completed, false, None));
        assert!(registry.deadline_or_purge(&first).is_none());
        let second = registry
            .create(Uuid::new_v4(), actor, share, stamp)
            .unwrap();
        *second.state.lock().unwrap() = State::Ready {
            deadline: Instant::now(),
            outcome: Outcome::Completed,
            uncertain: false,
            data: None,
        };
        assert!(registry.snapshot(&second).is_none());
        assert!(registry.deadline_or_purge(&second).is_none());
    }
}
