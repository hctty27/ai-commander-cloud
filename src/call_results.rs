//! Ephemeral result payloads. Durable call identity/history is separate.
//! A cached result can never provide execution authority or survive restart.
use crate::{
    account_auth::AccountId,
    calls::CallOrigin,
    device_binding::BindingStamp,
    resources::{self, MemoryReservation},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    os::unix::fs::{FileExt, OpenOptionsExt},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) const MAX_RESULT_BYTES: usize = 1024 * 1024;
pub(crate) const RESULT_IDLE: Duration = Duration::from_secs(600);
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ResultAuthority {
    pub account: AccountId,
    pub origin: CallOrigin,
    pub device: Uuid,
    pub binding: Option<BindingStamp>,
}
impl ResultAuthority {
    pub(crate) fn digest(&self) -> anyhow::Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(&(
            self.account.db(),
            &self.origin,
            self.device,
            &self.binding,
        ))?)
        .into())
    }
}

enum Payload {
    Memory {
        bytes: Vec<u8>,
        _reservation: MemoryReservation,
    },
    Scratch {
        file: File,
        len: usize,
    },
}
impl Payload {
    fn scratch(bytes: &[u8]) -> anyhow::Result<Self> {
        let path = std::env::temp_dir().join(format!("aic-result-{}", Uuid::new_v4()));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        // Unlink BEFORE writing any payload. No sensitive named file can
        // survive even a crash during creation; failure writes nothing.
        std::fs::remove_file(&path)?;
        resources::write_scratch(&mut file, bytes)?;
        Ok(Self::Scratch {
            file,
            len: bytes.len(),
        })
    }
    fn len(&self) -> usize {
        match self {
            Self::Memory { bytes, .. } => bytes.len(),
            Self::Scratch { len, .. } => *len,
        }
    }
    fn bytes(&self) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Memory { bytes, .. } => Ok(bytes.clone()),
            Self::Scratch { file, len } => {
                let mut bytes = vec![0; *len];
                file.read_exact_at(&mut bytes, 0)?;
                Ok(bytes)
            }
        }
    }
    fn value(&self) -> anyhow::Result<Value> {
        // Reading a cached result may allocate JSON and a bounded scratch
        // buffer. Account for concurrent reads with real memory capacity.
        let _read = resources::global_memory_budget().reserve(
            (self.len() as u64)
                .saturating_mul(3)
                .saturating_add(resources::METADATA_BYTES),
        )?;
        match self {
            Self::Memory { bytes, .. } => Ok(serde_json::from_slice(bytes)?),
            Self::Scratch { file, len } => {
                let mut bytes = vec![0u8; *len];
                file.read_exact_at(&mut bytes, 0)?;
                Ok(serde_json::from_slice(&bytes)?)
            }
        }
    }
}
pub(crate) struct PreparedResult {
    payload: Payload,
    _metadata: MemoryReservation,
}
impl PreparedResult {
    // Called outside the relay/issuer lock. Failure to retain a payload is
    // not failure of the completed operation or of its immediate reply.
    pub(crate) fn stage_memory_only(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() > MAX_RESULT_BYTES {
            return None;
        }
        let budget = resources::global_memory_budget();
        let metadata = budget.reserve(resources::METADATA_BYTES).ok()?;
        let reservation = budget.reserve(bytes.capacity() as u64).ok()?;
        Some(Self {
            payload: Payload::Memory {
                bytes,
                _reservation: reservation,
            },
            _metadata: metadata,
        })
    }
    pub(crate) fn stage(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() > MAX_RESULT_BYTES {
            return None;
        }
        let budget = resources::global_memory_budget();
        let metadata = budget.reserve(resources::METADATA_BYTES).ok()?;
        let payload = if let Ok(reservation) = budget.reserve(bytes.capacity() as u64) {
            Payload::Memory {
                bytes,
                _reservation: reservation,
            }
        } else {
            Payload::scratch(&bytes).ok()?
        };
        Some(Self {
            payload,
            _metadata: metadata,
        })
    }
    pub(crate) fn export(&self) -> anyhow::Result<(Vec<u8>, MemoryReservation)> {
        let reservation = resources::global_memory_budget().reserve(
            (self.payload.len() as u64)
                .saturating_mul(3)
                .saturating_add(resources::METADATA_BYTES),
        )?;
        Ok((self.payload.bytes()?, reservation))
    }
    pub(crate) fn checksum(&self) -> anyhow::Result<[u8; 32]> {
        let (bytes, _reservation) = self.export()?;
        Ok(Sha256::digest(bytes).into())
    }
    pub(crate) fn read(&self) -> Option<Value> {
        self.payload.value().ok()
    }
}
#[derive(Clone)]
pub(crate) struct MoveAttempt {
    pub(crate) id: Uuid,
    pub(crate) peer: Uuid,
    pub(crate) token: String,
}

pub(crate) struct MoveSnapshot {
    pub(crate) authority: ResultAuthority,
    pub(crate) data: Arc<PreparedResult>,
    pub(crate) expires: Instant,
    pub(crate) attempt: MoveAttempt,
}

struct Cached {
    authority: ResultAuthority,
    data: Arc<PreparedResult>,
    expires: Instant,
    attempt: Option<MoveAttempt>,
    received_attempt: Option<Uuid>,
}
pub(crate) struct ResultCache {
    rows: Mutex<HashMap<Uuid, Cached>>,
    // Fixed stripes also cover the pending-to-terminal insertion race
    // without allocating locks from untrusted call IDs.
    gates: [tokio::sync::Mutex<()>; 256],
}
impl Default for ResultCache {
    fn default() -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            gates: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }
}
impl ResultCache {
    // Terminal results remain retrievable through the exact owning node
    // for the existing cache contract. Drain must not shorten that lease.
    pub(crate) fn live_count(&self) -> Option<usize> {
        let now = Instant::now();
        Some(
            self.rows
                .lock()
                .ok()?
                .values()
                .filter(|r| r.expires > now)
                .count(),
        )
    }

    pub(crate) fn insert(
        self: &Arc<Self>,
        id: Uuid,
        authority: ResultAuthority,
        data: PreparedResult,
    ) {
        let _ = self.insert_until(id, authority, data, Instant::now() + RESULT_IDLE, None);
    }
    fn insert_until(
        self: &Arc<Self>,
        id: Uuid,
        authority: ResultAuthority,
        data: PreparedResult,
        expires: Instant,
        received_attempt: Option<Uuid>,
    ) -> Option<Arc<PreparedResult>> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let mut rows = self.rows.lock().ok()?;
        if rows.contains_key(&id)
            || expires <= Instant::now()
            || expires > Instant::now() + RESULT_IDLE
        {
            return None; // Exact durable ID is never reused or overwritten.
        }
        let data = Arc::new(data);
        rows.insert(
            id,
            Cached {
                authority,
                data: data.clone(),
                expires,
                attempt: None,
                received_attempt,
            },
        );
        drop(rows);
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            loop {
                let deadline = {
                    let Some(cache) = weak.upgrade() else {
                        return;
                    };
                    let Ok(mut rows) = cache.rows.lock() else {
                        return;
                    };
                    let Some(entry) = rows.get(&id) else {
                        return;
                    };
                    if entry.expires <= Instant::now() {
                        rows.remove(&id);
                        return;
                    }
                    entry.expires
                };
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            }
        });
        Some(data)
    }
    pub(crate) fn insert_received(
        self: &Arc<Self>,
        id: Uuid,
        authority: ResultAuthority,
        data: PreparedResult,
        expires: Instant,
        attempt: Uuid,
    ) -> Option<Arc<PreparedResult>> {
        self.insert_until(id, authority, data, expires, Some(attempt))
    }
    pub(crate) fn lookup_received(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
        attempt: Uuid,
    ) -> Option<Arc<PreparedResult>> {
        let rows = self.rows.lock().ok()?;
        let row = rows.get(&id)?;
        (row.expires > Instant::now()
            && row.received_attempt == Some(attempt)
            && &row.authority == authority)
            .then(|| row.data.clone())
    }
    // Cluster reads and handoff serialize only the exact cache entry; never
    // await a peer while holding the global result/issuer/relay lock.
    pub(crate) async fn gate(&self, id: Uuid) -> tokio::sync::MutexGuard<'_, ()> {
        self.gates[id.as_bytes()[15] as usize].lock().await
    }
    pub(crate) fn pending_move(&self, id: Uuid) -> Option<(ResultAuthority, MoveAttempt, Instant)> {
        let rows = self.rows.lock().ok()?;
        let row = rows.get(&id)?;
        (row.expires > Instant::now())
            .then(|| (row.authority.clone(), row.attempt.clone(), row.expires))
            .and_then(|(a, m, e)| Some((a, m?, e)))
    }
    pub(crate) fn clear_move(&self, id: Uuid, attempt: Uuid) {
        if let Ok(mut rows) = self.rows.lock() {
            if let Some(row) = rows.get_mut(&id) {
                if row.attempt.as_ref().is_some_and(|m| m.id == attempt) {
                    row.attempt = None;
                }
            }
        }
    }
    pub(crate) fn discard_stale_received(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
        attempt: Uuid,
    ) {
        if let Ok(mut rows) = self.rows.lock() {
            if rows.get(&id).is_some_and(|r| {
                &r.authority == authority && r.received_attempt.is_some_and(|old| old != attempt)
            }) {
                rows.remove(&id);
            }
        }
    }
    pub(crate) fn needs_route_touch(&self, id: Uuid) -> bool {
        self.rows
            .lock()
            .ok()
            .and_then(|rows| rows.get(&id).map(|r| r.received_attempt.is_some()))
            .unwrap_or(false)
    }
    pub(crate) fn has_attempt(&self, id: Uuid) -> bool {
        self.rows
            .lock()
            .ok()
            .and_then(|r| r.get(&id).map(|e| e.attempt.is_some()))
            .unwrap_or(false)
    }
    /// If the cache lock is unavailable, conservatively retain the metadata.
    pub(crate) fn has_live(&self, id: Uuid) -> bool {
        self.rows
            .lock()
            .map(|rows| {
                rows.get(&id)
                    .is_some_and(|row| row.expires > Instant::now())
            })
            .unwrap_or(true)
    }
    pub(crate) fn candidates(&self, limit: usize) -> Vec<Uuid> {
        self.rows
            .lock()
            .map(|rows| {
                rows.iter()
                    .filter_map(|(id, row)| (row.expires > Instant::now()).then_some(*id))
                    .take(limit)
                    .collect()
            })
            .unwrap_or_default()
    }
    pub(crate) fn snapshot_move(&self, id: Uuid, peer: Uuid) -> Option<MoveSnapshot> {
        let mut rows = self.rows.lock().ok()?;
        let row = rows.get_mut(&id)?;
        if row.expires <= Instant::now() {
            return None;
        }
        // Keep the exact ticket across unknown ACKs. A different target
        // must wait for the old attempt to resolve, not duplicate a payload.
        let attempt = row.attempt.get_or_insert_with(|| MoveAttempt {
            id: Uuid::new_v4(),
            peer,
            token: crate::wire::secret(),
        });
        if attempt.peer != peer {
            return None;
        }
        Some(MoveSnapshot {
            authority: row.authority.clone(),
            data: row.data.clone(),
            expires: row.expires,
            attempt: attempt.clone(),
        })
    }
    pub(crate) fn remove_exact(&self, id: Uuid, data: &Arc<PreparedResult>) -> bool {
        let Ok(mut rows) = self.rows.lock() else {
            return false;
        };
        if rows
            .get(&id)
            .is_some_and(|row| Arc::ptr_eq(&row.data, data))
        {
            rows.remove(&id);
            return true;
        }
        false
    }
    fn lookup_at(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
        now: Instant,
    ) -> Option<Arc<PreparedResult>> {
        let mut rows = self.rows.lock().ok()?;
        let row = rows.get(&id)?;
        if row.expires <= now {
            rows.remove(&id);
            return None;
        }
        if &row.authority != authority {
            return None;
        }
        Some(row.data.clone())
    }
    pub(crate) fn lookup(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
    ) -> Option<Arc<PreparedResult>> {
        self.lookup_at(id, authority, Instant::now())
    }
    // Refresh only after successfully reading and rechecking the exact live
    // grant and device binding. A stale/foreign poll cannot extend the lease.
    fn touch_at(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
        data: &Arc<PreparedResult>,
        now: Instant,
    ) -> bool {
        let Ok(mut rows) = self.rows.lock() else {
            return false;
        };
        let Some(row) = rows.get_mut(&id) else {
            return false;
        };
        if row.expires <= now {
            rows.remove(&id);
            return false;
        }
        if &row.authority != authority || !Arc::ptr_eq(&row.data, data) {
            return false;
        }
        row.expires = now + RESULT_IDLE;
        row.attempt = None;
        true
    }
    pub(crate) fn touch(
        &self,
        id: Uuid,
        authority: &ResultAuthority,
        data: &Arc<PreparedResult>,
    ) -> bool {
        self.touch_at(id, authority, data, Instant::now())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn authority() -> ResultAuthority {
        ResultAuthority {
            account: AccountId::from_db(&Uuid::new_v4().to_string()).unwrap(),
            origin: CallOrigin {
                family: Uuid::new_v4(),
                client_id_digest: [5; 32],
            },
            device: Uuid::new_v4(),
            binding: None,
        }
    }
    #[tokio::test]
    async fn exact_authority_and_real_expiry_no_result_replay() {
        let cache = Arc::new(ResultCache::default());
        let id = Uuid::new_v4();
        let auth = authority();
        let expected = serde_json::json!({"secret":"disposable synthetic text"});
        let data = PreparedResult::stage(serde_json::to_vec(&expected).unwrap()).unwrap();
        cache.insert(id, auth.clone(), data);
        let now = Instant::now();
        let held = cache.lookup_at(id, &auth, now).unwrap();
        assert_eq!(held.read(), Some(expected));
        assert_eq!(cache.live_count(), Some(1));
        let mut foreign = auth.clone();
        foreign.origin.family = Uuid::new_v4();
        assert!(cache.lookup_at(id, &foreign, now).is_none());
        assert!(!cache.touch_at(id, &foreign, &held, now));
        assert!(cache.touch_at(id, &auth, &held, now + RESULT_IDLE / 2));
        assert!(cache.lookup_at(id, &auth, now + RESULT_IDLE).is_some());
        assert!(cache.lookup_at(id, &auth, now + RESULT_IDLE * 2).is_none());
        assert!(!cache.touch_at(id, &auth, &held, now + RESULT_IDLE * 2));
        assert!(cache.rows.lock().unwrap().is_empty());
        assert_eq!(cache.live_count(), Some(0));
        assert!(Arc::new(ResultCache::default()).lookup(id, &auth).is_none());
    }
    #[tokio::test]
    async fn idle_timer_releases_entry_without_another_request() {
        let cache = Arc::new(ResultCache::default());
        let id = Uuid::new_v4();
        cache.insert(
            id,
            authority(),
            PreparedResult::stage(b"{}".to_vec()).unwrap(),
        );
        cache.rows.lock().unwrap().get_mut(&id).unwrap().expires =
            Instant::now() + Duration::from_millis(25);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !cache.rows.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test]
    async fn received_results_keep_exact_attempt_and_remaining_idle_deadline() {
        let cache = Arc::new(ResultCache::default());
        let auth = authority();
        let id = Uuid::new_v4();
        let attempt = Uuid::new_v4();
        let deadline = Instant::now() + Duration::from_secs(20);
        let data = cache
            .insert_received(
                id,
                auth.clone(),
                PreparedResult::stage(b"{}".to_vec()).unwrap(),
                deadline,
                attempt,
            )
            .unwrap();
        assert!(cache.lookup_received(id, &auth, Uuid::new_v4()).is_none());
        assert!(Arc::ptr_eq(
            &data,
            &cache.lookup_received(id, &auth, attempt).unwrap()
        ));
        assert!(
            cache
                .insert_received(
                    id,
                    auth.clone(),
                    PreparedResult::stage(b"{}".to_vec()).unwrap(),
                    deadline,
                    attempt
                )
                .is_none()
        );
        assert_eq!(cache.rows.lock().unwrap()[&id].expires, deadline);
        let peer = Uuid::new_v4();
        let first = cache.snapshot_move(id, peer).unwrap();
        assert_eq!(first.expires, deadline);
        assert_eq!(
            first.attempt.id,
            cache.snapshot_move(id, peer).unwrap().attempt.id
        );
        assert!(cache.snapshot_move(id, Uuid::new_v4()).is_none());
        assert!(cache.touch(id, &auth, &data));
        assert_ne!(
            first.attempt.id,
            cache.snapshot_move(id, peer).unwrap().attempt.id
        );
        assert!(cache.remove_exact(id, &data));
        assert!(cache.lookup_received(id, &auth, attempt).is_none());
    }
    #[test]
    fn anonymous_scratch_payload_round_trips_without_a_named_file() -> anyhow::Result<()> {
        let sample = serde_json::json!({"output":"disposable scratch sample"});
        let bytes = serde_json::to_vec(&sample)?;
        let scratch = Payload::scratch(&bytes)?;
        let Payload::Scratch { file, .. } = &scratch else {
            unreachable!()
        };
        use std::os::fd::AsRawFd;
        let target = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        assert!(target.to_string_lossy().ends_with(" (deleted)"));
        assert_eq!(scratch.value()?, sample);
        Ok(())
    }
}
