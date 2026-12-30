//! Ephemeral result payloads. Durable call identity/history is separate.
//! A cached result can never provide execution authority or survive restart.
use crate::{
    account_auth::AccountId,
    calls::CallOrigin,
    device_binding::BindingStamp,
    resources::{self, MemoryReservation},
};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    os::unix::fs::{FileExt, OpenOptionsExt},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) const MAX_RESULT_BYTES: usize = 1024 * 1024;
const RESULT_IDLE: Duration = Duration::from_secs(600);
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct ResultAuthority {
    pub account: AccountId,
    pub origin: CallOrigin,
    pub device: Uuid,
    pub binding: Option<BindingStamp>,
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
    pub(crate) fn read(&self) -> Option<Value> {
        self.payload.value().ok()
    }
}
struct Cached {
    authority: ResultAuthority,
    data: Arc<PreparedResult>,
    expires: Instant,
}
#[derive(Default)]
pub(crate) struct ResultCache {
    rows: Mutex<HashMap<Uuid, Cached>>,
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
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(mut rows) = self.rows.lock() else {
            return;
        };
        if rows.contains_key(&id) {
            return; // Exact durable ID is never reused or overwritten.
        }
        rows.insert(
            id,
            Cached {
                authority,
                data: Arc::new(data),
                expires: Instant::now() + RESULT_IDLE,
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
