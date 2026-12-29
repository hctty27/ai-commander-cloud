//! Resource-backed fair dispatch admission. The device sender provides FIFO
//! transport ordering; this queue shares working-memory admission across
//! accounts without a fixed account call quota or unbounded payload buffering.
use crate::{
    account_auth::AccountId,
    resources::{MemoryReservation, WORKING_BYTES, global_memory_budget},
};
use anyhow::{Result, ensure};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;

#[derive(Default)]
struct State {
    round_robin: VecDeque<AccountId>,
    waiting: HashMap<AccountId, VecDeque<Uuid>>,
}
#[derive(Default)]
pub(super) struct FairCalls {
    inner: Mutex<State>,
    changed: Notify,
}
struct Ticket {
    scheduler: Arc<FairCalls>,
    account: AccountId,
    id: Uuid,
    pending: bool,
}
impl FairCalls {
    fn register(self: &Arc<Self>, account: AccountId, id: Uuid) -> Result<Ticket> {
        let mut s = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("call scheduler unavailable"))?;
        if !s.waiting.contains_key(&account) {
            s.round_robin.push_back(account);
        }
        let q = s.waiting.entry(account).or_default();
        ensure!(!q.contains(&id), "call scheduler duplicate");
        q.push_back(id);
        drop(s);
        self.changed.notify_waiters();
        Ok(Ticket {
            scheduler: self.clone(),
            account,
            id,
            pending: true,
        })
    }
    fn try_grant(&self, ticket: &mut Ticket) -> Result<Option<MemoryReservation>> {
        let mut s = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("call scheduler unavailable"))?;
        if s.round_robin.front() != Some(&ticket.account)
            || s.waiting.get(&ticket.account).and_then(|q| q.front()) != Some(&ticket.id)
        {
            return Ok(None);
        }
        let Ok(reservation) = global_memory_budget().reserve(WORKING_BYTES) else {
            return Ok(None);
        };
        let mut q = s.waiting.remove(&ticket.account).expect("current queue");
        q.pop_front();
        s.round_robin.pop_front();
        if !q.is_empty() {
            s.waiting.insert(ticket.account, q);
            s.round_robin.push_back(ticket.account);
        }
        ticket.pending = false;
        drop(s);
        self.changed.notify_waiters();
        Ok(Some(reservation))
    }
    pub(super) async fn acquire(
        self: &Arc<Self>,
        account: AccountId,
        id: Uuid,
        mut current: impl FnMut() -> bool,
    ) -> Result<MemoryReservation> {
        let mut ticket = self.register(account, id)?;
        loop {
            ensure!(current(), "queued authorization changed");
            if let Some(reservation) = self.try_grant(&mut ticket)? {
                ensure!(current(), "queued authorization changed");
                return Ok(reservation);
            }
            // A host pressure change may free memory without a scheduler event.
            // Periodic recheck also covers a lost notification and revocation.
            tokio::select! {
                _ = self.changed.notified() => {},
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            }
        }
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.pending {
            return;
        }
        if let Ok(mut s) = self.scheduler.inner.lock() {
            if let Some(q) = s.waiting.get_mut(&self.account) {
                q.retain(|id| *id != self.id);
                if q.is_empty() {
                    s.waiting.remove(&self.account);
                    s.round_robin.retain(|a| *a != self.account);
                }
            }
        }
        self.scheduler.changed.notify_waiters();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_robin_and_cancel_keep_other_accounts_moving() -> Result<()> {
        let scheduler = Arc::new(FairCalls::default());
        let a = AccountId::new();
        let b = AccountId::new();
        let mut a1 = scheduler.register(a, Uuid::new_v4())?;
        let mut a2 = scheduler.register(a, Uuid::new_v4())?;
        let mut b1 = scheduler.register(b, Uuid::new_v4())?;
        assert!(scheduler.try_grant(&mut a2)?.is_none());
        assert!(scheduler.try_grant(&mut b1)?.is_none());
        drop(scheduler.try_grant(&mut a1)?.unwrap());
        assert!(scheduler.try_grant(&mut a2)?.is_none());
        drop(scheduler.try_grant(&mut b1)?.unwrap());
        drop(a2);
        assert!(scheduler.inner.lock().unwrap().waiting.is_empty());
        Ok(())
    }
}
