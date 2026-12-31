//! The local process lifecycle is coordinated with the durable node registry.
//! This is an internal orchestrator; the listener and message broker must be
//! wired to it before the clustered startup mode can be enabled.
use super::{
    LEASE_SECONDS, PostgresConfig,
    actor::Actor,
    lifecycle::{Gate, Guard, Phase, Snapshot, Work},
};
use anyhow::{Result, ensure};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(crate) struct Controller {
    registry: Actor,
    gate: Gate,
    // Local expiry is deliberately conservative: the start of the actual
    // renewal request is earlier than the database-side update. The SQL
    // registry remains authoritative for all cross-node ownership decisions.
    expires: Mutex<Option<Instant>>,
    // Local sealing precedes the durable registry transaction. Only a
    // confirmed stopped row may terminate the node heartbeat normally.
    durably_stopped: AtomicBool,
    transitions: tokio::sync::Mutex<()>,
}

impl Controller {
    pub(crate) async fn open(config: PostgresConfig) -> Result<Self> {
        let registry = Actor::open(config).await?;
        Ok(Self {
            registry,
            gate: Gate::new(),
            expires: Mutex::new(None),
            durably_stopped: AtomicBool::new(false),
            transitions: tokio::sync::Mutex::new(()),
        })
    }

    pub(crate) fn actor(&self) -> Actor {
        self.registry.clone()
    }

    pub(crate) fn node(&self) -> Uuid {
        self.registry.node()
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        self.gate.snapshot()
    }

    fn lease_live(&self) -> bool {
        self.expires
            .lock()
            .unwrap()
            .is_some_and(|deadline| Instant::now() < deadline)
    }

    pub(crate) fn ready(&self) -> bool {
        self.lease_live() && self.gate.snapshot().phase == Phase::Ready
    }

    pub(crate) fn admit(&self, work: Work) -> Option<Guard> {
        // Hold the expiry lock until the gate admission completes; expiry,
        // fault and drain may deny but cannot reopen the gate.
        let deadline = self.expires.lock().unwrap();
        if !deadline.is_some_and(|deadline| Instant::now() < deadline) {
            return None;
        }
        self.gate.admit(work)
    }

    pub(crate) fn hold_result_read(&self) -> Option<Guard> {
        let deadline = self.expires.lock().unwrap();
        if !deadline.is_some_and(|deadline| Instant::now() < deadline) {
            return None;
        }
        self.gate.retained_read()
    }
    pub(crate) fn continue_work(&self, parent: &Guard, work: Work) -> Option<Guard> {
        let deadline = self.expires.lock().unwrap();
        if !deadline.is_some_and(|deadline| Instant::now() < deadline) {
            return None;
        }
        // Check the parent belongs to this exact local process gate.
        self.gate.continue_work(parent, work)
    }

    pub(crate) fn fault(&self) {
        *self.expires.lock().unwrap() = None;
        self.gate.fault();
    }

    // Called only after all runtime and broker startup checks have succeeded.
    pub(crate) async fn activate(&self) -> Result<()> {
        let _transition = self.transitions.lock().await;
        ensure!(
            self.gate.snapshot().phase == Phase::Starting,
            "node not starting"
        );
        self.renew_locked().await?;
        match self.registry.call(|r| r.activate()).await {
            Ok(true) => {
                if !self.lease_live() || !self.gate.activate() {
                    self.fault();
                    anyhow::bail!("node activation expired");
                }
                Ok(())
            }
            result => {
                self.fault();
                result?;
                anyhow::bail!("node activation refused");
            }
        }
    }

    async fn renew_locked(&self) -> Result<()> {
        let start = Instant::now();
        match self.registry.call(|r| r.heartbeat()).await {
            Ok(true) => {
                *self.expires.lock().unwrap() =
                    Some(start + Duration::from_secs(LEASE_SECONDS as u64 - 1));
                if !self.lease_live() {
                    self.fault();
                    anyhow::bail!("cluster heartbeat expired");
                }
                Ok(())
            }
            result => {
                self.fault();
                result?;
                anyhow::bail!("cluster heartbeat refused");
            }
        }
    }

    // False is normal termination after a successful durable stop, not a
    // failed renewal. A locally sealed but still live incarnation must keep
    // renewing until its separate final registry transaction succeeds.
    pub(crate) async fn heartbeat(&self) -> Result<bool> {
        let _transition = self.transitions.lock().await;
        if self.durably_stopped.load(Ordering::Acquire) {
            return Ok(false);
        }
        ensure!(
            matches!(
                self.gate.snapshot().phase,
                Phase::Ready | Phase::Draining | Phase::Sealed
            ),
            "node not accepting heartbeats"
        );
        self.renew_locked().await?;
        Ok(true)
    }

    pub(crate) async fn begin_drain(&self, peer: Uuid) -> Result<bool> {
        let _transition = self.transitions.lock().await;
        if !self.ready() || peer == self.node() {
            return Ok(false);
        }
        // Stop local admission before the durable transition. If another
        // coordinator wins, DB refuses the transition and we can reopen.
        ensure!(self.gate.begin_drain(), "local drain transition refused");
        match self
            .registry
            .call(move |r| r.begin_drain_with_peer(peer))
            .await
        {
            Ok(true) => Ok(true),
            Ok(false) => {
                if self.lease_live() {
                    ensure!(self.gate.cancel_drain(), "local drain rollback refused");
                } else {
                    self.fault();
                }
                Ok(false)
            }
            Err(error) => {
                // Unknown DB outcome: never reopen automatically.
                self.fault();
                Err(error)
            }
        }
    }

    // Explicit planned-drain abort. The runtime must first stop all new
    // handoff probes and prove there is no ambiguous acknowledgement.
    pub(crate) async fn cancel_drain(&self) -> Result<bool> {
        let _transition = self.transitions.lock().await;
        if !self.lease_live() || self.gate.snapshot().phase != Phase::Draining {
            return Ok(false);
        }
        match self.registry.call(|r| r.cancel_drain()).await {
            Ok(true) => {
                if !self.lease_live() || !self.gate.cancel_drain() {
                    self.fault();
                    return Ok(false);
                }
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(error) => {
                self.fault();
                Err(error)
            }
        }
    }

    // A false return means retain the old process, not force an upgrade.
    pub(crate) async fn finish_drain(&self, peer: Uuid) -> Result<bool> {
        let _transition = self.transitions.lock().await;
        if !self.lease_live() || !self.registry.call(move |r| r.peer_ready(peer)).await? {
            return Ok(false);
        }
        // The controller holds the transition mutex; sealing and admission
        // synchronize at the gate. The caller must also prove device handoff.
        if self.gate.snapshot().phase != Phase::Sealed && !self.gate.try_seal() {
            return Ok(false);
        }
        let stopped = self.registry.call(|r| r.finish_drain()).await?;
        if stopped {
            *self.expires.lock().unwrap() = None;
            self.durably_stopped.store(true, Ordering::Release);
        }
        Ok(stopped)
    }
}

#[cfg(test)]
pub(super) fn exercise(config: &PostgresConfig) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let a = Controller::open(config.clone()).await?;
            let b = Controller::open(config.clone()).await?;
            assert!(!a.ready());
            a.activate().await?;
            b.activate().await?;
            let running = a.admit(Work::Call).unwrap();
            assert!(a.begin_drain(b.node()).await?);
            assert!(!a.ready());
            assert!(!b.begin_drain(a.node()).await?);
            assert!(b.ready());
            assert!(a.admit(Work::Call).is_none());
            assert!(b.continue_work(&running, Work::Transfer).is_none());
            let continuation = a.continue_work(&running, Work::Transfer).unwrap();
            assert!(!a.finish_drain(b.node()).await?);
            a.heartbeat().await?;
            drop(running);
            assert!(!a.finish_drain(b.node()).await?);
            drop(continuation);
            assert!(a.gate.try_seal());
            // Local sealing alone is not durable stop evidence.
            assert!(a.heartbeat().await?);
            assert!(a.finish_drain(b.node()).await?);
            assert_eq!(a.snapshot().phase, Phase::Sealed);
            assert!(!a.actor().call(|r| r.heartbeat()).await?);
            assert!(!a.heartbeat().await?);
            assert_eq!(a.snapshot().phase, Phase::Sealed);
            assert!(a.admit(Work::Call).is_none());
            assert!(b.ready());
            assert!(b.heartbeat().await.is_ok());
            // An unexpected durable stop (no successful local finish ACK)
            // must still be reported as a real heartbeat fault.
            let c = Controller::open(config.clone()).await?;
            c.activate().await?;
            assert!(c.begin_drain(b.node()).await?);
            assert!(c.gate.try_seal());
            assert!(c.actor().call(|r| r.finish_drain()).await?);
            assert!(c.heartbeat().await.is_err());
            assert_eq!(c.snapshot().phase, Phase::Faulted);
            assert!(c.admit(Work::Call).is_none());
            Ok(())
        })
}
