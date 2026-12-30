//! An owned registry thread prevents the synchronous PostgreSQL driver from
//! blocking Tokio workers. Calls are bounded and never retried automatically.
use super::{PostgresConfig, Registry};
use anyhow::{Context, Result};
use std::thread;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const QUEUE_DEPTH: usize = 64;
type Job = Box<dyn FnOnce(&mut Registry) + Send + 'static>;

#[derive(Clone)]
pub(crate) struct Actor {
    node: Uuid,
    jobs: mpsc::Sender<Job>,
}

impl Actor {
    pub(crate) async fn open(config: PostgresConfig) -> Result<Self> {
        let (jobs, mut pending) = mpsc::channel::<Job>(QUEUE_DEPTH);
        let (init, initialized) = oneshot::channel();
        thread::Builder::new()
            .name("postgres-cluster-registry".into())
            .spawn(move || match Registry::connect(&config) {
                Ok(mut registry) => {
                    if init.send(Ok(registry.node())).is_ok() {
                        while let Some(job) = pending.blocking_recv() {
                            job(&mut registry);
                        }
                    }
                }
                Err(error) => {
                    let _ = init.send(Err(error));
                }
            })?;
        let node = initialized
            .await
            .context("cluster registry stopped before initialization")??;
        Ok(Self { node, jobs })
    }

    pub(crate) fn node(&self) -> Uuid {
        self.node
    }

    pub(crate) async fn call<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Registry) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (reply, result) = oneshot::channel();
        self.jobs
            .try_send(Box::new(move |registry| {
                // A canceled waiter whose operation has not started need not
                // be executed. Cancellation during execution is uncertain;
                // callers must resolve the exact ownership record, not replay.
                if !reply.is_closed() {
                    let _ = reply.send(operation(registry));
                }
            }))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => anyhow::anyhow!("cluster registry busy"),
                mpsc::error::TrySendError::Closed(_) => anyhow::anyhow!("cluster registry stopped"),
            })?;
        result.await.context("cluster registry result uncertain")?
    }
}

#[cfg(test)]
pub(super) fn exercise(config: &PostgresConfig) -> Result<()> {
    // The real PostgreSQL fixture invokes this from an ordinary test thread.
    // Actor creation/calls run in the Tokio runtime, not the driver's thread.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let actor = Actor::open(config.clone()).await?;
        let peer = Actor::open(config.clone()).await?;
        assert_ne!(actor.node(), peer.node());
        assert!(actor.call(|registry| registry.activate()).await?);
        assert!(peer.call(|registry| registry.activate()).await?);
        let other = actor.clone();
        let (cycle, beat) = tokio::join!(
            other.call(|registry| registry.begin_drain()),
            actor.call(|registry| registry.heartbeat()),
        );
        assert!(cycle?);
        assert!(beat?);
        assert!(actor.call(|registry| registry.finish_drain()).await?);
        assert!(!actor.call(|registry| registry.heartbeat()).await?);
        assert!(peer.call(|registry| registry.heartbeat()).await?);
        Ok(())
    })
}
