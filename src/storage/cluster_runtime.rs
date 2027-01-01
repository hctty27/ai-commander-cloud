//! Runtime wiring for the PostgreSQL registry and authenticated NATS broker.
//! It owns the node heartbeat and per-device leases independently of socket
//! traffic, so a long file/terminal operation cannot starve its route renewal.
pub(crate) use super::broker::{InboundForward, InboundHttp};
pub(crate) use super::transfer::{
    CopyEndpoint, CopyPairAuthority, CopySharedSelector, CopySink, ExactCopyEndpoint,
    SharedHttpBinding, TransferDataRoute,
};
use super::{
    LEASE_SECONDS, PostgresConfig, Route,
    actor::Actor,
    broker::Broker,
    controller::Controller,
    forward::ForwardRequest,
    http::{HttpForward, HttpReply},
    lifecycle::{Guard, Phase, Work},
    transient::FlowKey,
};
use anyhow::{Context, Result, ensure};
use futures_util::StreamExt;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
};
use uuid::Uuid;

pub(crate) struct BrokerConfig {
    pub(crate) endpoint: String,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) ca: PathBuf,
}

// The durable route and the local drain guard are distinct. The latter
// protects running handlers even when the route's original TTL expires.
struct LocalFlow {
    deadline: Instant,
    guard: Guard,
}

type LocalFlows = Arc<Mutex<HashMap<FlowKey, LocalFlow>>>;

pub(crate) struct Runtime {
    controller: Arc<Controller>,
    broker: Broker,
    responder: JoinHandle<()>,
    heartbeat: JoinHandle<()>,
    activated: watch::Sender<bool>,
    flows: LocalFlows,
    peer_data: OnceLock<super::data::PeerData>,
    handoff_peer: Mutex<Option<Uuid>>,
}

impl Runtime {
    pub(crate) async fn open(config: PostgresConfig, broker: BrokerConfig) -> Result<Self> {
        let runtime = Self::prepare(config, broker).await?;
        runtime.activate().await?;
        Ok(runtime)
    }

    pub(crate) async fn prepare(config: PostgresConfig, broker: BrokerConfig) -> Result<Self> {
        let controller = Arc::new(Controller::open(config).await?);
        let broker = Broker::connect(
            controller.node(),
            &broker.endpoint,
            broker.user,
            broker.password,
            broker.ca,
        )
        .await?;
        let mut subscriber = broker.subscribe().await?;
        // Subscribe and flush, but do not advertise readiness before the
        // relay has attached its authenticated forwarder.
        let responder_controller = controller.clone();
        let responder_broker = broker.clone();
        let responder = tokio::spawn(async move {
            while let Some(message) = subscriber.next().await {
                // The health probe represents a ready node only, not a
                // draining or isolated node with a still-open broker connection.
                if responder_controller.ready()
                    && responder_broker.connected()
                    && responder_broker.answer_probe(message).await.is_err()
                {
                    responder_controller.fault();
                    break;
                }
            }
            responder_controller.fault();
        });
        let heartbeat_controller = controller.clone();
        let flows: LocalFlows = Arc::new(Mutex::new(HashMap::new()));
        let heartbeat_flows = flows.clone();
        let (activated, mut activation) = watch::channel(false);
        let heartbeat = tokio::spawn(async move {
            if activation.wait_for(|ready| *ready).await.is_err() {
                return;
            }
            let mut timer = tokio::time::interval(Duration::from_secs(LEASE_SECONDS as u64 / 3));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                timer.tick().await;
                if !matches!(heartbeat_controller.heartbeat().await, Ok(true)) {
                    break;
                }
                heartbeat_flows
                    .lock()
                    .await
                    .retain(|_, flow| Instant::now() < flow.deadline);
                let _ = heartbeat_controller.actor().call(|r| r.prune_flows()).await;
                let _ = heartbeat_controller
                    .actor()
                    .call(|r| r.prune_transfers())
                    .await;
            }
        });
        Ok(Self {
            controller,
            broker,
            responder,
            heartbeat,
            activated,
            flows,
            peer_data: OnceLock::new(),
            handoff_peer: Mutex::new(None),
        })
    }

    pub(crate) async fn configure_peer_data(
        &self,
        addr: std::net::SocketAddr,
        issuer: &str,
        ca: &std::path::Path,
        fixture: bool,
    ) -> Result<()> {
        ensure!(
            super::data::private_endpoint(addr, fixture),
            "invalid cluster data address"
        );
        let peer = super::data::PeerData::new(issuer, ca, fixture)?;
        ensure!(
            self.controller
                .actor()
                .call(move |r| r.publish_http_endpoint(addr, fixture))
                .await?,
            "cluster data endpoint registration refused"
        );
        self.peer_data
            .set(peer)
            .map_err(|_| anyhow::anyhow!("cluster data already configured"))?;
        Ok(())
    }

    pub(crate) async fn transfer_data_owner(&self, id: Uuid) -> Result<Option<TransferDataRoute>> {
        self.controller
            .actor()
            .call(move |r| r.transfer_data_owner(id))
            .await
    }

    pub(crate) async fn forward_transfer_data(
        &self,
        addr: std::net::SocketAddr,
        request: axum::http::Request<axum::body::Body>,
        shared_gate: Option<super::data::SharedHttpGate>,
    ) -> Result<axum::http::Response<axum::body::Body>> {
        let guard = self
            .admit(Work::Transfer)
            .ok_or_else(|| anyhow::anyhow!("cluster data ingress unavailable"))?;
        self.peer_data
            .get()
            .ok_or_else(|| anyhow::anyhow!("cluster data plane unavailable"))?
            .forward(addr, request, guard, shared_gate)
            .await
    }

    pub(crate) async fn shared_http_ready(&self) -> Result<bool> {
        self.controller
            .actor()
            .call(|r| r.shared_http_ready())
            .await
    }

    pub(crate) async fn register_shared_http(
        &self,
        binding: SharedHttpBinding,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_shared_http(binding, &grant))
            .await
    }

    pub(crate) async fn close_shared_http(&self, id: Uuid) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.close_shared_http(id))
            .await
    }

    // A private peer registered in the same PostgreSQL database must be
    // reachable through this exact authenticated broker before a named node
    // joins. A separate broker must not look like a healthy second node.
    pub(crate) async fn verify_existing_ready_peers(&self) -> Result<()> {
        let peers = self
            .controller
            .actor()
            .call(|r| r.existing_ready_peers())
            .await?;
        let data = self
            .peer_data
            .get()
            .context("cluster peer TLS transport unavailable")?;
        for peer in peers {
            ensure!(
                self.broker.probe(peer).await.is_ok(),
                "existing ready cluster peer is unavailable on the configured broker"
            );
            let addr = self
                .controller
                .actor()
                .call(move |r| r.existing_ready_peer_endpoint(peer))
                .await?
                .context("existing ready cluster peer has no TLS endpoint")?;
            data.probe_ready(addr).await?;
        }
        Ok(())
    }

    pub(crate) fn transport_ready(&self) -> bool {
        self.broker.connected() && !self.responder.is_finished() && !self.heartbeat.is_finished()
    }

    pub(crate) async fn activate(&self) -> Result<()> {
        ensure!(self.transport_ready(), "cluster transport unavailable");
        self.controller.activate().await?;
        self.activated.send_replace(true);
        Ok(())
    }

    pub(crate) fn fault(&self) {
        self.controller.fault();
    }

    pub(crate) fn node(&self) -> Uuid {
        self.controller.node()
    }

    pub(crate) fn ready(&self) -> bool {
        self.controller.ready() && self.transport_ready()
    }

    pub(crate) fn snapshot(&self) -> super::lifecycle::Snapshot {
        self.controller.snapshot()
    }

    pub(crate) async fn begin_drain(&self, peer: Uuid) -> Result<bool> {
        if !self.ready() || self.broker.probe(peer).await.is_err() {
            return Ok(false);
        }
        self.controller.begin_drain(peer).await
    }

    // The private operator enables this only after its gateway has removed
    // this node from new-connection selection. Recheck a live ready target
    // and the empty non-connection admission slots before every attempt.
    pub(crate) async fn enable_idle_handoff(&self, peer: Uuid) -> Result<bool> {
        if self.snapshot().phase != Phase::Draining
            || peer == self.node()
            || !self.ready_peer(peer).await
        {
            return Ok(false);
        }
        let mut selected = self.handoff_peer.lock().await;
        if selected.is_some_and(|existing| existing != peer) {
            return Ok(false);
        }
        *selected = Some(peer);
        Ok(true)
    }

    async fn ready_peer(&self, peer: Uuid) -> bool {
        self.transport_ready()
            && self.broker.probe(peer).await.is_ok()
            && matches!(
                self.controller
                    .actor()
                    .call(move |r| r.peer_ready(peer))
                    .await,
                Ok(true)
            )
    }

    pub(crate) async fn idle_handoff_permit(
        &self,
    ) -> Option<tokio::sync::MutexGuard<'_, Option<Uuid>>> {
        let state = self.snapshot();
        if state.phase != Phase::Draining || state.active[1..4].iter().any(|n| *n != 0) {
            return None;
        }
        let peer = (*self.handoff_peer.lock().await)?;
        if !self.ready_peer(peer).await {
            return None;
        }
        // Keep this lock only until the relay records a pending probe under
        // the exact device connection. Abort cannot miss an in-flight probe.
        let selected = self.handoff_peer.lock().await;
        let state = self.snapshot();
        (*selected == Some(peer)
            && state.phase == Phase::Draining
            && state.active[1..4].iter().all(|n| *n == 0))
        .then_some(selected)
    }

    pub(crate) async fn disable_idle_handoff(&self) {
        *self.handoff_peer.lock().await = None;
    }

    pub(crate) async fn cancel_drain(&self) -> Result<bool> {
        if !self.transport_ready() || self.handoff_peer.lock().await.is_some() {
            return Ok(false);
        }
        self.controller.cancel_drain().await
    }

    pub(crate) async fn routable_connections(&self) -> Result<i64> {
        self.controller
            .actor()
            .call(|r| r.routable_connections())
            .await
    }

    pub(crate) async fn pending_handoffs(&self) -> Result<i64> {
        self.controller.actor().call(|r| r.pending_handoffs()).await
    }

    // The local incarnation may already be durably stopped while the HTTP
    // response body drains. The exact replacement peer must still be ready
    // before the operator receives final stop permission.
    pub(crate) async fn verify_seal_peer(&self, peer: Uuid) -> bool {
        peer != self.node()
            && self.broker.connected()
            && self.broker.probe(peer).await.is_ok()
            && matches!(
                self.controller
                    .actor()
                    .call(move |r| r.peer_ready(peer))
                    .await,
                Ok(true)
            )
    }

    pub(crate) async fn finish_drain(&self, peer: Uuid) -> Result<bool> {
        if !self.broker.connected() || self.broker.probe(peer).await.is_err() {
            return Ok(false);
        }
        self.flows
            .lock()
            .await
            .retain(|_, flow| Instant::now() < flow.deadline);
        self.controller.finish_drain(peer).await
    }

    pub(crate) fn continue_connected(&self, parent: &Guard, work: Work) -> Option<Guard> {
        if self.snapshot().phase != Phase::Draining || !self.transport_ready() {
            return None;
        }
        self.controller.continue_work(parent, work)
    }

    pub(crate) fn admit(&self, work: Work) -> Option<Guard> {
        self.ready().then(|| self.controller.admit(work)).flatten()
    }

    // Reserve the exact local guard before registering the hashed route.
    // Never expose the new identifier if either reservation was refused.
    pub(crate) async fn register_flow(
        &self,
        key: FlowKey,
        account: Option<crate::account_auth::AccountId>,
        ttl: Duration,
    ) -> Result<bool> {
        let Some(deadline) = Instant::now().checked_add(ttl) else {
            return Ok(false);
        };
        let Some(guard) = self.admit(Work::Flow) else {
            return Ok(false);
        };
        let mut flows = self.flows.lock().await;
        flows.retain(|_, flow| Instant::now() < flow.deadline);
        if flows.contains_key(&key)
            || !self
                .controller
                .actor()
                .call(move |r| r.register_flow(key, account, ttl))
                .await?
        {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            let _ = self
                .controller
                .actor()
                .call(move |r| r.retire_flow(key))
                .await;
            return Ok(false);
        }
        flows.insert(key, LocalFlow { deadline, guard });
        Ok(true)
    }

    // Existing flows may produce a child during drain. The database validates
    // the exact owner and account; the local guard proves a live predecessor.
    pub(crate) async fn continue_flow(
        &self,
        parent: FlowKey,
        child: FlowKey,
        account: Option<crate::account_auth::AccountId>,
        ttl: Duration,
    ) -> Result<bool> {
        if !self.transport_ready() {
            return Ok(false);
        }
        let Some(deadline) = Instant::now().checked_add(ttl) else {
            return Ok(false);
        };
        let mut flows = self.flows.lock().await;
        flows.retain(|_, flow| Instant::now() < flow.deadline);
        let Some(predecessor) = flows.get(&parent) else {
            return Ok(false);
        };
        let Some(guard) = self
            .controller
            .continue_work(&predecessor.guard, Work::Flow)
        else {
            return Ok(false);
        };
        if flows.contains_key(&child)
            || !self
                .controller
                .actor()
                .call(move |r| r.continue_flow(parent, child, account, ttl))
                .await?
        {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            let _ = self
                .controller
                .actor()
                .call(move |r| r.retire_flow(child))
                .await;
            return Ok(false);
        }
        flows.insert(child, LocalFlow { deadline, guard });
        Ok(true)
    }

    // A handler gets its own counted guard, independent of route expiry.
    // This is lifecycle admission only; the caller must validate all original
    // OAuth/cookie/PKCE/authorization credentials before acting.
    pub(crate) async fn hold_flow(&self, key: FlowKey) -> Option<Guard> {
        if !self.transport_ready() {
            return None;
        }
        let flows = self.flows.lock().await;
        let flow = flows.get(&key)?;
        if Instant::now() >= flow.deadline {
            return None;
        }
        self.controller.continue_work(&flow.guard, Work::Flow)
    }

    pub(crate) async fn flow_owner(&self, key: FlowKey) -> Result<Option<Uuid>> {
        self.controller
            .actor()
            .call(move |r| r.flow_owner(key))
            .await
    }

    pub(crate) async fn retire_flow(&self, key: FlowKey) -> Result<bool> {
        let mut flows = self.flows.lock().await;
        if !flows.contains_key(&key) {
            return Ok(false);
        }
        let retired = self
            .controller
            .actor()
            .call(move |r| r.retire_flow(key))
            .await?;
        if retired
            || flows
                .get(&key)
                .is_some_and(|f| Instant::now() >= f.deadline)
        {
            flows.remove(&key);
        }
        Ok(retired)
    }

    pub(crate) async fn lookup(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
    ) -> Result<Option<Route>> {
        self.controller
            .actor()
            .call(move |r| r.lookup(account, device))
            .await
    }

    pub(crate) async fn account_routes(
        &self,
        account: crate::account_auth::AccountId,
    ) -> Result<Vec<(Uuid, super::DeviceRouteMetadata)>> {
        self.controller
            .actor()
            .call(move |r| r.account_routes(account))
            .await
    }

    pub(crate) async fn dispatch_owner(
        &self,
        account: crate::account_auth::AccountId,
        id: Uuid,
    ) -> Result<Option<(Uuid, Route)>> {
        self.controller
            .actor()
            .call(move |r| r.dispatch_owner(account, id))
            .await
    }

    pub(crate) async fn register_transfer(
        &self,
        id: Uuid,
        grant: crate::oauth_issuer::TransferGrant,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_transfer(id, &grant, device, route))
            .await
    }

    pub(crate) async fn register_transfer_for_owner(
        &self,
        id: Uuid,
        grant: crate::oauth_issuer::TransferGrant,
        owner: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_transfer_for_owner(id, &grant, owner, device, route))
            .await
    }

    pub(crate) async fn transfer_owner(
        &self,
        id: Uuid,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<Option<(Uuid, Route)>> {
        self.controller
            .actor()
            .call(move |r| r.transfer_owner(id, &grant))
            .await
    }

    pub(crate) async fn retire_transfer(&self, id: Uuid) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.retire_transfer(id))
            .await
    }

    pub(crate) async fn register_copy_sink(
        &self,
        sink: CopySink,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_copy_sink(sink, &grant))
            .await
    }

    pub(crate) async fn copy_sink_current(
        &self,
        sink: CopySink,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.copy_sink_current(sink, &grant))
            .await
    }

    pub(crate) async fn retire_copy_sink(&self, sink: CopySink) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.retire_copy_sink(sink))
            .await
    }

    pub(crate) async fn forward_copy_open(
        &self,
        request: &ForwardRequest,
        _guard: Guard,
    ) -> Result<serde_json::Value> {
        ensure!(
            request.from == self.node() && request.tool == "_cluster_copy_sink_open",
            "invalid copy control"
        );
        self.broker.forward(request).await
    }

    pub(crate) async fn forward_copy_data(
        &self,
        sink: CopySink,
        grant: crate::oauth_issuer::TransferGrant,
        request: axum::http::Request<axum::body::Body>,
        guard: Guard,
    ) -> Result<axum::http::Response<axum::body::Body>> {
        let prefix = format!("/file-transfer/internal-copy/{}/", sink.child);
        ensure!(
            request
                .uri()
                .path()
                .strip_prefix(&prefix)
                .is_some_and(|op| matches!(op, "data" | "finish" | "abort")),
            "copy data identity mismatch"
        );
        let addr = self
            .controller
            .actor()
            .call(move |r| r.copy_data_endpoint(sink, &grant))
            .await?
            .ok_or_else(|| anyhow::anyhow!("copy destination route lost"))?;
        self.peer_data
            .get()
            .ok_or_else(|| anyhow::anyhow!("cluster data plane unavailable"))?
            .forward_copy(addr, request, guard)
            .await
    }

    pub(crate) async fn register_shared_copy_parent(
        &self,
        pair: CopyPairAuthority,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_shared_copy_parent(pair, &grant))
            .await
    }

    pub(crate) async fn register_shared_copy_sink(
        &self,
        pair: CopyPairAuthority,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.register_shared_copy_sink(pair, &grant))
            .await
    }

    pub(crate) async fn shared_copy_sink_current(
        &self,
        pair: CopyPairAuthority,
        grant: crate::oauth_issuer::TransferGrant,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.shared_copy_sink_current(pair, &grant))
            .await
    }

    pub(crate) async fn forward_shared_copy_data(
        &self,
        pair: CopyPairAuthority,
        grant: crate::oauth_issuer::TransferGrant,
        request: axum::http::Request<axum::body::Body>,
        guard: Guard,
    ) -> Result<axum::http::Response<axum::body::Body>> {
        let prefix = format!("/file-transfer/internal-copy/{}/", pair.child);
        let op = request
            .uri()
            .path()
            .strip_prefix(&prefix)
            .context("shared copy route identity mismatch")?;
        ensure!(
            matches!(op, "data" | "finish" | "abort"),
            "invalid shared copy data operation"
        );
        let cleanup = op == "abort";
        let addr = self
            .controller
            .actor()
            .call(move |r| r.shared_copy_data_endpoint(pair, &grant, cleanup))
            .await?
            .context("shared copy destination unavailable")?;
        self.peer_data
            .get()
            .context("cluster data plane unavailable")?
            .forward_copy(addr, request, guard)
            .await
    }

    pub(crate) async fn forward(&self, request: &ForwardRequest) -> Result<serde_json::Value> {
        self.forward_admitted(request, None).await
    }

    /// A handler accepted before drain may finish that exact in-flight
    /// request. A new request arriving on an old pinned connection cannot
    /// acquire an unrelated work guard and receives a definitive refusal.
    pub(crate) async fn forward_admitted(
        &self,
        request: &ForwardRequest,
        parent: Option<&Guard>,
    ) -> Result<serde_json::Value> {
        let _guard = self
            .admit(Work::Call)
            .or_else(|| parent.and_then(|guard| self.continue_connected(guard, Work::Call)))
            .ok_or_else(|| {
                super::broker::trace_forward_failure(request, "ingress_not_admitted");
                super::forward::ForwardFailure::NotSent
            })?;
        self.broker.forward(request).await
    }

    pub(crate) async fn subscribe_forward(&self) -> Result<async_nats::Subscriber> {
        self.broker.subscribe_forward().await
    }

    pub(crate) fn decode_forward(&self, msg: async_nats::Message) -> Option<InboundForward> {
        self.broker.decode_forward(msg)
    }

    pub(crate) async fn answer_forward(
        &self,
        inbound: InboundForward,
        result: serde_json::Value,
    ) -> Result<()> {
        self.broker.answer_forward(inbound, result).await
    }

    pub(crate) async fn subscribe_http(&self) -> Result<async_nats::Subscriber> {
        self.broker.subscribe_http().await
    }

    pub(crate) async fn forward_http(&self, request: &HttpForward) -> Result<HttpReply> {
        let _guard = self
            .admit(Work::Flow)
            .ok_or_else(|| anyhow::anyhow!("cluster HTTP source unavailable"))?;
        ensure!(
            self.flow_owner(request.key).await? == Some(request.to),
            "cluster HTTP route unavailable"
        );
        self.broker.forward_http(request).await
    }

    pub(crate) fn decode_http(&self, msg: async_nats::Message) -> Option<InboundHttp> {
        self.broker.decode_http(msg)
    }

    // Keep this guard through the real issuer handler and the reply. A route
    // record alone does not prove the original authorization or permit work.
    pub(crate) async fn hold_forwarded_http(&self, request: &HttpForward) -> Option<Guard> {
        request.validate(self.node()).ok()?;
        if !self.peer_live(request.from).await.ok()?
            || self.flow_owner(request.key).await.ok()? != Some(self.node())
        {
            return None;
        }
        self.hold_flow(request.key).await
    }

    pub(crate) async fn answer_http(&self, inbound: InboundHttp, reply: HttpReply) -> Result<()> {
        self.broker.answer_http(inbound, reply).await
    }

    pub(crate) async fn peer_live(&self, node: Uuid) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.peer_live(node))
            .await
    }

    pub(crate) async fn claim_device(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        generation: Uuid,
    ) -> Result<Option<DeviceLease>> {
        self.claim_device_from_standby(account, device, generation, None)
            .await
    }

    pub(crate) async fn standby_eligible(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        source: Uuid,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.standby_eligible(account, device, source))
            .await
    }

    pub(crate) async fn planned_transition(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.planned_transition(account, device))
            .await
    }

    pub(crate) async fn claim_device_from_standby(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        generation: Uuid,
        source: Option<Uuid>,
    ) -> Result<Option<DeviceLease>> {
        let Some(guard) = self.admit(Work::Connection) else {
            return Ok(None);
        };
        let registry = self.controller.actor();
        let Some(route) = registry
            .call(move |r| r.claim_pending_from_standby(account, device, generation, source))
            .await?
        else {
            return Ok(None);
        };
        let (lost, wait) = watch::channel(false);
        let renew_registry = registry.clone();
        let controller = self.controller.clone();
        let renew = tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(LEASE_SECONDS as u64 / 3));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                timer.tick().await;
                if matches!(controller.snapshot().phase, Phase::Faulted | Phase::Sealed)
                    || !matches!(
                        renew_registry
                            .call(move |r| r.renew(account, device, route))
                            .await,
                        Ok(true)
                    )
                {
                    let _ = lost.send(true);
                    break;
                }
            }
        });
        Ok(Some(DeviceLease {
            route,
            account,
            device,
            registry,
            renew,
            wait,
            guard: Some(Arc::new(guard)),
        }))
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.responder.abort();
        self.heartbeat.abort();
    }
}

pub(crate) struct DeviceLease {
    route: Route,
    account: crate::account_auth::AccountId,
    device: Uuid,
    registry: Actor,
    renew: JoinHandle<()>,
    wait: watch::Receiver<bool>,
    guard: Option<Arc<Guard>>,
}

impl DeviceLease {
    pub(crate) fn continuation_parent(&self) -> Option<Arc<Guard>> {
        self.guard.clone()
    }
    pub(crate) fn route(&self) -> Route {
        self.route
    }

    pub(crate) fn lost(&self) -> bool {
        *self.wait.borrow() || self.renew.is_finished()
    }

    pub(crate) fn loss_receiver(&self) -> watch::Receiver<bool> {
        self.wait.clone()
    }

    pub(crate) async fn publish(&self) -> Result<bool> {
        self.publish_with_sharing(None, None).await
    }

    pub(crate) async fn publish_with_sharing(
        &self,
        owner_managed_sharing: Option<bool>,
        release_version: Option<String>,
    ) -> Result<bool> {
        let account = self.account;
        let device = self.device;
        let route = self.route;
        self.registry
            .call(move |r| {
                r.publish_with_sharing(
                    account,
                    device,
                    route,
                    owner_managed_sharing,
                    release_version,
                )
            })
            .await
    }

    pub(crate) async fn release(mut self) -> Result<()> {
        self.renew.abort();
        let account = self.account;
        let device = self.device;
        let route = self.route;
        let released = self
            .registry
            .call(move |r| r.release(account, device, route))
            .await?;
        ensure!(released || self.lost(), "device route release refused");
        self.guard.take();
        Ok(())
    }
}

impl Drop for DeviceLease {
    fn drop(&mut self) {
        self.renew.abort();
        // Never block a Tokio worker in Drop. Keep its counted local guard
        // until the exact durable route release attempt returns.
        if let Some(guard) = self.guard.take() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let registry = self.registry.clone();
                let account = self.account;
                let device = self.device;
                let route = self.route;
                runtime.spawn(async move {
                    let _guard = guard;
                    let _ = registry
                        .call(move |r| r.release(account, device, route))
                        .await;
                });
            }
        }
    }
}

pub(crate) async fn wait_for_loss(receiver: &mut Option<watch::Receiver<bool>>) {
    if let Some(receiver) = receiver {
        if !*receiver.borrow() {
            let _ = receiver.changed().await;
        }
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_auth::AccountId;

    fn broker() -> Result<BrokerConfig> {
        Ok(BrokerConfig {
            endpoint: std::env::var("AIC_TEST_NATS_ENDPOINT")?,
            user: std::env::var("AIC_TEST_NATS_USER")?,
            password: std::env::var("AIC_TEST_NATS_PASSWORD")?,
            ca: std::env::var("AIC_TEST_NATS_CA")?.into(),
        })
    }

    #[tokio::test]
    #[ignore = "requires disposable initialized PostgreSQL and TLS NATS fixture"]
    async fn actual_nodes_drain_and_handoff_device_route() -> Result<()> {
        let cfg = PostgresConfig::from_env()?;
        let account = AccountId::new();
        let device = Uuid::new_v4();
        let dest_device = Uuid::new_v4();
        let setup = cfg.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut registry = super::super::Registry::connect(&setup)?;
            // Durable relay triggers use the same schema search path as the
            // normal relay connection; a raw registry fixture must set it too.
            registry
                .client
                .batch_execute("SET search_path TO aic_relay, pg_catalog")
                .map_err(|e| anyhow::anyhow!("fixture relay schema: {:?}", e.code()))?;
            let hash = crate::wire::digest(&crate::wire::secret());
            registry
                .client
                .execute(
                    "INSERT INTO aic_auth.local_accounts(id,created,auth_version) VALUES($1,1,1)",
                    &[&account.db()],
                )
                .map_err(|e| anyhow::anyhow!("fixture auth account insert: {:?}", e.code()))?;
            registry
                .client
                .execute(
                    "INSERT INTO aic_relay.tenant_owners(account_id) VALUES($1)",
                    &[&account.db()],
                )
                .map_err(|e| anyhow::anyhow!("fixture owner insert: {:?}", e.code()))?;
            registry
                .client
                .execute(
                    "INSERT INTO aic_relay.devices(id,name,token_hash,revoked,account_id)
                 VALUES($1,'cluster-runtime-fixture',$2,0,$3)",
                    &[&device.to_string(), &hash.as_slice(), &account.db()],
                )
                .map_err(|e| anyhow::anyhow!("fixture device insert: {:?}", e.code()))?;
            let dest_hash = crate::wire::digest(&crate::wire::secret());
            registry
                .client
                .execute(
                    "INSERT INTO aic_relay.devices(id,name,token_hash,revoked,account_id)
                 VALUES($1,'cluster-runtime-sink',$2,0,$3)",
                    &[
                        &dest_device.to_string(),
                        &dest_hash.as_slice(),
                        &account.db(),
                    ],
                )
                .map_err(|e| anyhow::anyhow!("fixture sink insert: {:?}", e.code()))?;
            Ok(())
        })
        .await??;
        let a = Runtime::open(cfg.clone(), broker()?).await?;
        let b = Runtime::open(cfg, broker()?).await?;
        assert!(a.ready() && b.ready());
        let lease = a
            .claim_device(account, device, Uuid::new_v4())
            .await?
            .unwrap();
        assert_eq!(b.lookup(account, device).await?, None);
        assert!(lease.publish().await?);
        assert_eq!(b.lookup(account, device).await?, Some(lease.route()));
        assert!(
            b.claim_device(account, device, Uuid::new_v4())
                .await?
                .is_none()
        );
        let grant = crate::oauth_issuer::TransferGrant {
            account,
            client_id: "fixture-client".into(),
            family: Uuid::new_v4(),
        };
        let request = ForwardRequest::new(
            b.node(),
            lease.route(),
            account,
            device,
            &grant,
            [9; 32],
            "ping".into(),
            serde_json::json!({}),
        )?;
        let transfer_id = Uuid::new_v4();
        assert!(
            a.register_transfer(transfer_id, grant.clone(), device, lease.route())
                .await?
        );
        assert!(
            !a.register_transfer(transfer_id, grant.clone(), device, lease.route())
                .await?
        );
        assert!(
            !b.register_transfer(transfer_id, grant.clone(), device, lease.route())
                .await?
        );
        assert_eq!(
            b.transfer_owner(transfer_id, grant.clone()).await?,
            Some((device, lease.route()))
        );
        let mut foreign = grant.clone();
        foreign.family = Uuid::new_v4();
        assert!(b.transfer_owner(transfer_id, foreign).await?.is_none());
        assert!(!b.retire_transfer(transfer_id).await?);
        let dest_lease = b
            .claim_device(account, dest_device, Uuid::new_v4())
            .await?
            .unwrap();
        let sink = CopySink {
            parent: transfer_id,
            child: Uuid::new_v4(),
            source: CopyEndpoint {
                device,
                route: lease.route(),
            },
            destination: CopyEndpoint {
                device: dest_device,
                route: dest_lease.route(),
            },
        };
        assert!(!b.register_copy_sink(sink, grant.clone()).await?); // unpublished destination
        assert!(dest_lease.publish().await?);
        let mut wrong_grant = grant.clone();
        wrong_grant.family = Uuid::new_v4();
        assert!(!b.register_copy_sink(sink, wrong_grant.clone()).await?);
        assert!(!a.register_copy_sink(sink, grant.clone()).await?);
        let mut stale = sink;
        stale.destination.route.fence += 1;
        assert!(!b.register_copy_sink(stale, grant.clone()).await?);
        assert!(b.register_copy_sink(sink, grant.clone()).await?);
        assert!(!b.register_copy_sink(sink, grant.clone()).await?);
        let mut duplicate = sink;
        duplicate.child = Uuid::new_v4();
        assert!(!b.register_copy_sink(duplicate, grant.clone()).await?);
        assert!(a.copy_sink_current(sink, grant.clone()).await?);
        assert!(b.copy_sink_current(sink, grant.clone()).await?);
        assert!(!b.copy_sink_current(sink, wrong_grant).await?);
        assert!(!a.copy_sink_current(stale, grant.clone()).await?);
        assert!(!a.retire_copy_sink(sink).await?);
        assert!(b.retire_copy_sink(sink).await?);
        assert!(!b.retire_copy_sink(sink).await?);
        assert!(!a.copy_sink_current(sink, grant.clone()).await?);
        assert!(!b.register_copy_sink(duplicate, grant.clone()).await?);
        // The parent can still be read for terminal status; child retirement
        // must not retire or charge the original parent operation.
        assert_eq!(
            b.transfer_owner(transfer_id, grant.clone()).await?,
            Some((device, lease.route()))
        );
        // A second parent proves a replacement destination generation
        // cannot continue the original child.
        let second = Uuid::new_v4();
        assert!(
            a.register_transfer(second, grant.clone(), device, lease.route())
                .await?
        );
        let mut sink2 = sink;
        sink2.parent = second;
        sink2.child = Uuid::new_v4();
        assert!(b.register_copy_sink(sink2, grant.clone()).await?);
        dest_lease.release().await?;
        assert!(!b.copy_sink_current(sink2, grant.clone()).await?);
        let dest_next = b
            .claim_device(account, dest_device, Uuid::new_v4())
            .await?
            .unwrap();
        assert!(dest_next.publish().await?);
        assert!(!a.copy_sink_current(sink2, grant.clone()).await?);
        assert!(a.retire_transfer(second).await?);
        assert!(b.retire_copy_sink(sink2).await?);
        dest_next.release().await?;
        let mut sub = a.subscribe_forward().await?;
        let (response, receipt) = tokio::join!(b.forward(&request), async {
            let message = tokio::time::timeout(Duration::from_secs(3), sub.next())
                .await?
                .ok_or_else(|| anyhow::anyhow!("forward subscription closed"))?;
            let inbound = a
                .decode_forward(message)
                .ok_or_else(|| anyhow::anyhow!("invalid forwarded fixture"))?;
            assert_eq!(inbound.request.id, request.id);
            assert_eq!(inbound.request.validate(a.node())?, account);
            assert_eq!(inbound.request.device, device);
            assert_eq!(inbound.request.route, lease.route());
            a.answer_forward(inbound, serde_json::json!({"fixture":"forwarded"}))
                .await
        });
        receipt?;
        assert_eq!(response?, serde_json::json!({"fixture":"forwarded"}));
        use super::super::transient::FlowKind;
        let consent_secret = crate::wire::secret();
        let consent = FlowKey {
            kind: FlowKind::Consent,
            hash: crate::wire::digest(&consent_secret),
        };
        let code = FlowKey {
            kind: FlowKind::AuthorizationCode,
            hash: crate::wire::digest(&crate::wire::secret()),
        };
        let alien = FlowKey {
            kind: FlowKind::OidcState,
            hash: crate::wire::digest(&crate::wire::secret()),
        };
        let ttl = Duration::from_secs(300);
        assert!(a.register_flow(consent, Some(account), ttl).await?);
        assert_eq!(b.flow_owner(consent).await?, Some(a.node()));
        assert!(b.hold_flow(consent).await.is_none());
        assert!(!b.register_flow(consent, Some(account), ttl).await?);
        let handler = a.hold_flow(consent).await.unwrap();
        let transfer = a.admit(Work::Transfer).unwrap();
        assert!(a.begin_drain(b.node()).await?);
        assert!(a.admit(Work::Transfer).is_none());
        let stream = transfer.continue_with(Work::Transfer).unwrap();
        drop(transfer);
        // A real authenticated NATS request carries the same validated flow
        // through an already-draining recipient; cookies remain separate.
        let mut http_sub = a.subscribe_http().await?;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "host",
            axum::http::HeaderValue::from_static("fixture.example"),
        );
        let http = HttpForward::new(
            b.node(),
            a.node(),
            &axum::http::Method::GET,
            &format!("/authorize/resume?consent_id={consent_secret}").parse()?,
            &headers,
            axum::body::Bytes::new(),
        )?;
        let (http_response, receipt) = tokio::join!(b.forward_http(&http), async {
            let message = tokio::time::timeout(Duration::from_secs(3), http_sub.next())
                .await?
                .ok_or_else(|| anyhow::anyhow!("HTTP subscription closed"))?;
            let inbound = a
                .decode_http(message)
                .ok_or_else(|| anyhow::anyhow!("invalid HTTP fixture"))?;
            let _guard = a
                .hold_forwarded_http(&inbound.request)
                .await
                .ok_or_else(|| anyhow::anyhow!("HTTP flow continuation denied"))?;
            assert_eq!(inbound.request.key, consent);
            let mut headers = axum::http::HeaderMap::new();
            headers.append("set-cookie", axum::http::HeaderValue::from_static("a=one"));
            headers.append("set-cookie", axum::http::HeaderValue::from_static("b=two"));
            let reply = HttpReply::new(
                &inbound.request,
                axum::http::StatusCode::OK,
                &headers,
                axum::body::Bytes::from_static(b"fixture"),
            )?;
            a.answer_http(inbound, reply).await
        });
        receipt?;
        let (status, headers, body) = http_response?.validate(&http)?;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);
        assert_eq!(&body[..], b"fixture");
        assert!(!a.register_flow(alien, Some(account), ttl).await?);
        assert!(!b.continue_flow(consent, code, Some(account), ttl).await?);
        assert!(a.continue_flow(consent, code, Some(account), ttl).await?);
        assert_eq!(b.flow_owner(code).await?, Some(a.node()));
        assert!(a.retire_flow(consent).await?);
        assert!(!a.retire_flow(consent).await?);
        assert!(a.hold_flow(consent).await.is_none());
        assert!(a.retire_flow(code).await?);
        assert!(!a.ready());
        assert!(a.admit(Work::Call).is_none());
        assert!(!a.finish_drain(b.node()).await?);
        let old = lease.route();
        assert!(b.standby_eligible(account, device, old.generation).await?);
        assert!(!a.standby_eligible(account, device, old.generation).await?);
        assert!(!b.standby_eligible(account, device, Uuid::new_v4()).await?);
        assert!(b.planned_transition(account, device).await?);
        assert!(
            b.claim_device_from_standby(account, device, Uuid::new_v4(), Some(old.generation))
                .await?
                .is_none(),
            "standby cannot replace a still-live route"
        );
        assert_eq!(b.lookup(account, device).await?, Some(old));
        lease.release().await?;
        // A terminal status remains on the exact transfer coordinator even
        // after the actual device route is retired.
        assert_eq!(
            b.transfer_owner(transfer_id, grant.clone()).await?,
            Some((device, old))
        );
        assert!(a.retire_transfer(transfer_id).await?);
        assert!(
            b.transfer_owner(transfer_id, grant.clone())
                .await?
                .is_none()
        );
        // Route retirement alone must not allow shutdown of a running handler.
        assert!(!a.finish_drain(b.node()).await?);
        drop(handler);
        // An independently held binary response is sufficient to keep
        // the node draining after device and OAuth routes are retired.
        assert!(!a.finish_drain(b.node()).await?);
        drop(stream);
        // Releasing the old route is not a proof of peer readiness.
        assert_eq!(a.pending_handoffs().await?, 1);
        assert!(!a.finish_drain(b.node()).await?);
        assert!(!b.standby_eligible(account, device, old.generation).await?);
        assert!(
            b.claim_device_from_standby(account, device, Uuid::new_v4(), Some(Uuid::new_v4()))
                .await?
                .is_none(),
            "stale standby cannot claim released route"
        );
        let next = b
            .claim_device_from_standby(account, device, Uuid::new_v4(), Some(old.generation))
            .await?
            .unwrap();
        assert!(next.route().fence > old.fence);
        assert_eq!(a.lookup(account, device).await?, None);
        assert_eq!(a.routable_connections().await?, 0);
        assert_eq!(b.routable_connections().await?, 0);
        assert!(!a.finish_drain(b.node()).await?);
        assert!(next.publish().await?);
        assert_eq!(b.routable_connections().await?, 1);
        assert_eq!(a.pending_handoffs().await?, 0);
        assert!(a.finish_drain(b.node()).await?);
        assert_eq!(a.lookup(account, device).await?, Some(next.route()));
        // Let the actual autonomous heartbeat execute after durable stop.
        // It must stop normally without reviving or faulting this incarnation.
        tokio::time::sleep(Duration::from_secs(LEASE_SECONDS as u64 / 3 + 1)).await;
        assert_eq!(a.snapshot().phase, Phase::Sealed);
        assert!(!a.ready());
        assert!(!a.transport_ready());
        assert!(a.verify_seal_peer(b.node()).await);
        assert!(!a.verify_seal_peer(a.node()).await);
        assert!(a.admit(Work::Call).is_none());
        let node = a.node().to_string();
        let state = a.controller.actor().call(move |r| {
            let row = r.client.query_one(
                "SELECT phase,(SELECT COUNT(*) FROM aic_cluster.device_routes WHERE node_id=$1 AND expires_at>clock_timestamp()) FROM aic_cluster.nodes WHERE id=$1",
                &[&node],
            )?;
            Ok((row.get::<_,String>(0),row.get::<_,i64>(1)))
        }).await?;
        assert_eq!(state, ("stopped".into(), 0));
        assert!(b.ready());
        assert_eq!(a.lookup(account, device).await?, Some(next.route()));
        next.release().await?;
        Ok(())
    }
}

impl Runtime {
    pub(crate) async fn result_owner(
        &self,
        account: crate::account_auth::AccountId,
        id: Uuid,
    ) -> Result<Option<(Uuid, Route)>> {
        self.controller
            .actor()
            .call(move |r| r.result_owner(account, id))
            .await
    }
    pub(crate) async fn retained_result_peer(&self, peer: Uuid) -> Result<bool> {
        if self.peer_data.get().is_none() {
            return Ok(false);
        }
        self.controller
            .actor()
            .call(move |r| r.result_handoff_peer(peer))
            .await
    }
    pub(crate) async fn prepare_result_offer(
        &self,
        mut offer: super::retained_results::Offer,
        expires: Instant,
    ) -> Result<Option<std::net::SocketAddr>> {
        self.controller
            .actor()
            .call(move |r| {
                offer.ttl_ms = expires
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(600_000) as i64;
                if offer.ttl_ms == 0 {
                    return Ok(None);
                }
                r.prepare_result_handoff(&offer)
            })
            .await
    }
    pub(crate) async fn read_result_ticket(
        &self,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
    ) -> Result<Option<super::retained_results::Ticket>> {
        self.controller
            .actor()
            .call(move |r| r.read_result_ticket(id, attempt, hash))
            .await
    }
    pub(crate) async fn commit_result_ticket(
        &self,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.commit_result_ticket(id, attempt, hash))
            .await
    }
    pub(crate) async fn recover_result_handoff(
        &self,
        account: crate::account_auth::AccountId,
        id: Uuid,
        attempt: Uuid,
        hash: [u8; 32],
        ttl_ms: i64,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.recover_result_handoff(account, id, attempt, hash, ttl_ms))
            .await
    }
    pub(crate) fn hold_result_read(&self) -> Option<Guard> {
        self.transport_ready()
            .then(|| self.controller.hold_result_read())
            .flatten()
    }
    pub(crate) async fn forward_result_read(
        &self,
        request: &ForwardRequest,
    ) -> Result<serde_json::Value> {
        let _guard = self
            .hold_result_read()
            .context("retained result read unavailable")?;
        ensure!(
            request.tool == "get_tool_result" && request.shared.is_none(),
            "invalid result read"
        );
        let id = request.args["call_id"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .context("invalid result read")?;
        let account = crate::account_auth::AccountId::from_db(&request.account)?;
        ensure!(
            matches!(self.result_owner(account,id).await,Ok(Some((device,route))) if device==request.device && route==request.route),
            "result route changed"
        );
        self.broker.forward(request).await
    }
    pub(crate) async fn cancel_uncommitted_result_ticket(
        &self,
        account: crate::account_auth::AccountId,
        id: Uuid,
    ) -> Result<()> {
        self.controller
            .actor()
            .call(move |r| r.cancel_uncommitted_result_ticket(account, id))
            .await
    }
    pub(crate) async fn touch_result_route(
        &self,
        account: crate::account_auth::AccountId,
        id: Uuid,
    ) -> Result<()> {
        self.controller
            .actor()
            .call(move |r| r.touch_result_route(account, id))
            .await
    }
    pub(crate) async fn send_retained_result(
        &self,
        addr: std::net::SocketAddr,
        id: Uuid,
        attempt: Uuid,
        token: &str,
        bytes: Vec<u8>,
    ) -> Result<[u8; 32]> {
        self.peer_data
            .get()
            .context("peer result data unavailable")?
            .send_retained_result(addr, id, attempt, token, bytes)
            .await
    }
}

pub(crate) use super::broker::InboundWebUpdate;
impl Runtime {
    pub(crate) async fn account_web_updates(
        &self,
        account: crate::account_auth::AccountId,
    ) -> Result<Vec<(Uuid, super::web_update::UpdateView)>> {
        self.controller
            .actor()
            .call(move |r| r.account_web_updates(account))
            .await
    }
    pub(crate) async fn publish_web_update(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
        o: super::web_update::Observation,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.publish_web_update(account, device, route, o))
            .await
    }
    pub(crate) async fn web_update_supported(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.web_update_supported(account, device, route))
            .await
    }
    pub(crate) async fn reserve_web_update(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
        offer: Uuid,
        binding: [u8; 32],
    ) -> Result<super::web_update::Admission> {
        self.controller
            .actor()
            .call(move |r| r.reserve_web_update(account, device, route, offer, binding))
            .await
    }
    pub(crate) async fn web_update_current(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
        offer: super::web_update::OfferMetadata,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.web_update_current(account, device, route, offer))
            .await
    }
    pub(crate) async fn set_web_update_phase(
        &self,
        account: crate::account_auth::AccountId,
        device: Uuid,
        route: Route,
        offer: Uuid,
        phase: super::web_update::Phase,
    ) -> Result<bool> {
        self.controller
            .actor()
            .call(move |r| r.set_web_update_phase(account, device, route, offer, phase))
            .await
    }
    pub(crate) fn decode_web_update(&self, m: async_nats::Message) -> Option<InboundWebUpdate> {
        self.broker.decode_web_update(m)
    }
    pub(crate) async fn answer_web_update(
        &self,
        r: InboundWebUpdate,
        o: super::web_update_wire::Outcome,
    ) -> Result<()> {
        self.broker.answer_web_update(r, o).await
    }
    pub(crate) async fn forward_web_update(
        &self,
        r: &super::web_update_wire::WebUpdateRequest,
        parent: &Guard,
    ) -> Result<super::web_update_wire::Outcome> {
        // The exact authenticated browser request admitted before drain may
        // complete its one forwarding attempt. Newly arriving work cannot.
        let Some(_guard) = self
            .admit(Work::Session)
            .or_else(|| self.continue_connected(parent, Work::Session))
        else {
            return Ok(super::web_update_wire::Outcome::Busy);
        };
        self.broker.forward_web_update(r).await
    }
}

impl Runtime {
    pub(crate) fn decode_disconnect(
        &self,
        m: async_nats::Message,
    ) -> Option<super::broker::InboundDisconnect> {
        self.broker.decode_disconnect(m)
    }
    pub(crate) async fn answer_disconnect(
        &self,
        r: super::broker::InboundDisconnect,
        o: super::device_control_wire::DisconnectOutcome,
    ) -> Result<()> {
        self.broker.answer_disconnect(r, o).await
    }
    pub(crate) async fn forward_disconnect(
        &self,
        r: &super::device_control_wire::DisconnectRequest,
        parent: &Guard,
    ) -> Result<super::device_control_wire::DisconnectOutcome> {
        let Some(_guard) = self
            .admit(Work::Session)
            .or_else(|| self.continue_connected(parent, Work::Session))
        else {
            return Ok(super::device_control_wire::DisconnectOutcome::Busy);
        };
        self.broker.forward_disconnect(r).await
    }
}

impl Runtime {
    pub(crate) fn decode_shared_probe(
        &self,
        m: async_nats::Message,
    ) -> Option<super::broker::InboundSharedProbe> {
        self.broker.decode_shared_probe(m)
    }
    pub(crate) async fn answer_shared_probe(
        &self,
        r: super::broker::InboundSharedProbe,
        confirmed: bool,
    ) -> Result<()> {
        self.broker.answer_shared_probe(r, confirmed).await
    }
    pub(crate) async fn forward_shared_probe(
        &self,
        r: &super::device_control_wire::SharedProbeRequest,
    ) -> Result<bool> {
        let Some(_guard) = self.admit(Work::Session) else {
            return Ok(false);
        };
        self.broker.forward_shared_probe(r).await
    }
}
