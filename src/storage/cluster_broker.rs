//! Authenticated, TLS-verified node-addressed NATS Core control plane.
//! The broker transports transient requests/replies only. Exact original
//! authorization and fenced native dispatch remain receiver responsibilities.
use super::forward::{ForwardFailure, ForwardReply, ForwardRequest, MAX_FORWARD_BYTES};
use super::http::{HttpForward, HttpReply, MAX_HTTP_WIRE};
use anyhow::{Context, Result, ensure};
use async_nats::{Client, ConnectOptions, Subscriber};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const MAX_CONTROL_BYTES: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub(crate) struct Broker {
    client: Client,
    node: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    version: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeReply {
    version: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
}

fn subject(node: Uuid) -> String {
    format!("aic.cluster.v1.node.{node}")
}

fn forward_subject(node: Uuid) -> String {
    format!("aic.cluster.v1.call.{node}")
}

fn http_subject(node: Uuid) -> String {
    format!("aic.cluster.v1.http.{node}")
}

pub(crate) struct InboundHttp {
    reply: async_nats::Subject,
    pub(crate) request: HttpForward,
}

pub(crate) struct InboundForward {
    reply: async_nats::Subject,
    pub(crate) request: ForwardRequest,
}

pub(super) fn trace_forward_failure(request: &ForwardRequest, stage: &'static str) {
    // Production diagnostics are bounded, category-only; never disclose a
    // tenant, device, call ID, token/digest, arguments or output. Debug
    // fixture route IDs are synthetic and retain the existing deep trace.
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let last = LAST.load(Ordering::Relaxed);
    if now > last
        && LAST
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        eprintln!("cluster forward stage={stage}");
    }
    if cfg!(debug_assertions)
        && std::env::var("AIC_NAMED_HTTPS_MODE").ok().as_deref() == Some("fixture")
        && std::env::var("AIC_TEST_SHARED_CLUSTER_TRACE")
            .ok()
            .as_deref()
            == Some("1")
    {
        eprintln!(
            "AIC_SYNTHETIC_CLUSTER_FORWARD stage={stage} request={} from={} to={} generation={} fence={}",
            request.id,
            request.from,
            request.route.node,
            request.route.generation,
            request.route.fence
        );
    }
}

impl Broker {
    // No embedded credentials or unverified cleartext broker. Use a dedicated
    // operator-provisioned NATS account with scoped publish/subscribe ACLs.
    // Secrets and raw connection errors are never surfaced to callers.
    pub(crate) async fn connect(
        node: Uuid,
        endpoint: &str,
        user: String,
        password: String,
        ca: PathBuf,
    ) -> Result<Self> {
        ensure!(!node.is_nil(), "invalid broker node");
        let parsed = url::Url::parse(endpoint).context("invalid broker endpoint")?;
        ensure!(
            parsed.scheme() == "tls"
                && parsed.host_str().is_some()
                && parsed.port().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && matches!(parsed.path(), "" | "/"),
            "broker endpoint requires explicit TLS and no embedded credentials"
        );
        ensure!(
            !user.is_empty() && !password.is_empty(),
            "broker credentials required"
        );
        let client = ConnectOptions::with_user_and_password(user, password)
            .name(format!("aic-cloud-{node}"))
            .require_tls(true)
            .add_root_certificates(ca)
            .ignore_discovered_servers()
            .connection_timeout(REQUEST_TIMEOUT)
            .request_timeout(Some(REQUEST_TIMEOUT))
            .subscription_capacity(128)
            .client_capacity(128)
            .connect(endpoint)
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker authentication or TLS failed"))?;
        Ok(Self { client, node })
    }

    pub(crate) fn connected(&self) -> bool {
        self.client.connection_state() == async_nats::connection::State::Connected
    }

    pub(crate) async fn subscribe(&self) -> Result<Subscriber> {
        let sub = self
            .client
            .subscribe(subject(self.node))
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker subscription failed"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker flush failed"))?;
        Ok(sub)
    }

    pub(crate) async fn subscribe_forward(&self) -> Result<Subscriber> {
        let sub = self
            .client
            .subscribe(forward_subject(self.node))
            .await
            .map_err(|_| anyhow::anyhow!("cluster forward subscription failed"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker flush failed"))?;
        Ok(sub)
    }

    pub(crate) async fn forward(&self, request: &ForwardRequest) -> Result<serde_json::Value> {
        if !self.connected() || request.from != self.node {
            trace_forward_failure(request, "source_unavailable");
            return Err(ForwardFailure::NotSent.into());
        }
        request.validate(request.route.node).map_err(|_| {
            trace_forward_failure(request, "invalid_request");
            ForwardFailure::NotSent
        })?;
        let body = serde_json::to_vec(request).map_err(|_| ForwardFailure::NotSent)?;
        if body.len() > MAX_FORWARD_BYTES {
            trace_forward_failure(request, "invalid_request_size");
            return Err(ForwardFailure::NotSent.into());
        }
        // NATS Core carries no durable acknowledgement. The caller may
        // consult PostgreSQL's exact logical admission, never blindly retry.
        let response = self
            .client
            .send_request(
                forward_subject(request.route.node),
                async_nats::Request::new()
                    .timeout(Some(Duration::from_secs(5)))
                    .payload(body.into()),
            )
            .await
            .map_err(|_| {
                trace_forward_failure(request, "nats_timeout_or_transport");
                ForwardFailure::Unknown
            })?;
        if response.payload.len() > MAX_FORWARD_BYTES {
            trace_forward_failure(request, "invalid_reply_size");
            return Err(ForwardFailure::Unknown.into());
        }
        let reply: ForwardReply = serde_json::from_slice(&response.payload).map_err(|_| {
            trace_forward_failure(request, "invalid_reply_encoding");
            ForwardFailure::Unknown
        })?;
        reply.into_result(request).map_err(|_| {
            trace_forward_failure(request, "reply_exact_identity_mismatch");
            ForwardFailure::Unknown.into()
        })
    }

    pub(crate) fn decode_forward(&self, message: async_nats::Message) -> Option<InboundForward> {
        if message.subject.as_str() != forward_subject(self.node)
            || message.payload.len() > MAX_FORWARD_BYTES
        {
            return None;
        }
        let reply = message.reply?;
        if !reply.as_str().starts_with("_INBOX.") {
            return None;
        }
        let request: ForwardRequest = serde_json::from_slice(&message.payload).ok()?;
        if request.validate(self.node).is_err() {
            trace_forward_failure(&request, "receiver_exact_request_invalid");
            return None;
        }
        Some(InboundForward { reply, request })
    }

    pub(crate) async fn answer_forward(
        &self,
        inbound: InboundForward,
        result: serde_json::Value,
    ) -> Result<()> {
        ensure!(
            inbound.request.route.node == self.node,
            "wrong forwarded destination"
        );
        let reply = ForwardReply::new(&inbound.request, result);
        let body = serde_json::to_vec(&reply)?;
        ensure!(
            body.len() <= MAX_FORWARD_BYTES,
            "invalid forwarded result size"
        );
        self.client
            .publish(inbound.reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("cluster forward reply failed"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster forward reply flush failed"))?;
        Ok(())
    }

    pub(crate) async fn subscribe_http(&self) -> Result<Subscriber> {
        let sub = self
            .client
            .subscribe(http_subject(self.node))
            .await
            .map_err(|_| anyhow::anyhow!("cluster HTTP subscription failed"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster HTTP subscription flush failed"))?;
        Ok(sub)
    }

    pub(crate) async fn forward_http(&self, request: &HttpForward) -> Result<HttpReply> {
        ensure!(
            self.connected() && request.from == self.node,
            "cluster HTTP source unavailable"
        );
        request.validate(request.to)?;
        let body = serde_json::to_vec(request)
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP request"))?;
        ensure!(
            body.len() <= MAX_HTTP_WIRE,
            "invalid cluster HTTP request size"
        );
        // The external OIDC exchange may take longer than a native ping.
        // A timeout is uncertain, and must never automatically replay.
        let message = self
            .client
            .send_request(
                http_subject(request.to),
                async_nats::Request::new()
                    .timeout(Some(Duration::from_secs(20)))
                    .payload(body.into()),
            )
            .await
            .map_err(|_| {
                anyhow::anyhow!("cluster HTTP outcome uncertain; do not retry automatically")
            })?;
        ensure!(
            message.payload.len() <= MAX_HTTP_WIRE,
            "invalid cluster HTTP reply size"
        );
        let reply: HttpReply = serde_json::from_slice(&message.payload)
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP reply"))?;
        reply.validate(request)?;
        Ok(reply)
    }

    pub(crate) fn decode_http(&self, message: async_nats::Message) -> Option<InboundHttp> {
        if message.subject.as_str() != http_subject(self.node)
            || message.payload.len() > MAX_HTTP_WIRE
        {
            return None;
        }
        let reply = message.reply?;
        if !reply.as_str().starts_with("_INBOX.") {
            return None;
        }
        let request: HttpForward = serde_json::from_slice(&message.payload).ok()?;
        request.validate(self.node).ok()?;
        Some(InboundHttp { reply, request })
    }

    pub(crate) async fn answer_http(&self, inbound: InboundHttp, reply: HttpReply) -> Result<()> {
        ensure!(
            inbound.request.to == self.node,
            "wrong cluster HTTP destination"
        );
        reply.validate(&inbound.request)?;
        let body = serde_json::to_vec(&reply)
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP reply"))?;
        ensure!(
            body.len() <= MAX_HTTP_WIRE,
            "invalid cluster HTTP reply size"
        );
        self.client
            .publish(inbound.reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("cluster HTTP reply failed"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster HTTP reply flush failed"))?;
        Ok(())
    }

    // Probe is safe to repeat, but a timeout is reported explicitly. An
    // internal probe is not evidence of account/device authorization.
    pub(crate) async fn probe(&self, destination: Uuid) -> Result<()> {
        ensure!(
            !destination.is_nil() && destination != self.node,
            "invalid probe destination"
        );
        let request = Probe {
            version: 1,
            id: Uuid::new_v4(),
            from: self.node,
            to: destination,
        };
        let body = serde_json::to_vec(&request)?;
        let response = self
            .client
            .request(subject(destination), body.into())
            .await
            .map_err(|_| anyhow::anyhow!("cluster peer unavailable or outcome unknown"))?;
        ensure!(
            response.payload.len() <= MAX_CONTROL_BYTES,
            "invalid peer reply size"
        );
        let reply: ProbeReply = serde_json::from_slice(&response.payload)?;
        ensure!(
            reply.version == 1
                && reply.id == request.id
                && reply.from == destination
                && reply.to == self.node,
            "wrong cluster peer reply"
        );
        Ok(())
    }

    pub(crate) async fn answer_probe(&self, message: async_nats::Message) -> Result<bool> {
        if message.subject.as_str() != subject(self.node)
            || message.payload.len() > MAX_CONTROL_BYTES
        {
            return Ok(false);
        }
        let Some(reply) = message.reply else {
            return Ok(false);
        };
        // Accept only NATS inbox response subjects, not arbitrary control topics.
        if !reply.as_str().starts_with("_INBOX.") {
            return Ok(false);
        }
        let Ok(probe) = serde_json::from_slice::<Probe>(&message.payload) else {
            return Ok(false);
        };
        if probe.version != 1
            || probe.id.is_nil()
            || probe.to != self.node
            || probe.from.is_nil()
            || probe.from == self.node
        {
            return Ok(false);
        }
        let body = serde_json::to_vec(&ProbeReply {
            version: 1,
            id: probe.id,
            from: self.node,
            to: probe.from,
        })?;
        self.client
            .publish(reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker reply failed"))?;
        // A short-lived responder may drop immediately on drain. Flush the
        // final response before considering the broker exchange complete.
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster broker reply flush failed"))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    // This ignored test is run against a disposable real TLS/auth NATS
    // server in CI, never against production.
    #[tokio::test]
    #[ignore = "requires disposable TLS/authenticated NATS fixture"]
    async fn authenticated_broker_exact_peer() -> Result<()> {
        let endpoint = std::env::var("AIC_TEST_NATS_ENDPOINT")?;
        let user = std::env::var("AIC_TEST_NATS_USER")?;
        let password = std::env::var("AIC_TEST_NATS_PASSWORD")?;
        let ca = PathBuf::from(std::env::var_os("AIC_TEST_NATS_CA").context("fixture CA missing")?);
        let bad = Broker::connect(
            Uuid::new_v4(),
            &endpoint,
            user.clone(),
            "invalid-synthetic-password".into(),
            ca.clone(),
        )
        .await;
        assert!(bad.is_err());
        let a = Broker::connect(
            Uuid::new_v4(),
            &endpoint,
            user.clone(),
            password.clone(),
            ca.clone(),
        )
        .await?;
        let b = Broker::connect(Uuid::new_v4(), &endpoint, user, password, ca).await?;
        let mut sub = b.subscribe().await?;
        let peer = b.node;
        let server = tokio::spawn(async move {
            let message = sub.next().await.context("fixture subscription stopped")?;
            ensure!(b.answer_probe(message).await?, "fixture probe rejected");
            Ok::<_, anyhow::Error>(())
        });
        let (probe, server) = tokio::join!(
            a.probe(peer),
            tokio::time::timeout(Duration::from_secs(5), server)
        );
        server.context("fixture responder did not receive a request")???;
        probe?;
        assert!(a.probe(Uuid::new_v4()).await.is_err());
        Ok(())
    }
}

// Use the existing exact node-addressed control subject and scoped NATS
// ACL; the incompatible typed envelope is decoded only on this path.
fn web_update_subject(node: Uuid) -> String {
    forward_subject(node)
}
pub(crate) struct InboundWebUpdate {
    reply: async_nats::Subject,
    pub(crate) request: super::web_update_wire::WebUpdateRequest,
}
impl Broker {
    pub(crate) async fn forward_web_update(
        &self,
        r: &super::web_update_wire::WebUpdateRequest,
    ) -> Result<super::web_update_wire::Outcome> {
        use super::web_update_wire::{MAX_WIRE, WebUpdateReply};
        ensure!(
            self.connected() && r.from == self.node,
            "cluster web update unavailable"
        );
        r.validate(r.route.node)?;
        let body = serde_json::to_vec(r)
            .map_err(|_| anyhow::anyhow!("invalid cluster web update message"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid cluster web update message");
        let reply = self
            .client
            .send_request(
                web_update_subject(r.route.node),
                async_nats::Request::new()
                    .payload(body.into())
                    .timeout(Some(Duration::from_secs(if r.background {
                        12
                    } else {
                        90
                    }))),
            )
            .await
            .map_err(|_| anyhow::anyhow!("cluster web update outcome unknown"))?;
        ensure!(
            reply.payload.len() <= MAX_WIRE,
            "invalid cluster web update reply"
        );
        let reply: WebUpdateReply = serde_json::from_slice(&reply.payload)
            .map_err(|_| anyhow::anyhow!("invalid cluster web update reply"))?;
        reply.validate(r)?;
        Ok(reply.outcome)
    }
    pub(crate) fn decode_web_update(&self, m: async_nats::Message) -> Option<InboundWebUpdate> {
        use super::web_update_wire::{MAX_WIRE, WebUpdateRequest};
        if m.subject.as_str() != web_update_subject(self.node) || m.payload.len() > MAX_WIRE {
            return None;
        }
        let reply = m.reply?;
        if !reply.as_str().starts_with("_INBOX.") {
            return None;
        }
        let request: WebUpdateRequest = serde_json::from_slice(&m.payload).ok()?;
        request.validate(self.node).ok()?;
        Some(InboundWebUpdate { reply, request })
    }
    pub(crate) async fn answer_web_update(
        &self,
        inbound: InboundWebUpdate,
        outcome: super::web_update_wire::Outcome,
    ) -> Result<()> {
        use super::web_update_wire::{MAX_WIRE, WebUpdateReply};
        let reply = WebUpdateReply::new(&inbound.request, outcome);
        reply.validate(&inbound.request)?;
        let body = serde_json::to_vec(&reply)
            .map_err(|_| anyhow::anyhow!("invalid cluster web update reply"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid cluster web update reply");
        self.client
            .publish(inbound.reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("cluster web update reply unavailable"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("cluster web update reply unavailable"))?;
        Ok(())
    }
}

pub(crate) struct InboundDisconnect {
    reply: async_nats::Subject,
    pub(crate) request: super::device_control_wire::DisconnectRequest,
}
impl Broker {
    pub(crate) async fn forward_disconnect(
        &self,
        r: &super::device_control_wire::DisconnectRequest,
    ) -> Result<super::device_control_wire::DisconnectOutcome> {
        use super::device_control_wire::{DisconnectReply, MAX_WIRE};
        ensure!(
            self.connected() && r.from == self.node,
            "disconnect forwarding unavailable"
        );
        r.validate(r.route.node)?;
        let body =
            serde_json::to_vec(r).map_err(|_| anyhow::anyhow!("invalid disconnect envelope"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid disconnect envelope");
        let reply = self
            .client
            .send_request(
                forward_subject(r.route.node),
                async_nats::Request::new()
                    .payload(body.into())
                    .timeout(Some(Duration::from_secs(12))),
            )
            .await
            .map_err(|_| anyhow::anyhow!("disconnect outcome uncertain"))?;
        ensure!(reply.payload.len() <= MAX_WIRE, "invalid disconnect reply");
        let reply: DisconnectReply = serde_json::from_slice(&reply.payload)
            .map_err(|_| anyhow::anyhow!("invalid disconnect reply"))?;
        reply.validate(r)?;
        Ok(reply.outcome)
    }
    pub(crate) fn decode_disconnect(&self, m: async_nats::Message) -> Option<InboundDisconnect> {
        use super::device_control_wire::{DisconnectRequest, MAX_WIRE};
        if m.subject.as_str() != forward_subject(self.node) || m.payload.len() > MAX_WIRE {
            return None;
        }
        let reply = m.reply?;
        if !reply.as_str().starts_with("_INBOX.") {
            return None;
        }
        let request: DisconnectRequest = serde_json::from_slice(&m.payload).ok()?;
        request.validate(self.node).ok()?;
        Some(InboundDisconnect { reply, request })
    }
    pub(crate) async fn answer_disconnect(
        &self,
        inbound: InboundDisconnect,
        outcome: super::device_control_wire::DisconnectOutcome,
    ) -> Result<()> {
        use super::device_control_wire::{DisconnectReply, MAX_WIRE};
        let reply = DisconnectReply::new(&inbound.request, outcome);
        reply.validate(&inbound.request)?;
        let body =
            serde_json::to_vec(&reply).map_err(|_| anyhow::anyhow!("invalid disconnect reply"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid disconnect reply");
        self.client
            .publish(inbound.reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("disconnect reply unavailable"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("disconnect reply unavailable"))?;
        Ok(())
    }
}

pub(crate) struct InboundSharedProbe {
    reply: async_nats::Subject,
    pub(crate) request: super::device_control_wire::SharedProbeRequest,
}
impl Broker {
    pub(crate) async fn forward_shared_probe(
        &self,
        r: &super::device_control_wire::SharedProbeRequest,
    ) -> Result<bool> {
        use super::device_control_wire::{MAX_WIRE, SharedProbeReply};
        ensure!(
            self.connected() && r.from == self.node,
            "shared presence forwarding unavailable"
        );
        r.validate(r.route.node)?;
        let body = serde_json::to_vec(r)
            .map_err(|_| anyhow::anyhow!("invalid shared presence envelope"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid shared presence envelope");
        let reply = self
            .client
            .send_request(
                forward_subject(r.route.node),
                async_nats::Request::new()
                    .payload(body.into())
                    .timeout(Some(Duration::from_secs(5))),
            )
            .await
            .map_err(|_| anyhow::anyhow!("shared presence unavailable"))?;
        ensure!(
            reply.payload.len() <= MAX_WIRE,
            "invalid shared presence reply"
        );
        let reply: SharedProbeReply = serde_json::from_slice(&reply.payload)
            .map_err(|_| anyhow::anyhow!("invalid shared presence reply"))?;
        reply.validate(r)?;
        Ok(reply.confirmed)
    }
    pub(crate) fn decode_shared_probe(&self, m: async_nats::Message) -> Option<InboundSharedProbe> {
        use super::device_control_wire::{MAX_WIRE, SharedProbeRequest};
        if m.subject.as_str() != forward_subject(self.node) || m.payload.len() > MAX_WIRE {
            return None;
        }
        let reply = m.reply?;
        if !reply.as_str().starts_with("_INBOX.") {
            return None;
        }
        let request: SharedProbeRequest = serde_json::from_slice(&m.payload).ok()?;
        request.validate(self.node).ok()?;
        Some(InboundSharedProbe { reply, request })
    }
    pub(crate) async fn answer_shared_probe(
        &self,
        inbound: InboundSharedProbe,
        confirmed: bool,
    ) -> Result<()> {
        use super::device_control_wire::{MAX_WIRE, SharedProbeReply};
        let reply = SharedProbeReply::new(&inbound.request, confirmed);
        reply.validate(&inbound.request)?;
        let body = serde_json::to_vec(&reply)
            .map_err(|_| anyhow::anyhow!("invalid shared presence reply"))?;
        ensure!(body.len() <= MAX_WIRE, "invalid shared presence reply");
        self.client
            .publish(inbound.reply, body.into())
            .await
            .map_err(|_| anyhow::anyhow!("shared presence reply unavailable"))?;
        self.client
            .flush()
            .await
            .map_err(|_| anyhow::anyhow!("shared presence reply unavailable"))?;
        Ok(())
    }
}
