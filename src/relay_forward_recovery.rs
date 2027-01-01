//! Recover an ambiguous transient broker reply through the exact durable
//! native admission. The request payload is never written to storage.
use super::*;
use crate::{
    db::ForwardObservation,
    device_binding::BindingStamp,
    storage::{
        ClusterGuard,
        cluster_forward::{ForwardFailure, ForwardRequest},
    },
};

#[derive(PartialEq, Eq)]
struct ForwardDevice {
    binding: Option<BindingStamp>,
    // Retained only in memory while the original MCP handler is active.
    credential: [u8; 32],
}

/// A stable ID is useful even when the original packet might still be
/// processed. This is not a pending/admitted claim; the user may poll only
/// this exact ID, never replay the command to discover its outcome.
pub(super) fn uncertain_forward(id: Uuid, shared: bool) -> Value {
    let mut result = fail(if shared {
        "Shared call outcome uncertain; query get_tool_result with this call_id; do not retry automatically."
    } else {
        "Cluster forwarded call outcome uncertain; query get_tool_result with this call_id; do not retry automatically."
    });
    result["structuredContent"] =
        json!({"call_id":id,"status":"uncertain","outcome_uncertain":true});
    result["content"][0]["text"] = json!(format!(
        "{} Call ID: {}",
        result["content"][0]["text"].as_str().unwrap_or_default(),
        id
    ));
    result
}

pub(super) fn known_forward_rejection(value: &Value) -> bool {
    [
        "cluster device route changed; nothing ran",
        "cluster node draining or unavailable; nothing ran",
        "cluster source unavailable; nothing ran",
        "call ID already used; nothing ran",
        "device not paired, revoked or offline",
        "device connection changed; nothing ran",
        "device idle handoff checking; nothing ran",
        "shared device authorization unavailable",
        "shared call route unavailable or duplicate; nothing ran",
        "cluster draining; shared call not admitted",
    ]
    .iter()
    .any(|msg| value == &fail(*msg))
}

pub(super) fn uncertain_forward_reply(value: &Value) -> bool {
    [
        "call worker stopped; execution outcome uncertain; do not retry automatically",
        "call record unavailable; do not retry automatically",
        "could not persist deferred state; execution may be in progress; do not retry automatically",
        "device runtime authorization changed; execution may be uncertain; not retried",
        "device authorization changed; execution may be uncertain; not retried",
        "device revoked or authorization changed; execution may be uncertain; not retried",
    ].iter().any(|msg| value == &fail(*msg))
}

impl Relay {
    pub(super) fn exact_forward_principal(
        &self,
        access: &Access,
        request: &ForwardRequest,
    ) -> bool {
        let Some(grant) = access.grant.as_ref() else {
            return false;
        };
        access.scope == Scope::Tenant(grant.account)
            && grant.account.db() == request.account
            && grant.client_id == request.client
            && grant.family == request.family
            && access.forward_digest == Some(request.credential_digest)
            && self
                .pairing_issuer
                .as_ref()
                .and_then(|issuer| {
                    issuer
                        .capture_transfer_grant_hash(
                            grant.account,
                            &request.client,
                            &request.credential_digest,
                        )
                        .ok()
                        .flatten()
                })
                .as_ref()
                == Some(grant)
    }

    fn forward_device(&self, access: &Access, device: Uuid) -> Option<ForwardDevice> {
        let Scope::Tenant(account) = access.scope else {
            return None;
        };
        self.with_current_access(access, |i| {
            let durable = i
                .tenant_db()
                .ok()?
                .tenant_device_snapshot(account, device)
                .ok()??;
            if durable.revoked
                || durable
                    .binding
                    .as_ref()
                    .is_some_and(|b| !b.runtime_activated() || !b.allows(access.client_id()))
            {
                return None;
            }
            Some(ForwardDevice {
                binding: durable.binding.as_ref().map(|b| b.stamp()),
                credential: durable.hash,
            })
        })
        .flatten()
    }

    fn observe_forward(
        &self,
        access: &Access,
        request: &ForwardRequest,
        original: &ForwardDevice,
    ) -> Result<ForwardObservation> {
        if !self.exact_forward_principal(access, request)
            || self.forward_device(access, request.device).as_ref() != Some(original)
        {
            return Ok(ForwardObservation::Denied);
        }
        let grant = access.grant.as_ref().context("missing forward grant")?;
        self.with_current_access(access, |i| {
            i.tenant_db()?.tenant_observe_forward_call(
                grant,
                request.id,
                request.device,
                request.route,
                original.binding.as_ref(),
                &request.tool,
                &request.credential_digest,
            )
        })
        .unwrap_or(Ok(ForwardObservation::Denied))
    }

    pub(super) async fn forward_personal_call(
        &self,
        mut request: ForwardRequest,
        access: &Access,
        parent: Option<&ClusterGuard>,
    ) -> Value {
        let Some(cluster) = self.cluster.as_ref() else {
            return fail("cluster unavailable; nothing ran");
        };
        let Some(grant) = access.grant.as_ref() else {
            return fail("cluster authorization unavailable; nothing ran");
        };
        if !self.exact_forward_principal(access, &request) {
            return fail("cluster authorization unavailable; nothing ran");
        }
        let Some(binding) = self.forward_device(access, request.device) else {
            return fail("device not paired, revoked or offline");
        };
        let mut retried = false;
        loop {
            let sent = cluster.forward_admitted(&request, parent).await;
            let (negative, not_sent) = match sent {
                Ok(value) if uncertain_forward_reply(&value) => (None, false),
                Ok(value) if !known_forward_rejection(&value) => {
                    if self.exact_forward_principal(access, &request)
                        && self.forward_device(access, request.device).as_ref() == Some(&binding)
                    {
                        return value;
                    }
                    return fail("cluster authorization changed; call outcome unavailable");
                }
                Ok(value) => (Some(value), false),
                Err(error) => (
                    None,
                    error.downcast_ref::<ForwardFailure>() == Some(&ForwardFailure::NotSent),
                ),
            };
            // A delayed receiver may be committing at the time of the
            // timeout. Wait a small bounded interval for the exact record;
            // there is no retransmission when the original fence is live.
            let mut observation = self.observe_forward(access, &request, &binding);
            if negative.is_none() && !not_sent {
                for delay in [40, 100, 200] {
                    if !matches!(observation, Ok(ForwardObservation::UnprovenAbsent)) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    observation = self.observe_forward(access, &request, &binding);
                }
            }
            match observation {
                Ok(ForwardObservation::Recorded) => {
                    // Normal result retrieval protects account, family,
                    // binding and current authorization, including any
                    // retained-result move to a surviving node. No replay.
                    let value = self.call_result_cluster(request.id, access).await;
                    if value["structuredContent"]["call_id"] == json!(request.id) {
                        if self.exact_forward_principal(access, &request)
                            && self.forward_device(access, request.device).as_ref()
                                == Some(&binding)
                        {
                            return value;
                        }
                        return fail("cluster authorization changed; call outcome unavailable");
                    }
                    if !self.exact_forward_principal(access, &request) {
                        return fail("cluster authorization changed; outcome may be uncertain");
                    }
                    return uncertain_forward(request.id, false);
                }
                Ok(ForwardObservation::Denied) => {
                    return fail("cluster authorization changed; call outcome unavailable");
                }
                Err(_) => {
                    if not_sent {
                        return fail("cluster forward not sent; nothing ran");
                    }
                    return uncertain_forward(request.id, false);
                }
                Ok(ForwardObservation::UnprovenAbsent | ForwardObservation::FencedAbsent) => {}
            }
            let fenced_absent = matches!(observation, Ok(ForwardObservation::FencedAbsent));
            // Only retarget the SAME logical identity once, on a different
            // route generation/fence. Old/new receivers share the dispatch
            // primary key; the old exact route cannot admit after fencing.
            // Explicit local no-send or the exact receiver's negative reply
            // also proves this attempt was not admitted (no admission row).
            if !retried && parent.is_some() && (fenced_absent || not_sent || negative.is_some()) {
                let explicit_handoff = negative.as_ref().is_some_and(|value| {
                    value == &fail("device idle handoff checking; nothing ran")
                });
                let mut candidate = cluster.lookup(grant.account, request.device).await;
                let planned_handoff = explicit_handoff
                    && matches!(
                        cluster
                            .planned_transition(grant.account, request.device)
                            .await,
                        Ok(true)
                    );
                if planned_handoff {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
                    while !matches!(&candidate,Ok(Some(route)) if *route!=request.route)
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        candidate = cluster.lookup(grant.account, request.device).await;
                    }
                }
                if let Ok(Some(route)) = candidate
                    && (route != request.route || planned_handoff)
                    && self.exact_forward_principal(access, &request)
                    && self.forward_device(access, request.device).as_ref() == Some(&binding)
                {
                    retried = true;
                    if route.node == cluster.node() {
                        return self
                            .dispatch_inner_scoped_identified(
                                request.device,
                                request.tool,
                                request.args,
                                None,
                                access.clone(),
                                false,
                                Some((request.id, route)),
                            )
                            .await;
                    }
                    request.route = route;
                    // Preserve the original 12-second envelope lifetime;
                    // retargeting does not extend authorization or admission time.
                    continue;
                }
            }
            if let Some(value) = negative {
                return value;
            }
            if not_sent || fenced_absent {
                return fail(
                    "cluster forward not admitted; nothing ran; reconnect and retry the request",
                );
            }
            return uncertain_forward(request.id, false);
        }
    }
}
