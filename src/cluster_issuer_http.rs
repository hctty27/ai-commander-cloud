//! Internal, authenticated cluster HTTP forwarding for issuer-owned flows.
//! The receiver invokes the original issuer routes and host gate; no public
//! request header or query parameter can select the internal routing path.
use super::{AuthorizationServer, FlowKey, FlowKind, cluster_route_key, error};
use crate::storage::{
    cluster_http::{HttpForward, HttpReply},
    cluster_runtime::Runtime,
};
use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderValue, Request, StatusCode, header},
    middleware::Next,
    response::Response,
};
use futures_util::StreamExt;
use std::sync::Arc;
use tower::ServiceExt;

#[derive(Clone)]
pub(super) struct RouteContext {
    pub(super) issuer: AuthorizationServer,
    pub(super) relay: crate::relay::Relay,
}

fn missing(key: FlowKey) -> Response {
    match key.kind {
        FlowKind::AuthorizationCode => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        FlowKind::OidcState => error(StatusCode::UNAUTHORIZED, "identity_login_denied"),
        FlowKind::Pairing => error(StatusCode::NOT_FOUND, "pairing code expired or invalid"),
        _ => error(StatusCode::BAD_REQUEST, "invalid_consent"),
    }
}

fn unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "authorization_temporarily_unavailable",
    )
}

async fn retire_if_consumed(
    context: &RouteContext,
    cluster: &Runtime,
    key: FlowKey,
    pair_keys: Option<[FlowKey; 2]>,
) {
    let issuer = &context.issuer;
    if key.kind == FlowKind::Pairing {
        if context.relay.matching_pair_flows(key).is_none() {
            if let Some(keys) = pair_keys {
                for key in keys {
                    let _ = cluster.retire_flow(key).await;
                }
            } else {
                let _ = cluster.retire_flow(key).await;
            }
        }
        return;
    }
    // The local authoritative handler may have refused a bad cookie, CSRF,
    // token client or PKCE. Do not retire a still-live pending credential.
    let exists = match key.kind {
        FlowKind::Consent => issuer.inner.lock().unwrap().pending.contains_key(&key.hash),
        FlowKind::AuthorizationCode => issuer
            .inner
            .lock()
            .unwrap()
            .codes
            .entries
            .contains_key(&key.hash),
        FlowKind::OidcState => issuer
            .oidc
            .as_ref()
            .is_some_and(|oidc| oidc.has_pending_flow(&key.hash)),
        _ => return,
    };
    if !exists {
        let _ = cluster.retire_flow(key).await;
    }
}

pub(super) async fn route(
    State(context): State<RouteContext>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let issuer = &context.issuer;
    let Some(cluster) = issuer.cluster.as_ref() else {
        return next.run(req).await;
    };
    // The gateway gets only a ready/not-ready bit through canonical TLS.
    // No topology, operation control or device metadata is exposed.
    if req.method() == axum::http::Method::GET
        && req
            .uri()
            .path_and_query()
            .is_some_and(|p| p.as_str() == "/health/ready")
    {
        return Response::builder()
            .status(if cluster.ready() {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            })
            .body(Body::empty())
            .expect("static readiness response");
    }
    // Binary transfers bypass the bounded control envelope. The exact
    // coordinator is looked up in the registry, then stream bytes over
    // verified private TLS with the original capability/cookie. The target's
    // ordinary HTTP handler independently authorizes the request.
    if let Some(id) = crate::storage::cluster_data::transfer_path(req.method(), req.uri().path()) {
        let owner = match cluster.transfer_data_owner(id).await {
            Ok(Some(owner)) => owner,
            Ok(None) => return error(StatusCode::NOT_FOUND, "transfer unavailable"),
            Err(_) => return unavailable(),
        };
        let gate = if let Some(shared) = owner.shared.as_ref() {
            // A transfer UUID is routing metadata only. The exact live member
            // bearer/family plus a well-formed single capability must be
            // presented before contacting the coordinator. It verifies the
            // actual capability as well as the native receipt independently.
            let denied = || error(StatusCode::NOT_FOUND, "transfer unavailable");
            let download = req.method() == axum::http::Method::GET;
            let mut caps = req
                .headers()
                .get_all(crate::storage::cluster_data::SHARED_CAPABILITY_HEADER)
                .iter();
            let Some(capability) = caps.next().and_then(|v| v.to_str().ok()) else {
                return denied();
            };
            if req.uri().query().is_some()
                || download != shared.binding.download
                || caps.next().is_some()
                || !crate::wire::canonical_device_secret(capability)
            {
                return denied();
            }
            let Some(token) = crate::relay::bearer(req.headers()) else {
                return denied();
            };
            let hash = crate::wire::digest(token);
            let issuer = issuer.clone();
            let shared = shared.clone();
            let check: crate::storage::cluster_data::SharedHttpGate = Arc::new(move || {
                issuer
                    .with_shared_runtime_bearer(&shared.grant, &hash, |store| {
                        store.cluster_shared_http_current(&shared.grant, shared.binding)
                    })
                    .ok()
                    .flatten()
                    == Some(true)
            });
            if !check() {
                return denied();
            }
            Some(check)
        } else {
            None
        };
        if owner.node == cluster.node() {
            // The actual HTTP entry validates the capability and local native
            // authority, including ongoing request/response body checks.
            return next.run(req).await;
        }
        let gate = if let Some(gate) = gate {
            // Both request/response bounded buffers and a little framing
            // overhead use the existing host-responsive memory admission.
            let reservation = match crate::resources::global_memory_budget()
                .reserve(crate::storage::cluster_data::SHARED_PROXY_WORKING_BYTES)
            {
                Ok(reservation) => reservation,
                Err(_) => return unavailable(),
            };
            let guarded: crate::storage::cluster_data::SharedHttpGate = Arc::new(move || {
                let _ = &reservation;
                gate()
            });
            Some(guarded)
        } else {
            None
        };
        return match cluster
            .forward_transfer_data(owner.address, req, gate)
            .await
        {
            Ok(response) => response,
            Err(error) if error.is::<crate::storage::cluster_data::SharedHttpRevoked>() => {
                self::error(StatusCode::NOT_FOUND, "transfer unavailable")
            }
            Err(_) => unavailable(),
        };
    }
    // Only these exact issuer routes participate; never buffer uploads,
    // WebSockets, relay RPCs or other arbitrary requests.
    if !matches!(
        req.uri().path(),
        "/signin/callback"
            | "/signin/start"
            | "/authorize/resume"
            | "/authorize/browser-decision"
            | "/signin/logout"
            | "/token"
            | "/device/verify"
            | "/device/approve"
            | "/device/poll"
    ) {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let Ok(body) = to_bytes(body, 16 * 1024).await else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(key) = cluster_route_key(&parts.method, &parts.uri, &parts.headers, &body) else {
        // Refresh and invalid requests run their original local validation.
        return next.run(Request::from_parts(parts, Body::from(body))).await;
    };
    let owner = match cluster.flow_owner(key).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return missing(key),
        Err(_) => return unavailable(),
    };
    if owner == cluster.node() {
        let Some(_guard) = cluster.hold_flow(key).await else {
            return unavailable();
        };
        let pair_keys = (key.kind == FlowKind::Pairing)
            .then(|| context.relay.matching_pair_flows(key))
            .flatten();
        let response = next.run(Request::from_parts(parts, Body::from(body))).await;
        retire_if_consumed(&context, cluster, key, pair_keys).await;
        return response;
    }
    // The enclosing canonical host gate already checked HTTP/2 authority and
    // Host consistency. Reconstruct HTTP/1 origin form at the destination.
    let Some(path) = parts.uri.path_and_query() else {
        return unavailable();
    };
    let Ok(uri) = path.as_str().parse() else {
        return unavailable();
    };
    let mut headers = parts.headers;
    let Some((_, expected)) = issuer.issuer.split_once("://") else {
        return unavailable();
    };
    let Ok(host) = HeaderValue::from_str(expected) else {
        return unavailable();
    };
    headers.insert(header::HOST, host);
    let Ok(request) = HttpForward::new(cluster.node(), owner, &parts.method, &uri, &headers, body)
    else {
        return unavailable();
    };
    let Ok(reply) = cluster.forward_http(&request).await else {
        return unavailable();
    };
    let Ok((status, headers, body)) = reply.validate(&request) else {
        return unavailable();
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

pub(super) async fn start(
    context: RouteContext,
    local: Router,
) -> Result<tokio::task::JoinHandle<()>> {
    let cluster = context
        .issuer
        .cluster
        .as_ref()
        .context("issuer cluster unavailable")?
        .clone();
    let mut subscriber = cluster.subscribe_http().await?;
    let permits = Arc::new(tokio::sync::Semaphore::new(64));
    Ok(tokio::spawn(async move {
        while let Some(message) = subscriber.next().await {
            let Some(inbound) = cluster.decode_http(message) else {
                continue;
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                // Under overload drop this internal request; the caller sees
                // an uncertain timeout without retrying or unbounded tasks.
                continue;
            };
            let local = local.clone();
            let cluster = cluster.clone();
            let context = context.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let response = if let Some(_guard) =
                    cluster.hold_forwarded_http(&inbound.request).await
                {
                    let Ok((method, uri, headers, body)) = inbound.request.validate(cluster.node())
                    else {
                        return;
                    };
                    let Ok(mut request) = Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::from(body))
                    else {
                        return;
                    };
                    *request.headers_mut() = headers;
                    // This router is deliberately the ordinary local
                    // issuer router, not the public forwarding router.
                    let key = inbound.request.key;
                    let pair_keys = (key.kind == FlowKind::Pairing)
                        .then(|| context.relay.matching_pair_flows(key))
                        .flatten();
                    let response = local
                        .oneshot(request)
                        .await
                        .unwrap_or_else(|never| match never {});
                    retire_if_consumed(&context, &cluster, key, pair_keys).await;
                    // Hold through serialization and publish, not just
                    // until the handler returns its status.
                    let (parts, body) = response.into_parts();
                    let body = match to_bytes(body, 128 * 1024).await {
                        Ok(body) => body,
                        Err(_) => return,
                    };
                    if let Ok(reply) =
                        HttpReply::new(&inbound.request, parts.status, &parts.headers, body)
                    {
                        let _ = cluster.answer_http(inbound, reply).await;
                    }
                    return;
                } else {
                    unavailable()
                };
                let (parts, body) = response.into_parts();
                if let Ok(body) = to_bytes(body, 128 * 1024).await {
                    if let Ok(reply) =
                        HttpReply::new(&inbound.request, parts.status, &parts.headers, body)
                    {
                        let _ = cluster.answer_http(inbound, reply).await;
                    }
                }
            });
        }
        cluster.fault();
    }))
}
