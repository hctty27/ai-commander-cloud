//! Owner-initiated disconnect must reach the exact existing WSS owner.
//! Browser authority is revalidated at that owner; no forwarding to a new
//! device generation and no retries if the response is lost.
use super::*;
use crate::storage::{
    ClusterRoute, ClusterWork,
    cluster_device_control_wire::{DisconnectOutcome as Outcome, DisconnectRequest},
    cluster_runtime::Runtime,
};

fn response(outcome: Outcome) -> Response {
    match outcome {
        Outcome::Disconnected => Json(ok("device disconnected")).into_response(),
        Outcome::Unauthorized => status(StatusCode::UNAUTHORIZED, "owner authentication required"),
        Outcome::Unavailable | Outcome::Stale => {
            Json(fail("device not paired, revoked or offline")).into_response()
        }
        Outcome::Busy => status(
            StatusCode::SERVICE_UNAVAILABLE,
            "device disconnect temporarily unavailable; nothing ran",
        ),
        Outcome::Unknown => status(
            StatusCode::SERVICE_UNAVAILABLE,
            "device disconnect outcome uncertain; check current device status",
        ),
    }
}

pub(super) async fn disconnect(
    relay: &Relay,
    cluster: &Runtime,
    account: AccountId,
    device: Uuid,
    headers: &HeaderMap,
) -> Response {
    let Some(ingress) = cluster.admit(ClusterWork::Session) else {
        return response(Outcome::Busy);
    };
    {
        let i = relay.inner.lock().unwrap();
        if !i.healthy {
            return response(Outcome::Unknown);
        }
        match i
            .tenant_db()
            .and_then(|db| db.tenant_device_snapshot(account, device))
        {
            Ok(Some(_)) => (),
            Ok(None) => return status(StatusCode::NOT_FOUND, "unknown device"),
            Err(_) => return response(Outcome::Unknown),
        }
    }
    let route = match cluster.lookup(account, device).await {
        Ok(Some(route)) => route,
        Ok(None) => return response(Outcome::Unavailable),
        Err(_) => return response(Outcome::Unknown),
    };
    if route.node == cluster.node() {
        return response(disconnect_local(relay, account, device, route, headers));
    }
    let Ok(request) = DisconnectRequest::new(cluster.node(), route, account, device, headers)
    else {
        return response(Outcome::Unauthorized);
    };
    response(
        cluster
            .forward_disconnect(&request, &ingress)
            .await
            .unwrap_or(Outcome::Unknown),
    )
}

pub(super) async fn receive(relay: &Relay, request: &DisconnectRequest) -> Outcome {
    let Some(cluster) = relay.cluster_runtime() else {
        return Outcome::Unavailable;
    };
    let Ok((account, headers)) = request.validate(cluster.node()) else {
        return Outcome::Unauthorized;
    };
    if !matches!(cluster.peer_live(request.from).await, Ok(true)) {
        return Outcome::Unavailable;
    }
    // Admission on the owner also prevents new work once it begins drain.
    let Some(_guard) = cluster.admit(ClusterWork::Session) else {
        return Outcome::Busy;
    };
    if relay.admin_post(&headers) != Some(Scope::Tenant(account)) {
        return Outcome::Unauthorized;
    }
    if !matches!(cluster.lookup(account,request.device).await,Ok(Some(route)) if route==request.route)
    {
        return Outcome::Stale;
    }
    disconnect_local(relay, account, request.device, request.route, &headers)
}

fn disconnect_local(
    relay: &Relay,
    account: AccountId,
    device: Uuid,
    route: ClusterRoute,
    headers: &HeaderMap,
) -> Outcome {
    let scope = Scope::Tenant(account);
    if relay.admin_post(headers) != Some(scope) {
        return Outcome::Unauthorized;
    }
    let mut i = relay.inner.lock().unwrap();
    if !i.healthy {
        return Outcome::Unknown;
    }
    let Some(d) = i
        .devices
        .get(&device)
        .filter(|d| d.scope == scope && !d.revoked && d.wire_ready())
    else {
        return Outcome::Stale;
    };
    if !i.durable_cluster_device_matches(device, d)
        || !d.conn.as_ref().is_some_and(|c| {
            c.scope == scope && c.runtime.is_some() && c.cluster_route == Some(route)
        })
    {
        return Outcome::Stale;
    }
    let c = i
        .devices
        .get_mut(&device)
        .and_then(|d| d.conn.take())
        .expect("exact checked connection");
    if c.stop.send(ConnectionStop::Shutdown).is_err() {
        return Outcome::Stale;
    }
    audit_for(
        &mut i,
        scope,
        Some(device),
        "agent_connection",
        None,
        "offline",
    );
    Outcome::Disconnected
}

// Read-only member presence. The caller's browser session is independently
// checked at both source and destination. A failed/old/mixed peer response
// remains "unknown", never a false positive.
pub(super) async fn shared_probe(
    relay: &Relay,
    actor: AccountId,
    row: &crate::shared_spaces::MemberDeviceAccess,
    h: &HeaderMap,
) -> bool {
    let Some(cluster) = relay.cluster_runtime() else {
        return false;
    };
    let Ok(Some(route)) = cluster.lookup(row.owner, row.consent.device_id).await else {
        return false;
    };
    let confirmed = if route.node == cluster.node() {
        shared_presence_current(relay, actor, row, h, route, true)
    } else {
        let Ok(request) = crate::storage::cluster_device_control_wire::SharedProbeRequest::new(
            cluster.node(),
            route,
            actor,
            row,
            h,
        ) else {
            return false;
        };
        cluster
            .forward_shared_probe(&request)
            .await
            .unwrap_or(false)
    };
    confirmed
        && matches!(cluster.lookup(row.owner,row.consent.device_id).await,Ok(Some(current)) if current==route)
        && shared_presence_current(relay, actor, row, h, route, false)
}

fn shared_presence_current(
    relay: &Relay,
    actor: AccountId,
    expected: &crate::shared_spaces::MemberDeviceAccess,
    h: &HeaderMap,
    route: ClusterRoute,
    local: bool,
) -> bool {
    relay.pairing_issuer.as_ref().and_then(|issuer| {
        issuer
            .shared_spaces_action(h, false, |store, current_actor| {
                if current_actor != actor
                    || store.role(expected.space.id, actor)?
                        != Some(crate::shared_spaces::Role::Member)
                {
                    return Ok(false);
                }
                let access = store.member_device_access(
                    actor,
                    Some(expected.consent.device_id),
                    Some(expected.space.id),
                )?;
                let Some(row) = access.into_iter().find(|row| row == expected) else {
                    return Ok(false);
                };
                if local {
                    shared_device_http::local_member_connected(relay, store, &row, Some(route))
                } else {
                    store.cluster_authority_current(&row, route)
                }
            })
            .ok()
            .flatten()
    }) == Some(true)
}

pub(super) async fn receive_shared_probe(
    relay: &Relay,
    request: &crate::storage::cluster_device_control_wire::SharedProbeRequest,
) -> bool {
    let Some(cluster) = relay.cluster_runtime() else {
        return false;
    };
    let Ok((actor, owner, headers)) = request.validate(cluster.node()) else {
        return false;
    };
    if !matches!(cluster.peer_live(request.from).await, Ok(true)) {
        return false;
    }
    let Some(_guard) = cluster.admit(ClusterWork::Session) else {
        return false;
    };
    if !matches!(cluster.lookup(owner,request.device).await,Ok(Some(route)) if route==request.route)
    {
        return false;
    }
    relay.pairing_issuer.as_ref().and_then(|issuer| {
        issuer
            .shared_spaces_action(&headers, false, |store, current_actor| {
                if current_actor != actor
                    || store.role(request.space, actor)? != Some(crate::shared_spaces::Role::Member)
                {
                    return Ok(false);
                }
                let access =
                    store.member_device_access(actor, Some(request.device), Some(request.space))?;
                let Some(row) = access.into_iter().find(|row| request.matches_access(row)) else {
                    return Ok(false);
                };
                shared_device_http::local_member_connected(relay, store, &row, Some(request.route))
            })
            .ok()
            .flatten()
    }) == Some(true)
}
