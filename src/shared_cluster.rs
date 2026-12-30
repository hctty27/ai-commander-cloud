//! Shared cluster routing. The receiving node independently validates
//! the member's exact live bearer/family, immutable receipt and local generation.
//! No owner credential is accepted or constructed, and SQL contains metadata only.
use super::*;
use crate::storage::{
    ClusterRoute,
    cluster_forward::{ForwardRequest, SharedRouteProof},
};
use futures_util::{StreamExt, stream};

const PRESENCE: &str = "_cluster_shared_presence_v2";
const RESULT: &str = "_cluster_shared_result_v2";
pub(in crate::relay) fn enabled(s: &Relay) -> bool {
    s.tenant && super::cluster_enabled(s.cluster.is_some())
}

#[derive(Clone)]
struct Candidate {
    access: MemberDeviceAccess,
    route: ClusterRoute,
    name: String,
    platform: Option<DevicePlatform>,
}
fn rows(
    s: &Relay,
    actor: &TransferGrant,
    device: Option<Uuid>,
    space: Option<Uuid>,
) -> Result<Vec<MemberDeviceAccess>> {
    Ok(s.pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?
        .with_shared_runtime_grant(actor, |store| {
            store.member_device_access(actor.account, device, space)
        })?
        .unwrap_or_default())
}
fn route_current(
    s: &Relay,
    actor: &TransferGrant,
    proof: &SharedRouteProof,
    route: ClusterRoute,
) -> Result<Option<MemberDeviceAccess>> {
    Ok(s.pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?
        .with_shared_runtime_grant(actor, |store| {
            let row = store
                .member_device_access(
                    actor.account,
                    Some(proof.consent.device_id),
                    Some(proof.consent.space_id),
                )?
                .into_iter()
                .find(|row| proof.matches(row));
            let Some(row) = row else { return Ok(None) };
            if !store.cluster_authority_current(&row, route)? {
                return Ok(None);
            }
            Ok(Some(row))
        })?
        .flatten())
}
fn local_selection(
    s: &Relay,
    actor: &TransferGrant,
    proof: &SharedRouteProof,
    route: ClusterRoute,
    admission: bool,
) -> Option<Selection> {
    let cluster = s.cluster.as_ref()?;
    if route.node != cluster.node() {
        return None;
    }
    let row = route_current(s, actor, proof, route).ok().flatten()?;
    let selection = {
        let i = s.inner.lock().ok()?;
        candidate_live(&i, &row, admission)?
    };
    if selection.route != Some(route) || !current(s, actor, &row, &selection.stamp) {
        return None;
    }
    Some(selection)
}
async fn candidate(s: &Relay, caller: &Access, row: MemberDeviceAccess) -> Option<Candidate> {
    let actor = caller.grant.as_ref()?;
    let cluster = s.cluster.as_ref()?;
    let route = cluster
        .lookup(row.owner, row.consent.device_id)
        .await
        .ok()
        .flatten()?;
    let proof = SharedRouteProof::from_access(&row);
    let (name, platform) = if route.node == cluster.node() {
        let selected = local_selection(s, actor, &proof, route, false)?;
        (selected.name, selected.platform)
    } else {
        let request = ForwardRequest::shared(
            cluster.node(),
            route,
            actor,
            caller.forward_digest?,
            proof.clone(),
            PRESENCE.into(),
            json!({}),
        )
        .ok()?;
        let result = cluster.forward(&request).await.ok()?;
        if result["id"] != json!(row.consent.device_id) {
            return None;
        }
        (
            result["name"].as_str()?.to_owned(),
            result["platform"].as_str().and_then(DevicePlatform::parse),
        )
    };
    let access = route_current(s, actor, &proof, route).ok().flatten()?;
    Some(Candidate {
        access,
        route,
        name,
        platform,
    })
}
async fn candidates(
    s: &Relay,
    caller: &Access,
    device: Option<Uuid>,
    space: Option<Uuid>,
) -> Result<Vec<Candidate>> {
    let actor = caller
        .grant
        .as_ref()
        .context("member authorization unavailable")?;
    Ok(stream::iter(rows(s, actor, device, space)?)
        .map(|row| candidate(s, caller, row))
        .buffer_unordered(8)
        .filter_map(|v| async { v })
        .collect()
        .await)
}

/// Specific user-facing unsupported response only after proving a member's
/// exact live delegated endpoint, never from a bare device UUID.
pub(in crate::relay) async fn exact_shared_http_candidate(
    s: &Relay,
    caller: &Access,
    device: Uuid,
    space: Option<Uuid>,
) -> bool {
    enabled(s)
        && candidates(s, caller, Some(device), space)
            .await
            .is_ok_and(|rows| rows.len() == 1)
}

pub(in crate::relay) async fn extend_listing(
    s: &Relay,
    caller: &Access,
    rows: Value,
    args: &Value,
) -> Value {
    // Existing helper provides owned space labels and display-name filtering.
    // Rebuild shared entries only from exact local/remote receipt proofs.
    let mut rows = super::extend_listing(s, caller, rows, args);
    let Some(owned) = rows.as_array_mut() else {
        return rows;
    };
    owned.retain(|r| r["ownership"] != "shared");
    if !enabled(s) {
        return rows;
    }
    let space = args
        .get("space_id")
        .and_then(Value::as_str)
        .and_then(|v| v.parse().ok());
    let name = args.get("space_name").and_then(Value::as_str);
    let Ok(candidates) = candidates(s, caller, None, space).await else {
        return fail("shared authorization unavailable");
    };
    let projected = shared_projection(candidates.iter().map(|c| c.access.clone()), name);
    let by_id: BTreeMap<_, _> = candidates
        .into_iter()
        .map(|c| (c.access.consent.device_id, c))
        .collect();
    for (id, spaces) in projected {
        if owned.iter().any(|r| r["id"] == json!(id)) {
            continue;
        }
        let Some(row) = by_id.get(&id) else { continue };
        let mut v = json!({"id":id,"device_name":row.name,"status":"online","ownership":"shared","shared_spaces":spaces,"app_version":Value::Null});
        if let Some(platform) = row.platform {
            v["platform"] = json!(platform.as_str());
        }
        owned.push(v);
    }
    rows
}

pub(in crate::relay) async fn conflicts_owned_selection(
    s: &Relay,
    caller: &Access,
    device: Option<&Value>,
) -> bool {
    if !enabled(s) {
        return false;
    }
    if device
        .and_then(Value::as_str)
        .is_some_and(|v| Uuid::parse_str(v).is_ok())
    {
        return false;
    }
    let Ok(rows) = candidates(s, caller, None, None).await else {
        return true;
    };
    match device.and_then(Value::as_str) {
        Some(raw) => rows
            .iter()
            .any(|r| device_name_key(&r.name) == device_name_key(raw)),
        None => !rows.is_empty(),
    }
}

pub(super) async fn maybe_call(
    s: &Relay,
    caller: &Access,
    device: Option<&Value>,
    tool: &str,
    args: Value,
) -> Option<Value> {
    if !enabled(s) {
        return None;
    }
    let actor = caller.grant.as_ref()?;
    let cluster = s.cluster.as_ref()?;
    let raw = device?.as_str()?;
    let by_id = Uuid::parse_str(raw).ok();
    let space = match args.get("space_id").filter(|v| !v.is_null()) {
        Some(v) => match v.as_str().and_then(|v| v.parse().ok()) {
            Some(id) => Some(id),
            None => return Some(fail("invalid space_id")),
        },
        None => None,
    };
    let space_name = match args.get("space_name").filter(|v| !v.is_null()) {
        Some(v) => match v.as_str().filter(|v| !v.trim().is_empty()) {
            Some(v) => Some(v.trim()),
            None => return Some(fail("invalid space_name")),
        },
        None => None,
    };
    let mut rows = match candidates(s, caller, by_id, space).await {
        Ok(rows) => rows,
        Err(_) => return Some(fail("shared authorization unavailable")),
    };
    if by_id.is_none() {
        rows.retain(|r| device_name_key(&r.name) == device_name_key(raw));
    }
    if let Some(name) = space_name {
        rows.retain(|r| r.access.space.name == name);
    }
    if rows.is_empty() {
        return None;
    }
    if rows.len() != 1 {
        return Some(fail(
            "shared device selection ambiguous; use exact device and space IDs",
        ));
    }
    let row = rows.remove(0);
    let proof = SharedRouteProof::from_access(&row.access);
    if row.route.node == cluster.node() {
        let Some(selection) = local_selection(s, actor, &proof, row.route, true) else {
            return Some(fail("shared device unavailable"));
        };
        return submit_selection(s, actor, selection, tool, args, Uuid::new_v4()).await;
    }
    let request = ForwardRequest::shared(
        cluster.node(),
        row.route,
        actor,
        caller.forward_digest?,
        proof.clone(),
        tool.into(),
        args,
    )
    .ok()?;
    let result = cluster
        .forward(&request)
        .await
        .unwrap_or_else(|_| fail("shared call outcome uncertain; do not retry automatically"));
    if route_current(s, actor, &proof, row.route)
        .ok()
        .flatten()
        .is_none()
    {
        return Some(fail(
            "shared authorization changed; outcome may be uncertain",
        ));
    }
    Some(result)
}

/// All entry points come from the authenticated cluster receiver, not a
/// public MCP descriptor. The actor credential was independently rechecked.
pub(in crate::relay) async fn receive(
    s: &Relay,
    request: &ForwardRequest,
    caller: &Access,
) -> Value {
    if !enabled(s) {
        return fail("shared cluster unavailable; nothing ran");
    }
    let Some(actor) = caller.grant.as_ref() else {
        return fail("shared authorization unavailable");
    };
    let Some(proof) = request.shared.as_ref() else {
        return fail("shared authorization unavailable");
    };
    let Some(row) = local_selection(
        s,
        actor,
        proof,
        request.route,
        request.tool != PRESENCE && request.tool != RESULT,
    ) else {
        return fail("shared device authorization unavailable");
    };
    match request.tool.as_str() {
        PRESENCE => {
            if request.args == json!({}) {
                json!({"id":row.access.consent.device_id,"name":row.name,"platform":row.platform.map(|p|p.as_str())})
            } else {
                fail("invalid shared presence request")
            }
        }
        RESULT => {
            let Some(call_id) = request
                .args
                .get("call_id")
                .and_then(Value::as_str)
                .and_then(|v| v.parse().ok())
            else {
                return fail("unknown or expired call_id");
            };
            let exact = s.pairing_issuer.as_ref().and_then(|issuer| {
                issuer
                    .with_shared_runtime_grant(actor, |store| {
                        store.cluster_shared_call(call_id, actor)
                    })
                    .ok()
                    .flatten()
                    .flatten()
            });
            if exact.as_ref() != Some(&(request.route, proof.clone())) {
                return fail("unknown or expired call_id");
            }
            s.shared_results
                .get(s, caller, call_id)
                .unwrap_or_else(|| fail("unknown or expired call_id"))
        }
        tool => submit_selection(s, actor, row, tool, request.args.clone(), request.id)
            .await
            .unwrap_or_else(|| fail("invalid delegated request")),
    }
}

pub(in crate::relay) async fn result(s: &Relay, caller: &Access, id: Uuid) -> Option<Value> {
    if !enabled(s) {
        return None;
    }
    let actor = caller.grant.as_ref()?;
    let cluster = s.cluster.as_ref()?;
    let (route, proof) = s
        .pairing_issuer
        .as_ref()?
        .with_shared_runtime_grant(actor, |store| store.cluster_shared_call(id, actor))
        .ok()
        .flatten()
        .flatten()?;
    if route_current(s, actor, &proof, route)
        .ok()
        .flatten()
        .is_none()
    {
        return Some(fail("unknown or expired call_id"));
    }
    if route.node == cluster.node() {
        return Some(
            s.shared_results
                .get(s, caller, id)
                .unwrap_or_else(|| fail("unknown or expired call_id")),
        );
    }
    let request = ForwardRequest::shared(
        cluster.node(),
        route,
        actor,
        caller.forward_digest?,
        proof.clone(),
        RESULT.into(),
        json!({"call_id":id}),
    )
    .ok()?;
    let result = cluster
        .forward(&request)
        .await
        .unwrap_or_else(|_| fail("unknown or expired call_id"));
    if route_current(s, actor, &proof, route)
        .ok()
        .flatten()
        .is_none()
    {
        return Some(fail("unknown or expired call_id"));
    }
    Some(result)
}
