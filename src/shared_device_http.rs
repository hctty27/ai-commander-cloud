//! Dedicated browser endpoints for owner-verified device share requests
//! and membership-scoped, public device metadata. These never grant shared
//! execution, alter pairing or expose private owner metadata.
use super::*;
use crate::shared_spaces::Role;
use axum::extract::Path;

pub(super) fn routes() -> Router<Relay> {
    Router::new()
        .route(
            "/shared-spaces/{space}/device-requests",
            get(list).post(request),
        )
        .route(
            "/shared-spaces/{space}/device-requests/cancel",
            post(cancel),
        )
        .route("/shared-spaces/{space}/devices", get(member_devices))
}

fn unavailable() -> Response {
    status(
        StatusCode::SERVICE_UNAVAILABLE,
        "shared device requests unavailable",
    )
}
fn unauthorized() -> Response {
    status(StatusCode::UNAUTHORIZED, "owner authentication required")
}
fn unknown() -> Response {
    status(StatusCode::NOT_FOUND, "unknown space or device")
}

async fn list(State(s): State<Relay>, h: HeaderMap, Path(space): Path<Uuid>) -> Response {
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, false, |store, actor| {
        let Some(rows) = store.requested_devices(space, actor)? else {
            return Ok(None);
        };
        let modes = if s.cluster.is_some() {
            store.cluster_owner_sharing_modes(actor)?
        } else {
            let i = s
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
            ensure!(i.healthy, "relay unavailable");
            i.devices
                .iter()
                .filter_map(|(id, device)| {
                    if device.scope != Scope::Tenant(actor)
                        || device.revoked
                        || !device.wire_ready()
                    {
                        return None;
                    }
                    let connection = device.conn.as_ref()?;
                    if connection.scope != device.scope
                        || *connection.stop.borrow() != ConnectionStop::Running
                    {
                        return None;
                    }
                    let mode = if connection
                        .shared
                        .as_ref()
                        .is_some_and(|share| share.owner_managed)
                    {
                        "owner_managed"
                    } else {
                        "upgrade_required"
                    };
                    Some((*id, mode.to_owned()))
                })
                .collect()
        };
        Ok(Some((rows, modes, store.cluster_owner_managed_ready()?)))
    }) {
        Ok(Some(Some((rows, modes, owner_managed_ready)))) => private_json(
            json!({"requests":rows,"device_sharing_available":shared_runtime::relay_enabled(&s),
                "agent_sharing_modes":modes,
                "owner_managed_sharing_available":owner_managed_ready && shared_runtime::relay_enabled(&s)}),
        ),
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}

/// Only exact members of this space see its approved durable public device
/// labels. Neither pending requests nor other spaces' data are projected.
async fn member_devices(State(s): State<Relay>, h: HeaderMap, Path(space): Path<Uuid>) -> Response {
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    let available = shared_runtime::relay_enabled(&s);
    match issuer.shared_spaces_action(&h, false, |store, actor| {
        if store.role(space, actor)? != Some(Role::Member) {
            return Ok(None);
        }
        let mut devices = Vec::new();
        if available {
            let access = store.member_device_access(actor, None, Some(space))?;
            let i = s.inner.lock().map_err(|_| anyhow::anyhow!("relay unavailable"))?;
            ensure!(i.healthy, "relay unavailable");
            let db = i.tenant_db()?;
            for row in access {
                let consent = &row.consent;
                let Some((name, platform)) = db.tenant_shared_public_device(
                    row.owner,
                    consent.device_id,
                    &consent.access_grant,
                )? else {
                    continue;
                };
                // This is a local observation only. Never infer a live
                // receipt from a durable approval or a remote node's cache.
                let connected = i.devices.get(&consent.device_id).is_some_and(|d| {
                    d.scope == Scope::Tenant(row.owner)
                        && !d.revoked
                        && d.wire_ready()
                        && d.binding.as_ref().is_some_and(|binding| {
                            binding.is_account_wide()
                                && binding.runtime_activated()
                                && binding.access_grant().as_ref() == Some(&consent.access_grant)
                        })
                        && d.conn.as_ref().is_some_and(|c| {
                            c.scope == d.scope
                                && c.family_runtime
                                && *c.stop.borrow() == ConnectionStop::Running
                                && c.runtime.as_ref().is_some_and(|stamp| {
                                    stamp.session_generation() == c.generation
                                        && consent.matches_device(
                                            &ai_commander_protocol::runtime_family::FamilyStamp::from_stamp(stamp),
                                        )
                                })
                                && c.shared.as_ref().is_some_and(|shared| shared.current(consent))
                        })
                });
                let connected = connected && (s.cluster.is_none() || i.devices.get(&consent.device_id)
                    .and_then(|d|d.conn.as_ref()).and_then(|c|c.cluster_route)
                    .is_some_and(|route|store.cluster_authority_current(&row,route).unwrap_or(false)));
                devices.push(json!({
                    "device_id":consent.device_id,
                    "device_name":name,
                    "platform":platform.map(DevicePlatform::as_str),
                    "state":"approved",
                    "connection":if connected {"confirmed"} else {"unknown"}
                }));
            }
        }
        Ok(Some(devices))
    }) {
        Ok(Some(Some(devices))) => private_json(json!({
            "devices":devices,
            "device_sharing_available":available
        })),
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestDevice {
    device_id: Uuid,
}

enum RequestOutcome {
    UpgradeWait,
    Epoch(Uuid),
}

async fn request(
    State(s): State<Relay>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<RequestDevice>,
) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    // Check the exact durable owner, not an arbitrary browser-provided account.
    // No simultaneous issuer/relay lock, no device grant material is copied.
    let owned = {
        let i = s.inner.lock().unwrap();
        if !i.healthy {
            return unavailable();
        }
        i.tenant_db()
            .and_then(|db| db.tenant_owns_live_device(account, p.device_id))
    };
    match owned {
        Ok(true) => {}
        Ok(false) => return unknown(),
        Err(_) => return unavailable(),
    }
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        if actor != account {
            return Ok(None);
        }
        if !store.cluster_owner_managed_ready()? {
            return Ok(Some(RequestOutcome::UpgradeWait));
        }
        Ok(store
            .request_device(space, actor, p.device_id, chrono::Utc::now().timestamp())?
            .map(RequestOutcome::Epoch))
    }) {
        Ok(Some(Some(RequestOutcome::UpgradeWait))) => status(
            StatusCode::CONFLICT,
            "sharing requires completing the Cloud cluster upgrade",
        ),
        Ok(Some(Some(RequestOutcome::Epoch(epoch)))) => private_json(json!({
            "device_id":p.device_id,"share_epoch":epoch,"state":"pending_local_consent",
            "device_sharing_available":shared_runtime::relay_enabled(&s)
        })),
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelDevice {
    device_id: Uuid,
    share_epoch: Uuid,
}

async fn cancel(
    State(s): State<Relay>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<CancelDevice>,
) -> Response {
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        store.cancel_device(
            space,
            actor,
            p.device_id,
            p.share_epoch,
            chrono::Utc::now().timestamp(),
        )
    }) {
        Ok(Some(true)) => private_json(json!({"cancelled":true})),
        Ok(Some(false)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}
