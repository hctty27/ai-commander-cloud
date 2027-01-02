//! Dedicated browser endpoints for owner-verified device share requests
//! and membership-scoped, public device metadata. These never grant shared
//! execution, alter pairing or expose private owner metadata.
use super::*;
use crate::shared_spaces::Role;
use axum::extract::Path;

pub(super) fn routes() -> Router<Relay> {
    let router = Router::new()
        .route(
            "/shared-spaces/{space}/device-requests",
            get(list).post(request),
        )
        .route(
            "/shared-spaces/{space}/device-requests/cancel",
            post(cancel),
        )
        .route("/shared-spaces/{space}/devices", get(member_devices));
    #[cfg(feature = "scope-fixture")]
    let router = if std::env::var("AIC_NAMED_HTTPS_MODE").as_deref() == Ok("fixture")
        && std::env::var("AIC_TEST_SCOPED_STATIC_FIXTURE").as_deref() == Ok("1")
        && !crate::shared_scope_drafts::dynamic_fixture_enabled()
    {
        router
            .route(
                "/shared-spaces/{space}/scope-fixture-pool",
                post(fixture_static_pool),
            )
            .route(
                "/shared-spaces/{space}/scope-fixture-member",
                post(fixture_static_member),
            )
    } else {
        router
    };
    #[cfg(feature = "scope-fixture")]
    let router = if crate::shared_scope_drafts::dynamic_fixture_enabled() {
        router.route(
            "/shared-spaces/{space}/scope-effective/{target}",
            get(dynamic_effective).post(dynamic_publish),
        )
    } else {
        router
    };
    if crate::shared_scope_drafts::enabled() {
        router.route(
            "/shared-spaces/{space}/scope-drafts/{target}",
            get(scope_draft).post(save_scope_draft),
        )
    } else {
        router
    }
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

/// Exact local native observation. A persisted request, a remote registry
/// route, or a device's owner name alone never establishes a live shared grant.
pub(super) fn local_member_connected(
    s: &Relay,
    store: &crate::shared_spaces::SharedSpaces<'_>,
    row: &crate::shared_spaces::MemberDeviceAccess,
    expected_route: Option<crate::storage::ClusterRoute>,
) -> Result<bool> {
    let consent = &row.consent;
    let i = s
        .inner
        .lock()
        .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
    ensure!(i.healthy, "relay unavailable");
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
                                &ai_commander_protocol::runtime_family::FamilyStamp::from_stamp(
                                    stamp,
                                ),
                            )
                    })
                    && c.shared
                        .as_ref()
                        .is_some_and(|shared| shared.current(consent))
                    && expected_route.is_none_or(|route| c.cluster_route == Some(route))
            })
    });
    if !connected {
        return Ok(false);
    }
    match (s.cluster.is_some(), expected_route) {
        (false, None) => Ok(true),
        (true, Some(route)) => store.cluster_authority_current(row, route),
        _ => Ok(false),
    }
}

/// Only exact members of this space see approved durable public device labels.
/// In cluster mode the original browser credential is revalidated at the
/// exact physical connection owner before a status can be "confirmed".
async fn member_devices(State(s): State<Relay>, h: HeaderMap, Path(space): Path<Uuid>) -> Response {
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    let available = shared_runtime::relay_enabled(&s);
    let projection = issuer.shared_spaces_action(&h, false, |store, actor| {
        if store.role(space, actor)? != Some(Role::Member) {
            return Ok(None);
        }
        let mut devices = Vec::new();
        if available {
            for row in store.member_device_access(actor, None, Some(space))? {
                let consent = &row.consent;
                let public = {
                    let i = s
                        .inner
                        .lock()
                        .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
                    ensure!(i.healthy, "relay unavailable");
                    i.tenant_db()?.tenant_shared_public_device(
                        row.owner,
                        consent.device_id,
                        &consent.access_grant,
                    )?
                };
                let Some((name, platform)) = public else {
                    continue;
                };
                let connected =
                    s.cluster.is_none() && local_member_connected(&s, store, &row, None)?;
                let mut value = json!({"device_id":consent.device_id,"device_name":name,
                    "platform":platform.map(DevicePlatform::as_str),"state":"approved",
                    "connection":if connected {"confirmed"}else{"unknown"}});
                #[cfg(feature = "scope-fixture")]
                if crate::shared_spaces::dynamic_candidate::active(store)? {
                    let i = s.inner.lock().unwrap();
                    value["group_path"] =
                        json!(crate::shared_spaces::dynamic_candidate::visible_path(
                            i.tenant_db()?,
                            &row
                        )?);
                }
                devices.push((row, value));
            }
        }
        Ok(Some((actor, devices)))
    });
    match projection {
        Ok(Some(Some((actor, devices)))) => {
            let devices = if s.cluster.is_some() {
                // No issuer/relay lock or SQL transaction survives an await.
                // Bound concurrency AND total time; slow or unavailable
                // owners remain unknown rather than stalling a large list.
                let (access, mut values): (Vec<_>, Vec<_>) = devices.into_iter().unzip();
                let mut probes = futures_util::stream::iter(access.into_iter().enumerate())
                    .map(|(index, row)| {
                        let relay = s.clone();
                        let headers = h.clone();
                        async move {
                            (
                                index,
                                cluster_device_control::shared_probe(&relay, actor, &row, &headers)
                                    .await,
                            )
                        }
                    })
                    .buffer_unordered(8);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
                while let Ok(Some((index, confirmed))) =
                    tokio::time::timeout_at(deadline, probes.next()).await
                {
                    if confirmed {
                        values[index]["connection"] = json!("confirmed");
                    }
                }
                values
            } else {
                devices
                    .into_iter()
                    .map(|(_, value)| value)
                    .collect::<Vec<_>>()
            };
            private_json(json!({"devices":devices,"device_sharing_available":available}))
        }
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
            "owner_managed_sharing_upgrade_required",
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

// Owner-authored draft rules only. The preview flag NEVER changes actual
// shared consent, member_device_access, invocation, file or runtime gates.
async fn scope_draft(
    State(s): State<Relay>,
    h: HeaderMap,
    Path((space, target)): Path<(Uuid, Uuid)>,
) -> Response {
    if !crate::shared_scope_drafts::enabled() {
        return unknown();
    }
    let Ok(target) = AccountId::from_db(&target.to_string()) else {
        return unknown();
    };
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, false, |store, actor| {
        let Some(draft) = store.scope_draft(space, actor, target)? else {
            return Ok(None);
        };
        let Some(pool) = store.scope_draft(space, actor, actor)? else {
            return Ok(None);
        };
        let inventory = {
            let i = s
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
            ensure!(i.healthy, "relay unavailable");
            i.tenant_db()?.scope_draft_inventory(actor)?
        };
        let planned = inventory.project(&draft.rule, (target != actor).then_some(&pool.rule));
        Ok(Some(
            json!({"draft":draft,"planned_device_ids":planned,"effective":false}),
        ))
    }) {
        Ok(Some(Some(value))) => private_json(value),
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveScopeDraft {
    target_epoch: Uuid,
    revision: i64,
    rule: crate::shared_scope_drafts::Rule,
}
#[derive(Clone, Copy)]
enum DraftWrite {
    Invalid,
    Conflict,
    Saved,
}
async fn save_scope_draft(
    State(s): State<Relay>,
    h: HeaderMap,
    Path((space, target)): Path<(Uuid, Uuid)>,
    Json(p): Json<SaveScopeDraft>,
) -> Response {
    if !crate::shared_scope_drafts::enabled() {
        return unknown();
    }
    let Ok(target) = AccountId::from_db(&target.to_string()) else {
        return unknown();
    };
    if p.target_epoch.is_nil() || p.revision < 0 || p.revision == i64::MAX || !p.rule.well_formed()
    {
        return status(StatusCode::BAD_REQUEST, "invalid draft rule");
    }
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        if store.scope_draft(space, actor, target)?.is_none() {
            return Ok(None);
        }
        let inventory = {
            let i = s
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
            ensure!(i.healthy, "relay unavailable");
            i.tenant_db()?.scope_draft_inventory(actor)?
        };
        if !inventory.valid(&p.rule) {
            return Ok(Some(DraftWrite::Invalid));
        }
        // Inventory may change after this read. This is deliberately a
        // dormant draft; reads recompute selection, and no runtime uses it.
        Ok(store
            .save_scope_draft(
                space,
                actor,
                target,
                p.target_epoch,
                p.revision,
                &p.rule,
                chrono::Utc::now().timestamp(),
            )?
            .map(|changed| {
                if changed {
                    DraftWrite::Saved
                } else {
                    DraftWrite::Conflict
                }
            }))
    }) {
        Ok(Some(Some(DraftWrite::Saved))) => {
            private_json(json!({"saved":true,"revision":p.revision+1,"effective":false}))
        }
        Ok(Some(Some(DraftWrite::Invalid))) => {
            status(StatusCode::BAD_REQUEST, "invalid draft rule")
        }
        Ok(Some(Some(DraftWrite::Conflict))) => {
            status(StatusCode::CONFLICT, "draft changed; refresh")
        }
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}

// Not present in ordinary server builds. The production startup mode
// rejects the fixture flag even if an operator supplies it accidentally.
#[cfg(feature = "scope-fixture")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureStaticPool {
    device_ids: Vec<Uuid>,
}
#[cfg(feature = "scope-fixture")]
async fn fixture_static_pool(
    State(s): State<Relay>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<FixtureStaticPool>,
) -> Response {
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        store.apply_static_pool(space, actor, &p.device_ids, chrono::Utc::now().timestamp())
    }) {
        Ok(Some(true)) => private_json(json!({"applied":true})),
        Ok(Some(false)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}
#[cfg(feature = "scope-fixture")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureStaticMember {
    member_id: Uuid,
    parent_epoch: Uuid,
    device_ids: Vec<Uuid>,
}
#[cfg(feature = "scope-fixture")]
async fn fixture_static_member(
    State(s): State<Relay>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<FixtureStaticMember>,
) -> Response {
    let Ok(member) = AccountId::from_db(&p.member_id.to_string()) else {
        return unknown();
    };
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        store.apply_static_member(
            space,
            actor,
            member,
            p.parent_epoch,
            &p.device_ids,
            chrono::Utc::now().timestamp(),
        )
    }) {
        Ok(Some(true)) => private_json(json!({"applied":true})),
        Ok(Some(false)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}

#[cfg(feature = "scope-fixture")]
async fn dynamic_effective(
    State(s): State<Relay>,
    h: HeaderMap,
    Path((space, target)): Path<(Uuid, Uuid)>,
) -> Response {
    let Ok(target) = AccountId::from_db(&target.to_string()) else {
        return unknown();
    };
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, false, |store, actor| {
        let i = s
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
        ensure!(i.healthy, "relay unavailable");
        crate::shared_spaces::dynamic_candidate::effective(
            store,
            i.tenant_db()?,
            actor,
            space,
            target,
        )
    }) {
        Ok(Some(Some(v))) => private_json(v),
        Ok(Some(None)) => unknown(),
        Ok(None) => unauthorized(),
        Err(_) => unavailable(),
    }
}
#[cfg(feature = "scope-fixture")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DynamicPublish {
    target_epoch: Uuid,
    draft_revision: i64,
    applied_revision: i64,
}
#[cfg(feature = "scope-fixture")]
async fn dynamic_publish(
    State(s): State<Relay>,
    h: HeaderMap,
    Path((space, target)): Path<(Uuid, Uuid)>,
    Json(p): Json<DynamicPublish>,
) -> Response {
    let Ok(target) = AccountId::from_db(&target.to_string()) else {
        return unknown();
    };
    let Some(issuer) = &s.pairing_issuer else {
        return unauthorized();
    };
    match issuer.shared_spaces_action(&h, true, |store, actor| {
        let i = s
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
        ensure!(i.healthy, "relay unavailable");
        crate::shared_spaces::dynamic_candidate::publish(
            store,
            i.tenant_db()?,
            actor,
            space,
            target,
            p.target_epoch,
            p.draft_revision,
            p.applied_revision,
            chrono::Utc::now().timestamp(),
        )
    }) {
        Ok(Some(())) => private_json(json!({"applied":true})),
        Ok(None) => unauthorized(),
        Err(_) => status(
            StatusCode::CONFLICT,
            "scope changed or unavailable; refresh",
        ),
    }
}
