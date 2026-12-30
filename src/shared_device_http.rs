//! Dedicated browser endpoints for dormant owner-verified device share requests.
//! These never grant shared execution, never alter pairing, and never expose
//! another owner's devices or private group metadata to members.
use super::*;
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
        store.requested_devices(space, actor)
    }) {
        Ok(Some(Some(rows))) => {
            private_json(json!({"requests":rows,"device_sharing_available":false}))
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
        store.request_device(space, actor, p.device_id, chrono::Utc::now().timestamp())
    }) {
        Ok(Some(Some(epoch))) => private_json(json!({
            "device_id":p.device_id,"share_epoch":epoch,"state":"pending_local_consent",
            "device_sharing_available":false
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
