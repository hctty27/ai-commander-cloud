//! Authenticated browser metadata only. No device authorization is issued.
use crate::{
    account_auth::{AccountId, EmailAddress},
    oauth_issuer::AuthorizationServer,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

fn reply(status: StatusCode, value: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(value)).into_response()
}

fn result(result: anyhow::Result<Option<Value>>) -> Response {
    match result {
        Ok(Some(value)) => reply(StatusCode::OK, value),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

fn read_invalid_session(headers: &HeaderMap) -> Response {
    // An opt-in browser console GET can reauthenticate on 401 without
    // changing the legacy unauthenticated read response or mutation contract.
    let code = if headers.contains_key("x-aic-csrf") {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::FORBIDDEN
    };
    reply(code, json!({"error":"invalid_session"}))
}

async fn list(State(s): State<AuthorizationServer>, h: HeaderMap) -> Response {
    let value = s.shared_spaces_action(&h, false, |store, actor| {
        Ok(json!({"spaces":store.list(actor)?,"device_sharing_available":crate::relay::shared_device_sharing_available()}))
    });
    if matches!(&value, Ok(None)) {
        return read_invalid_session(&h);
    }
    result(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
}

async fn create(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Create>,
) -> Response {
    let Some(name) = crate::shared_spaces::checked_name(&p.name) else {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_space_name"}),
        );
    };
    result(s.shared_spaces_action(&h, true, |store, actor| {
        Ok(json!({"id":store.create(actor,name,Utc::now().timestamp())?}))
    }))
}

async fn rename(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<Create>,
) -> Response {
    let Some(name) = crate::shared_spaces::checked_name(&p.name) else {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_space_name"}),
        );
    };
    match s.shared_spaces_action(&h, true, |store, actor| store.rename(space, actor, name)) {
        Ok(Some(true)) => reply(
            StatusCode::OK,
            json!({"renamed":true,"id":space,"name":name}),
        ),
        Ok(Some(false)) => reply(StatusCode::NOT_FOUND, json!({"error":"space_not_found"})),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

async fn delete(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
) -> Response {
    match s.shared_spaces_action(&h, true, |store, actor| {
        store.delete(space, actor, Utc::now().timestamp())
    }) {
        Ok(Some(true)) => reply(StatusCode::OK, json!({"deleted":true,"id":space})),
        Ok(Some(false)) => reply(StatusCode::NOT_FOUND, json!({"error":"space_not_found"})),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(e) if e.to_string() == "shared_space_upgrade_pending" => reply(
            StatusCode::CONFLICT,
            json!({"error":"shared_space_upgrade_pending"}),
        ),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

async fn members(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
) -> Response {
    match s.shared_spaces_action(&h, false, |store, actor| store.members(space, actor)) {
        Ok(Some(Some(rows))) => reply(StatusCode::OK, json!({"members":rows})),
        Ok(Some(None)) => reply(StatusCode::NOT_FOUND, json!({"error":"space_not_found"})),
        Ok(None) => read_invalid_session(&h),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    email: String,
    #[serde(default)]
    send_email: bool,
    #[serde(default)]
    locale: Option<String>,
}

async fn invite(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<Invite>,
) -> Response {
    let Ok(email) = EmailAddress::parse(&p.email) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_email"}));
    };
    let Some(locale) = crate::account_http::locale(p.locale.as_deref().unwrap_or("en")) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_locale"}));
    };
    let http = s.account_http().filter(|http| http.registration_enabled());
    let request_delivery = p.send_email && http.is_some();
    match s.shared_spaces_action(&h, true, |store, actor| {
        store.invite_with_delivery(
            space,
            actor,
            &email,
            Utc::now().timestamp(),
            request_delivery,
        )
    }) {
        Ok(Some(Some((token, expires, delivery_allowed)))) => {
            // Commit before sending. Never hold issuer/database locks across
            // provider I/O, and always return the exact code for manual copy.
            let sent = match http {
                Some(http) if delivery_allowed => {
                    http.deliver_shared_invite(s.origin(), &email, &token, expires, locale)
                        .await
                }
                _ => false,
            };
            reply(
                StatusCode::OK,
                json!({"token":token,"expires_in":expires.saturating_sub(Utc::now().timestamp()).max(0),"sent":sent}),
            )
        }
        Ok(Some(None)) => reply(StatusCode::NOT_FOUND, json!({"error":"space_not_found"})),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accept {
    token: String,
}

async fn accept(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Accept>,
) -> Response {
    match s.shared_spaces_action(&h, true, |store, actor| {
        store.accept(actor, &p.token, Utc::now().timestamp())
    }) {
        Ok(Some(Some(id))) => reply(StatusCode::OK, json!({"id":id})),
        Ok(Some(None)) => reply(
            StatusCode::NOT_FOUND,
            json!({"error":"invitation_unavailable"}),
        ),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    account_id: Uuid,
}

async fn remove(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Json(p): Json<Remove>,
) -> Response {
    let Ok(member) = AccountId::from_db(&p.account_id.to_string()) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_member"}));
    };
    match s.shared_spaces_action(&h, true, |store, actor| {
        store.remove(space, actor, member, Utc::now().timestamp())
    }) {
        Ok(Some(true)) => reply(StatusCode::OK, json!({"removed":true})),
        Ok(Some(false)) => reply(StatusCode::NOT_FOUND, json!({"error":"member_not_found"})),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}
async fn leave(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
) -> Response {
    match s.shared_spaces_action(&h, true, |store, actor| {
        store.leave(space, actor, Utc::now().timestamp())
    }) {
        Ok(Some(true)) => reply(StatusCode::OK, json!({"left":true})),
        Ok(Some(false)) => reply(
            StatusCode::NOT_FOUND,
            json!({"error":"membership_not_found"}),
        ),
        Ok(None) => reply(StatusCode::FORBIDDEN, json!({"error":"invalid_session"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditPage {
    before_time: Option<i64>,
    before_id: Option<Uuid>,
}

async fn runtime_audit(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Path(space): Path<Uuid>,
    Query(page): Query<AuditPage>,
) -> Response {
    let before = match (page.before_time, page.before_id) {
        (None, None) => None,
        (Some(time), Some(id)) if time > 0 && !id.is_nil() => Some((time, id)),
        _ => {
            return reply(
                StatusCode::BAD_REQUEST,
                json!({"error":"invalid_audit_cursor"}),
            );
        }
    };
    match s.shared_spaces_action(&h, false, |store, actor| {
        store.runtime_audit_recent(space, actor, before)
    }) {
        Ok(Some(Some(rows))) => reply(StatusCode::OK, json!({"rows":rows})),
        Ok(Some(None)) => reply(StatusCode::NOT_FOUND, json!({"error":"space_not_found"})),
        Ok(None) => read_invalid_session(&h),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"shared_space_unavailable"}),
        ),
    }
}

pub(crate) fn routes() -> Router<AuthorizationServer> {
    Router::new()
        .route("/account/shared-spaces", get(list).post(create))
        .route("/account/shared-spaces/accept", post(accept))
        .route("/account/shared-spaces/{space}/members", get(members))
        .route("/account/shared-spaces/{space}/audit", get(runtime_audit))
        .route("/account/shared-spaces/{space}/invite", post(invite))
        .route("/account/shared-spaces/{space}/rename", post(rename))
        .route("/account/shared-spaces/{space}/delete", post(delete))
        .route("/account/shared-spaces/{space}/remove", post(remove))
        .route("/account/shared-spaces/{space}/leave", post(leave))
}
