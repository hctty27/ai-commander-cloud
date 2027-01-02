//! Browser-managed grouping. Device selection and MCP authorization never use group IDs.
use super::*;
use crate::device_groups::{Change, checked_name};
pub(super) fn routes() -> Router<Relay> {
    Router::new()
        .route("/device-groups", get(list))
        .route("/device-groups/create", post(create))
        .route("/device-groups/rename", post(rename))
        .route("/device-groups/move", post(move_group))
        .route("/device-groups/delete", post(delete))
        .route("/device-groups/assign", post(assign))
}
fn unauthorized() -> Response {
    status(StatusCode::UNAUTHORIZED, "owner authentication required")
}
fn unavailable() -> Response {
    status(StatusCode::SERVICE_UNAVAILABLE, "device groups unavailable")
}
fn unknown() -> Response {
    status(StatusCode::NOT_FOUND, "unknown device or group")
}
fn duplicate() -> Response {
    status(StatusCode::CONFLICT, "group name already in use")
}
async fn list(State(s): State<Relay>, h: HeaderMap) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_get(&h) else {
        return unauthorized();
    };
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    match i.db.as_ref().map(|db| db.device_groups(account)) {
        Some(Ok(groups)) => private_json(group_list_json(groups)),
        _ => unavailable(),
    }
}
// The pre-tree response is an exact contract while the feature is disabled.
// Once directory edges exist, retain them even if nested writes are disabled.
fn group_list_json(groups: crate::device_groups::Groups) -> Value {
    if !groups.tree_enabled && groups.groups.iter().all(|group| group.parent_id.is_none()) {
        let rows: Vec<_> = groups
            .groups
            .iter()
            .map(|group| json!({"id":group.id,"name":group.name}))
            .collect();
        json!({"groups":rows,"memberships":groups.memberships})
    } else {
        json!(groups)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    name: String,
    parent_id: Option<Uuid>,
}
async fn create(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Create>) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    let Some((name, key)) = checked_name(&p.name) else {
        return status(StatusCode::BAD_REQUEST, "invalid group name");
    };
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    let id = Uuid::new_v4();
    if let Some(parent) = p.parent_id {
        if !crate::device_groups::tree_enabled() {
            return status(StatusCode::CONFLICT, "device tree not enabled");
        }
        return match i
            .db
            .as_ref()
            .map(|db| db.create_device_group_under(account, id, &name, &key, parent))
        {
            Some(Ok(Change::Updated)) => {
                private_json(json!({"id":id,"name":name,"parent_id":parent}))
            }
            Some(Ok(Change::Duplicate)) => duplicate(),
            Some(Ok(Change::Missing | Change::InvalidParent)) => unknown(),
            _ => unavailable(),
        };
    }
    match i
        .db
        .as_ref()
        .map(|db| db.create_device_group(account, id, &name, &key))
    {
        Some(Ok(true)) if crate::device_groups::tree_enabled() => {
            private_json(json!({"id":id,"name":name,"parent_id":null}))
        }
        Some(Ok(true)) => private_json(json!({"id":id,"name":name})),
        Some(Ok(false)) => duplicate(),
        _ => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    group_id: Uuid,
    name: String,
}
async fn rename(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Rename>) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    let Some((name, key)) = checked_name(&p.name) else {
        return status(StatusCode::BAD_REQUEST, "invalid group name");
    };
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    match i
        .db
        .as_ref()
        .map(|db| db.rename_device_group(account, p.group_id, &name, &key))
    {
        Some(Ok(Change::Updated)) => private_json(json!({"id":p.group_id,"name":name})),
        Some(Ok(Change::Duplicate)) => duplicate(),
        Some(Ok(Change::Missing)) => unknown(),
        _ => unavailable(),
    }
}
#[cfg(feature = "scope-fixture")]
fn dynamic_mutation(
    s: &Relay,
    h: &HeaderMap,
    mutation: crate::shared_spaces::dynamic_candidate::DirectoryMutation,
) -> Result<Option<Change>> {
    let issuer = s
        .pairing_issuer
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("issuer unavailable"))?;
    issuer.shared_spaces_action(h, true, |store, owner| {
        let i = s
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
        ensure!(i.healthy, "relay unavailable");
        crate::shared_spaces::dynamic_candidate::apply_directory(
            store,
            i.tenant_db()?,
            owner,
            mutation,
            chrono::Utc::now().timestamp(),
        )
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveGroup {
    group_id: Uuid,
    parent_id: Value,
}
async fn move_group(State(s): State<Relay>, h: HeaderMap, Json(p): Json<MoveGroup>) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    if !crate::device_groups::tree_enabled() {
        return status(StatusCode::CONFLICT, "device tree not enabled");
    }
    let parent = match p.parent_id {
        Value::Null => None,
        Value::String(raw) => match Uuid::parse_str(&raw) {
            Ok(id) => Some(id),
            Err(_) => return status(StatusCode::BAD_REQUEST, "invalid parent group"),
        },
        _ => return status(StatusCode::BAD_REQUEST, "invalid parent group"),
    };
    #[cfg(feature = "scope-fixture")]
    if crate::shared_scope_drafts::dynamic_fixture_enabled() {
        use crate::shared_spaces::dynamic_candidate::DirectoryMutation;
        return match dynamic_mutation(&s, &h, DirectoryMutation::Move(p.group_id, parent)) {
            Ok(Some(Change::Updated)) => private_json(json!({"id":p.group_id,"parent_id":parent})),
            Ok(Some(Change::Missing)) => unknown(),
            Ok(Some(Change::InvalidParent)) => status(StatusCode::CONFLICT, "invalid parent group"),
            Ok(Some(Change::Duplicate)) => duplicate(),
            Ok(None) => unauthorized(),
            Err(_) => unavailable(),
        };
    }
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    match i
        .db
        .as_ref()
        .map(|db| db.move_device_group(account, p.group_id, parent))
    {
        Some(Ok(Change::Updated)) => private_json(json!({"id":p.group_id,"parent_id":parent})),
        Some(Ok(Change::InvalidParent)) => status(StatusCode::CONFLICT, "invalid parent group"),
        Some(Ok(Change::Missing)) => unknown(),
        Some(Ok(Change::Duplicate)) => duplicate(),
        _ => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    group_id: Uuid,
}
async fn delete(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Delete>) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    #[cfg(feature = "scope-fixture")]
    if crate::shared_scope_drafts::dynamic_fixture_enabled() {
        use crate::shared_spaces::dynamic_candidate::DirectoryMutation;
        return match dynamic_mutation(&s, &h, DirectoryMutation::Delete(p.group_id)) {
            Ok(Some(Change::Updated)) => private_json(json!({"deleted":true})),
            Ok(Some(Change::Missing)) => unknown(),
            Ok(Some(Change::InvalidParent)) => status(StatusCode::CONFLICT, "invalid parent group"),
            Ok(Some(Change::Duplicate)) => duplicate(),
            Ok(None) => unauthorized(),
            Err(_) => unavailable(),
        };
    }
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    match i
        .db
        .as_ref()
        .map(|db| db.delete_device_group(account, p.group_id))
    {
        Some(Ok(true)) => private_json(json!({"deleted":true})),
        Some(Ok(false)) => unknown(),
        _ => unavailable(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assign {
    device_id: Uuid,
    group_id: Value,
}
async fn assign(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Assign>) -> Response {
    let Some(Scope::Tenant(account)) = s.admin_post(&h) else {
        return unauthorized();
    };
    let group = match p.group_id {
        Value::Null => None,
        Value::String(raw) => match Uuid::parse_str(&raw) {
            Ok(id) => Some(id),
            Err(_) => return status(StatusCode::BAD_REQUEST, "invalid group"),
        },
        _ => return status(StatusCode::BAD_REQUEST, "invalid group"),
    };
    #[cfg(feature = "scope-fixture")]
    if crate::shared_scope_drafts::dynamic_fixture_enabled() {
        use crate::shared_spaces::dynamic_candidate::DirectoryMutation;
        return match dynamic_mutation(&s, &h, DirectoryMutation::Assign(p.device_id, group)) {
            Ok(Some(Change::Updated)) => private_json(json!({"assigned":true})),
            Ok(Some(Change::Missing)) => unknown(),
            Ok(Some(Change::InvalidParent)) => status(StatusCode::CONFLICT, "invalid parent group"),
            Ok(Some(Change::Duplicate)) => duplicate(),
            Ok(None) => unauthorized(),
            Err(_) => unavailable(),
        };
    }
    let i = s.inner.lock().unwrap();
    if !i.healthy {
        return unavailable();
    }
    match i
        .db
        .as_ref()
        .map(|db| db.assign_device_group(account, p.device_id, group))
    {
        Some(Ok(true)) => private_json(json!({"assigned":true})),
        Some(Ok(false)) => unknown(),
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_groups::{Group, Groups, Membership};

    #[test]
    fn directory_http_contract_preserves_legacy_and_disabled_edges() {
        let root = Uuid::new_v4();
        let child = Uuid::new_v4();
        let device = Uuid::new_v4();
        let fixture = |tree_enabled: bool, nested: bool| Groups {
            groups: vec![
                Group {
                    id: root,
                    name: "Root".into(),
                    parent_id: None,
                },
                Group {
                    id: child,
                    name: "Child".into(),
                    parent_id: nested.then_some(root),
                },
            ],
            memberships: vec![Membership {
                device_id: device,
                group_id: child,
            }],
            tree_enabled,
        };
        let empty = Groups {
            groups: vec![],
            memberships: vec![],
            tree_enabled: false,
        };
        assert_eq!(
            group_list_json(empty),
            json!({"groups":[],"memberships":[]})
        );
        assert_eq!(
            group_list_json(fixture(false, false)),
            json!({"groups":[{"id":root,"name":"Root"},{"id":child,"name":"Child"}],"memberships":[{"device_id":device,"group_id":child}]})
        );
        let enabled = group_list_json(fixture(true, false));
        assert_eq!(enabled["tree_enabled"], true);
        assert_eq!(enabled["groups"][0]["parent_id"], Value::Null);
        let disabled_with_edges = group_list_json(fixture(false, true));
        assert_eq!(disabled_with_edges["tree_enabled"], false);
        assert_eq!(disabled_with_edges["groups"][1]["parent_id"], json!(root));
        assert_eq!(disabled_with_edges["memberships"], enabled["memberships"]);
    }
}
