//! Named tenant shared runtime. Exact native local consent, live member authority
//! and negotiated capability are mandatory in every mode; no legacy fallback.
use super::*;
use crate::{
    oauth_issuer::TransferGrant,
    shared_spaces::{MemberDeviceAccess, shared_projection},
};
use ai_commander_protocol::{
    runtime_family::{
        FAMILY_LEASE_SECS, FAMILY_RENEW_INTERVAL_SECS, FamilyLeaseBinding, FamilyOperation,
        FamilyStamp, RuntimeFamilyAuthority, RuntimeFamilyFrame as Frame,
    },
    shared_space::{
        OWNER_MANAGED_SHARING_HEADER, OWNER_MANAGED_SHARING_VERSION, SHARED_SPACE_HEADER,
        SHARED_SPACE_VERSION, SharedConsentFrame, SharedDeviceConsent, SharedFamilyBinding,
        SharedRuntimeEnvelope, SharedSpaceConsentDecision, owner_managed_sharing_echo,
        parse_shared_consent, parse_shared_runtime,
    },
};
use anyhow::Context;
use futures_util::Sink;
use std::{collections::BTreeMap, pin::Pin};

#[path = "shared_call_results.rs"]
pub(super) mod results;
use results::{Completion, Outcome};
#[path = "shared_cluster.rs"]
pub(super) mod cluster;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SharedMode {
    Disabled,
    Production,
    Fixture,
}

fn mode_for(named: Option<&str>, tenant: bool, fixture_shared: bool) -> SharedMode {
    if !tenant {
        return SharedMode::Disabled;
    }
    match named {
        Some("production-candidate") => SharedMode::Production,
        Some("fixture") if fixture_shared => SharedMode::Fixture,
        _ => SharedMode::Disabled,
    }
}

pub(super) fn mode() -> SharedMode {
    mode_for(
        std::env::var("AIC_NAMED_HTTPS_MODE").ok().as_deref(),
        flag("AIC_TENANT_MODE"),
        flag("AIC_TEST_SHARED_SPACE"),
    )
}

pub(super) fn flag(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

pub(super) fn enabled() -> bool {
    mode() != SharedMode::Disabled
}

fn cluster_mode(mode: SharedMode, cluster: bool, fixture_cluster: bool) -> bool {
    cluster && (mode == SharedMode::Production || (mode == SharedMode::Fixture && fixture_cluster))
}

pub(super) fn cluster_enabled(cluster: bool) -> bool {
    cluster_mode(mode(), cluster, flag("AIC_TEST_SHARED_CLUSTER"))
}

pub(super) fn relay_enabled(s: &Relay) -> bool {
    s.tenant && enabled() && (s.cluster.is_none() || cluster_enabled(true))
}

fn raw_http_mode(
    mode: SharedMode,
    cluster: bool,
    fixture_http: bool,
    fixture_cluster: bool,
) -> bool {
    mode == SharedMode::Production
        || (mode == SharedMode::Fixture && fixture_http && (!cluster || fixture_cluster))
}

// Account routes and static descriptors lack a Relay reference. NamedServer
// validates these configuration modes before creating either router; actual
// WSS and HTTP operations additionally check the real Relay cluster handle.
pub(super) fn configured_cluster() -> bool {
    match mode() {
        SharedMode::Production => flag("AIC_CLUSTER_MODE"),
        SharedMode::Fixture => flag("AIC_TEST_CLUSTER_MODE"),
        SharedMode::Disabled => false,
    }
}

pub(super) fn raw_http_enabled() -> bool {
    raw_http_mode(
        mode(),
        configured_cluster(),
        flag("AIC_TEST_SHARED_HTTP"),
        flag("AIC_TEST_SHARED_CLUSTER"),
    )
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    #[test]
    fn only_named_tenant_modes_can_enable_shared_runtime() {
        for name in [
            None,
            Some("unrecognized"),
            Some("production-candidate"),
            Some("fixture"),
        ] {
            assert_eq!(mode_for(name, false, true), SharedMode::Disabled);
        }
        assert_eq!(mode_for(None, true, true), SharedMode::Disabled);
        assert_eq!(
            mode_for(Some("production-candidate"), true, false),
            SharedMode::Production
        );
        assert_eq!(mode_for(Some("fixture"), true, false), SharedMode::Disabled);
        assert_eq!(mode_for(Some("fixture"), true, true), SharedMode::Fixture);
    }

    #[test]
    fn owner_managed_capability_rejects_missing_malformed_duplicate_claims() {
        let mut headers = HeaderMap::new();
        assert!(!owner_managed_negotiated(&headers));
        headers.insert(
            OWNER_MANAGED_SHARING_HEADER,
            axum::http::HeaderValue::from_static(OWNER_MANAGED_SHARING_VERSION),
        );
        assert!(owner_managed_negotiated(&headers));
        headers.append(
            OWNER_MANAGED_SHARING_HEADER,
            axum::http::HeaderValue::from_static(OWNER_MANAGED_SHARING_VERSION),
        );
        assert!(!owner_managed_negotiated(&headers));
        headers.remove(OWNER_MANAGED_SHARING_HEADER);
        headers.insert(
            OWNER_MANAGED_SHARING_HEADER,
            axum::http::HeaderValue::from_static("owner_managed_sharing_v1/fake-owner"),
        );
        assert!(!owner_managed_negotiated(&headers));
        let owner = AccountId::new();
        let mut response = ().into_response();
        advertise_owner_managed(&mut response, owner);
        let echoed = response
            .headers()
            .get(OWNER_MANAGED_SHARING_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(
            ai_commander_protocol::shared_space::parse_owner_managed_sharing_echo(echoed),
            Some(owner.as_uuid())
        );
    }

    #[test]
    fn cluster_and_raw_http_have_distinct_mode_boundaries() {
        for mode in [
            SharedMode::Disabled,
            SharedMode::Fixture,
            SharedMode::Production,
        ] {
            assert!(!cluster_mode(mode, false, true));
        }
        assert!(cluster_mode(SharedMode::Production, true, false));
        assert!(raw_http_mode(SharedMode::Production, false, false, false));
        assert!(raw_http_mode(SharedMode::Production, true, false, false));
        assert!(raw_http_mode(SharedMode::Fixture, true, true, true));
        assert!(!raw_http_mode(SharedMode::Fixture, true, true, false));
        assert!(!raw_http_mode(SharedMode::Fixture, true, false, true));
        assert!(!raw_http_mode(SharedMode::Disabled, true, true, true));
        assert!(!cluster_mode(SharedMode::Fixture, true, false));
        assert!(cluster_mode(SharedMode::Fixture, true, true));
        assert!(!raw_http_mode(SharedMode::Fixture, false, false, false));
        assert!(raw_http_mode(SharedMode::Fixture, false, true, false));
        assert!(!cluster_mode(SharedMode::Disabled, true, true));
        assert!(!raw_http_mode(SharedMode::Disabled, false, true, true));
    }
}

pub(super) fn negotiated(h: &HeaderMap) -> bool {
    if !enabled() {
        return false;
    }
    let mut values = h.get_all(SHARED_SPACE_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(SHARED_SPACE_VERSION)
        && values.next().is_none()
}
pub(super) fn advertise(response: &mut Response) {
    response.headers_mut().insert(
        SHARED_SPACE_HEADER,
        axum::http::HeaderValue::from_static(SHARED_SPACE_VERSION),
    );
}

/// This supplemental capability is advertised only after authenticated
/// full-runtime token, tenant owner and account-wide binding validation.
pub(super) fn owner_managed_negotiated(h: &HeaderMap) -> bool {
    let mut values = h.get_all(OWNER_MANAGED_SHARING_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(OWNER_MANAGED_SHARING_VERSION)
        && values.next().is_none()
}

pub(super) fn advertise_owner_managed(response: &mut Response, owner: AccountId) {
    let value =
        owner_managed_sharing_echo(owner.as_uuid()).expect("authenticated account id is nonnil");
    response.headers_mut().insert(
        OWNER_MANAGED_SHARING_HEADER,
        axum::http::HeaderValue::from_str(&value).expect("canonical owner echo"),
    );
}

#[derive(Clone)]
pub(super) struct SharedConnection {
    pub queue: mpsc::Sender<SharedCall>,
    receipts: Arc<Mutex<HashMap<Uuid, SharedDeviceConsent>>>,
    pub(super) owner_managed: bool,
}
impl SharedConnection {
    pub(super) fn new(queue: mpsc::Sender<SharedCall>, owner_managed: bool) -> Self {
        Self {
            queue,
            receipts: Arc::new(Mutex::new(HashMap::new())),
            owner_managed,
        }
    }
    pub(super) fn current(&self, consent: &SharedDeviceConsent) -> bool {
        self.receipts
            .lock()
            .is_ok_and(|r| r.get(&consent.share_epoch) == Some(consent))
    }
}

pub(super) struct SharedCall {
    pub actor: TransferGrant,
    pub access: MemberDeviceAccess,
    pub id: Uuid,
    pub tool: String,
    pub args: Value,
    pub result: Arc<results::Entry>,
    _memory: MemoryReservation,
    metered: bool,
    _cluster_guard: Option<crate::storage::ClusterGuard>,
}

struct Selection {
    access: MemberDeviceAccess,
    name: String,
    queue: mpsc::Sender<SharedCall>,
    stamp: FullRuntimeStamp,
    platform: Option<DevicePlatform>,
    release_version: Option<String>,
    resource_streaming: bool,
    memory_metadata: bool,
    route: Option<crate::storage::ClusterRoute>,
}

pub(super) fn exact_device<'a>(
    i: &'a Inner,
    owner: AccountId,
    stamp: &FullRuntimeStamp,
) -> Option<(&'a Device, &'a SharedConnection)> {
    if !i.healthy {
        return None;
    }
    let device = i.devices.get(&stamp.device_id())?;
    let conn = device.conn.as_ref()?;
    let binding = device.binding.as_ref()?;
    if device.scope != Scope::Tenant(owner)
        || device.revoked
        || !device.wire_ready()
        || !binding.is_account_wide()
        || !binding.runtime_activated()
        || binding.access_grant().as_ref() != Some(stamp.access_grant())
        || conn.scope != device.scope
        || conn.generation != stamp.session_generation()
        || conn.runtime.as_ref() != Some(stamp)
        || !conn.family_runtime
        || !i
            .tenant_db()
            .ok()?
            .tenant_owns_live_device(owner, stamp.device_id())
            .ok()?
    {
        return None;
    }
    Some((device, conn.shared.as_ref()?))
}

fn candidate_live(i: &Inner, c: &MemberDeviceAccess, admission: bool) -> Option<Selection> {
    let d = i.devices.get(&c.consent.device_id)?;
    let stamp = d.conn.as_ref()?.runtime.as_ref()?;
    let (d, shared) = exact_device(i, c.owner, stamp)?;
    if !c.consent.matches_device(&FamilyStamp::from_stamp(stamp))
        || !shared.current(&c.consent)
        || (admission
            && (d.conn.as_ref()?.handoff_pending
                || d.conn
                    .as_ref()?
                    .update
                    .as_ref()
                    .is_some_and(web_update::ConnectionUpdates::in_flight)))
    {
        return None;
    }
    Some(Selection {
        access: c.clone(),
        name: d.display_name().to_owned(),
        queue: shared.queue.clone(),
        stamp: stamp.clone(),
        platform: d.platform,
        release_version: d.conn.as_ref()?.release_version.clone(),
        resource_streaming: d.conn.as_ref()?.resource_streaming,
        memory_metadata: d.conn.as_ref()?.memory_metadata,
        route: d.conn.as_ref()?.cluster_route,
    })
}

pub(super) fn memory_member_current(i: &Inner, c: &MemberDeviceAccess) -> bool {
    candidate_live(i, c, false).is_some()
}

fn candidates(
    s: &Relay,
    actor: &TransferGrant,
    device: Option<Uuid>,
    space: Option<Uuid>,
) -> Result<Vec<Selection>> {
    let issuer = s
        .pairing_issuer
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("shared authorization unavailable"))?;
    Ok(issuer
        .with_shared_runtime_grant(actor, |store| {
            let rows = store.member_device_access(actor.account, device, space)?;
            let i = s.inner.lock().unwrap();
            Ok(rows
                .iter()
                .filter_map(|c| candidate_live(&i, c, true))
                .collect())
        })?
        .unwrap_or_default())
}

/// A synchronous linearization point under issuer -> auth store -> relay.
/// Member/client revocation cannot commit between the exact check and the
/// callback's non-awaiting job enqueue or result publication.
fn with_current_shared<R>(
    s: &Relay,
    actor: &TransferGrant,
    access: &MemberDeviceAccess,
    stamp: &FullRuntimeStamp,
    admission: bool,
    f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<R>,
) -> Result<Option<R>> {
    let issuer = s
        .pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?;
    Ok(issuer
        .with_shared_runtime_grant(actor, |store| {
            if !store
                .member_device_access(
                    actor.account,
                    Some(stamp.device_id()),
                    Some(access.space.id),
                )?
                .iter()
                .any(|row| row == access)
            {
                return Ok(None);
            }
            let i = s.inner.lock().unwrap();
            let Some(row) = candidate_live(&i, access, admission).filter(|row| row.stamp == *stamp)
            else {
                return Ok(None);
            };
            if s.cluster.is_some() {
                let Some(route) = row.route else {
                    return Ok(None);
                };
                if !store.cluster_authority_current(access, route)? {
                    return Ok(None);
                }
            }
            f(store).map(Some)
        })?
        .flatten())
}

fn current(
    s: &Relay,
    actor: &TransferGrant,
    access: &MemberDeviceAccess,
    stamp: &FullRuntimeStamp,
) -> bool {
    with_current_shared(s, actor, access, stamp, false, |_| Ok(()))
        .ok()
        .flatten()
        .is_some()
}

#[cfg(feature = "scope-fixture")]
fn dynamic_listing_path(
    s: &Relay,
    actor: &TransferGrant,
    access: &MemberDeviceAccess,
) -> Result<Option<Vec<String>>> {
    let issuer = s
        .pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?;
    Ok(issuer
        .with_shared_runtime_grant(actor, |store| {
            if !crate::shared_spaces::dynamic_candidate::active(store)?
                || !store
                    .member_device_access(
                        actor.account,
                        Some(access.consent.device_id),
                        Some(access.space.id),
                    )?
                    .iter()
                    .any(|row| row == access)
            {
                return Ok(None);
            }
            let i = s.inner.lock().unwrap();
            ensure!(i.healthy, "relay unavailable");
            Ok(Some(crate::shared_spaces::dynamic_candidate::visible_path(
                i.tenant_db()?,
                access,
            )?))
        })?
        .flatten())
}

pub(super) fn extend_listing(s: &Relay, access: &Access, mut rows: Value, args: &Value) -> Value {
    if !relay_enabled(s) {
        return rows;
    }
    let Some(actor) = access.grant.as_ref() else {
        return rows;
    };
    let Some(owned) = rows.as_array_mut() else {
        return rows;
    };
    let space = match args.get("space_id").filter(|v| !v.is_null()) {
        Some(v) => match v.as_str().and_then(|v| Uuid::parse_str(v).ok()) {
            Some(id) => Some(id),
            None => return fail("invalid space_id"),
        },
        None => None,
    };
    let name = args.get("space_name").and_then(Value::as_str);
    let owned_labels = match s.pairing_issuer.as_ref().and_then(|issuer| {
        issuer
            .with_shared_runtime_grant(actor, |store| store.owned_space_labels(actor.account))
            .ok()
            .flatten()
    }) {
        Some(v) => v,
        None => return fail("shared authorization unavailable"),
    };
    for row in owned.iter_mut() {
        row["ownership"] = json!("owned");
        let labels = row["id"]
            .as_str()
            .and_then(|v| Uuid::parse_str(v).ok())
            .and_then(|id| owned_labels.get(&id));
        let matched: Vec<_> = labels
            .into_iter()
            .flatten()
            .filter(|label| {
                space.is_none_or(|id| id == label.id) && name.is_none_or(|v| v.trim() == label.name)
            })
            .collect();
        row["shared_spaces"] = json!(matched);
    }
    if space.is_some() || name.is_some() {
        owned.retain(|row| {
            row["shared_spaces"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
        });
    }
    let Ok(candidates) = candidates(s, actor, None, space) else {
        return fail("shared device authorization unavailable");
    };
    let projection = shared_projection(candidates.iter().map(|c| c.access.clone()), name);
    let info: BTreeMap<_, _> = candidates
        .into_iter()
        .map(|row| (row.stamp.device_id(), row))
        .collect();
    for (id, spaces) in projection {
        if owned
            .iter()
            .any(|row| row["id"].as_str() == Some(id.to_string().as_str()))
        {
            continue;
        }
        let Some(row) = info.get(&id) else {
            continue;
        };
        let mut value = json!({"id":id,"device_name":row.name,"status":"online","ownership":"shared",
            "shared_spaces":spaces,"app_version":row.release_version});
        if let Some(platform) = row.platform {
            value["platform"] = json!(platform.as_str());
        }
        // Dynamic scopes expose only this exact authorized device's ancestor
        // names, not directory IDs, siblings, pairing or private metadata.
        #[cfg(feature = "scope-fixture")]
        if crate::shared_scope_drafts::dynamic_fixture_enabled() {
            match dynamic_listing_path(s, actor, &row.access) {
                Ok(Some(path)) => value["group_path"] = json!(path),
                _ => continue,
            }
        }
        owned.push(value);
    }
    rows
}

pub(super) fn conflicts_owned_selection(
    s: &Relay,
    access: &Access,
    device: Option<&Value>,
) -> bool {
    if !relay_enabled(s) {
        return false;
    }
    let Some(actor) = access.grant.as_ref() else {
        return false;
    };
    if device
        .and_then(Value::as_str)
        .is_some_and(|raw| Uuid::parse_str(raw).is_ok())
    {
        return false;
    }
    let Ok(rows) = candidates(s, actor, None, None) else {
        return true;
    };
    match device.and_then(Value::as_str) {
        Some(raw) => rows
            .iter()
            .any(|row| device_name_key(&row.name) == device_name_key(raw)),
        None => !rows.is_empty(),
    }
}

pub(super) fn add_selector_properties(tool: &str, props: &mut Value) {
    if enabled() && ai_commander_protocol::shared_tools::shared_runtime_tool(tool, &json!({})) {
        if let Some(props) = props.as_object_mut() {
            props.insert("space_id".into(), json!({"type":"string","description":"Exact shared-space UUID; required when the same device is accessible through multiple spaces"}));
            props.insert("space_name".into(), json!({"type":"string","description":"Exact shared-space display name; use space_id if ambiguous"}));
        }
    }
}

pub(super) async fn maybe_call(
    s: &Relay,
    access: &Access,
    device: Option<&Value>,
    tool: &str,
    args: Value,
    parent: Option<&crate::storage::ClusterGuard>,
) -> Option<Value> {
    maybe_call_with_target(s, access, device, tool, args, parent, &mut None).await
}
pub(super) async fn maybe_call_with_target(
    s: &Relay,
    access: &Access,
    device: Option<&Value>,
    tool: &str,
    mut args: Value,
    parent: Option<&crate::storage::ClusterGuard>,
    target: &mut Option<device_memory_context::Target>,
) -> Option<Value> {
    if !relay_enabled(s) {
        return None;
    }
    if s.cluster.is_some() {
        return cluster::maybe_call(s, access, device, tool, args, parent, target).await;
    }
    let actor = access.grant.as_ref()?;
    let raw = device?.as_str()?;
    let by_id = Uuid::parse_str(raw).ok();
    let space = match args.get("space_id").filter(|v| !v.is_null()) {
        Some(v) => match v.as_str().and_then(|v| Uuid::parse_str(v).ok()) {
            Some(id) => Some(id),
            None => return Some(fail("invalid space_id")),
        },
        None => None,
    };
    let space_name = match args.get("space_name").filter(|v| !v.is_null()) {
        Some(v) => match v.as_str().filter(|v| !v.trim().is_empty()) {
            Some(name) => Some(name.trim().to_owned()),
            None => return Some(fail("invalid space_name")),
        },
        None => None,
    };
    let mut rows = match candidates(s, actor, by_id, space) {
        Ok(v) => v,
        Err(_) => return Some(fail("shared authorization unavailable")),
    };
    if by_id.is_none() {
        let name = device_name_key(raw);
        rows.retain(|row| device_name_key(&row.name) == name);
        let own = s
            .inner
            .lock()
            .unwrap()
            .devices
            .values()
            .any(|d| !d.revoked && d.allows(access) && d.matches_name(&name));
        if own && !rows.is_empty() && space.is_none() && space_name.is_none() {
            return Some(fail("device name ambiguous; use exact device ID"));
        }
    }
    if let Some(name) = space_name.as_deref() {
        rows.retain(|row| row.access.space.name == name);
    }
    let row = rows.first()?;
    if rows
        .iter()
        .any(|other| other.stamp.device_id() != row.stamp.device_id())
    {
        return Some(fail("shared device name ambiguous; use exact device ID"));
    }
    if rows.len() != 1 {
        return Some(fail(
            "device belongs to multiple shared spaces; provide exact space_id",
        ));
    }
    let row = rows.remove(0);
    *target = Some(device_memory_context::Target {
        device: row.stamp.device_id(),
        space: Some(row.access.space.id),
    });
    submit_selection(s, actor, row, tool, args, Uuid::new_v4(), false).await
}

async fn submit_selection(
    s: &Relay,
    actor: &TransferGrant,
    row: Selection,
    tool: &str,
    mut args: Value,
    call_id: Uuid,
    retain_immediate: bool,
) -> Option<Value> {
    let native_args = args.as_object_mut()?;
    native_args.remove("deviceId");
    native_args.remove("space_id");
    native_args.remove("space_name");
    let memory_probe = tool == "device_memory_check";
    if memory_probe && (!row.memory_metadata || !device_memory_http::valid_probe_args(&args)) {
        return Some(fail(
            "agent does not support metadata-only memory verification",
        ));
    }
    let native_tool = if memory_probe { "get_file_info" } else { tool };
    if !ai_commander_protocol::shared_tools::shared_runtime_tool(native_tool, &args)
        || !full_runtime_tool(native_tool, &args)
    {
        return Some(fail("tool unavailable through shared-device authorization"));
    }
    // The flag is an immutable negotiated property of this exact generation.
    // A member's arguments never negotiate it, and the native family kernel
    // independently checks the same property on every invocation.
    if crate::local_tool_catalog::requires_resource_streaming(tool, &args)
        && !row.resource_streaming
    {
        return Some(fail(
            "selected shared device does not support resource streaming; update the Agent",
        ));
    }
    let bytes = serde_json::to_vec(&args).ok()?.len() as u64;
    let memory = match global_memory_budget()
        .reserve(bytes.saturating_mul(2).saturating_add(METADATA_BYTES))
    {
        Ok(v) => v,
        Err(_) => return Some(fail("shared request capacity unavailable")),
    };
    if !current(s, actor, &row.access, &row.stamp) {
        return Some(fail("shared authorization changed"));
    }
    let cluster_guard = if let Some(cluster) = s.cluster.as_ref() {
        let Some(route) = row.route else {
            return Some(fail("shared cluster route unavailable"));
        };
        let guard = cluster
            .admit(crate::storage::ClusterWork::Call)
            .or_else(|| {
                let inner = s.inner.lock().ok()?;
                let conn = inner.devices.get(&row.stamp.device_id())?.conn.as_ref()?;
                if conn.handoff_pending
                    || conn.runtime.as_ref() != Some(&row.stamp)
                    || (!conn.standby_handoff && !drain_continuation_tool(tool, &args))
                {
                    return None;
                }
                cluster.continue_connected(
                    conn.cluster_parent.as_ref()?,
                    crate::storage::ClusterWork::Call,
                )
            });
        let Some(guard) = guard else {
            return Some(fail("cluster draining; shared call not admitted"));
        };
        let registered = with_current_shared(s, actor, &row.access, &row.stamp, true, |store| {
            store.register_cluster_shared_call(call_id, actor, &row.access, route)
        });
        if !matches!(registered, Ok(Some(true))) {
            return Some(fail(
                "shared call route unavailable or duplicate; nothing ran",
            ));
        }
        Some(guard)
    } else {
        None
    };
    let metered = crate::usage::metered_tool(tool);
    if metered {
        let period = match s.usage_period(actor.account) {
            Ok(v) => v,
            Err(_) => return Some(fail("account usage unavailable")),
        };
        let reserved = {
            let i = s.inner.lock().unwrap();
            i.tenant_db()
                .and_then(|db| db.reserve_usage(actor.account, period, call_id))
        };
        match reserved {
            Ok(true) => {}
            Ok(false) => return Some(monthly_limit_error(period.end)),
            Err(_) => return Some(fail("account usage unavailable")),
        }
    }
    let entry = match s.shared_results.create(
        call_id,
        actor.clone(),
        row.access.clone(),
        row.stamp.clone(),
    ) {
        Ok(entry) => entry,
        Err(_) => {
            if metered {
                settle(s, actor.account, call_id, false);
            }
            return Some(fail("shared result capacity unavailable; nothing ran"));
        }
    };
    let call = SharedCall {
        actor: actor.clone(),
        access: row.access,
        id: call_id,
        tool: native_tool.to_owned(),
        args,
        result: entry.clone(),
        _memory: memory,
        metered,
        _cluster_guard: cluster_guard,
    };
    let call_access = call.access.clone();
    let queued = with_current_shared(s, actor, &call_access, &row.stamp, true, |_| {
        Ok(row.queue.try_send(call).is_ok())
    });
    if !matches!(queued, Ok(Some(true))) {
        s.shared_results.discard(&entry);
        if metered {
            settle(s, actor.account, call_id, false);
        }
        return Some(fail("shared device busy; nothing ran"));
    }
    Some(
        s.shared_results
            .short_wait_retained(s, &entry, retain_immediate)
            .await,
    )
}

fn settle(s: &Relay, actor: AccountId, id: Uuid, consumed: bool) {
    let mut i = s.inner.lock().unwrap();
    if i.tenant_db()
        .and_then(|db| db.settle_usage(actor, id, consumed))
        .is_err()
    {
        i.healthy = false;
    }
}

pub(super) fn reject_queued(s: &Relay, call: SharedCall) {
    if call.metered {
        settle(s, call.actor.account, call.id, false);
    }
    s.shared_results.finish(
        s,
        &call.result,
        Completion {
            value: fail("shared runtime disconnected; nothing ran"),
            outcome: Outcome::Denied,
            uncertain: false,
        },
    );
}

fn audit_record(
    store: &crate::shared_spaces::SharedSpaces<'_>,
    call: &SharedCall,
    lease: Uuid,
    outcome: &str,
) -> Result<()> {
    store.record_runtime_audit(
        &call.access,
        call.actor.account,
        lease,
        call.id,
        RuntimeFamilyAuthority::client_digest(&call.actor.client_id),
        call.actor.family,
        &call.tool,
        outcome,
        chrono::Utc::now().timestamp(),
    )
}
fn audit_shared(s: &Relay, call: &SharedCall, lease: Uuid, outcome: &str) -> Result<()> {
    s.pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?
        .with_shared_device_runtime(|store| audit_record(store, call, lease, outcome))
}

async fn send_json(socket: &mut WebSocket, value: &impl serde::Serialize) -> Result<()> {
    let raw = serde_json::to_string(value)?;
    tokio::time::timeout(
        Duration::from_secs(3),
        socket.send(Message::Text(raw.into())),
    )
    .await??;
    Ok(())
}
async fn receive_text(socket: &mut WebSocket) -> Result<String> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => return Ok(text.to_string()),
            Some(Ok(Message::Ping(data))) => socket.send(Message::Pong(data)).await?,
            Some(Ok(Message::Pong(_))) => {}
            _ => anyhow::bail!("shared runtime transport interrupted"),
        }
    }
}

/// Native local withdrawal is polled on the same serialized socket path
/// as consent probes, never unsolicited during an ordinary owner's job.
async fn poll_local_revoke(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    owner: AccountId,
) -> Result<()> {
    let current_stamp = FamilyStamp::from_stamp(stamp);
    send_json(
        socket,
        &SharedConsentFrame::LocalRevokePoll {
            stamp: current_stamp.clone(),
        },
    )
    .await?;
    let raw = tokio::time::timeout(Duration::from_secs(3), receive_text(socket)).await??;
    let frame = parse_shared_consent(raw.as_bytes()).map_err(anyhow::Error::msg)?;
    match frame {
        SharedConsentFrame::LocalRevokeNone { stamp: echoed } if echoed == current_stamp => Ok(()),
        SharedConsentFrame::LocalRevoke {
            consent,
            stamp: echoed,
        } if echoed == current_stamp && consent.owner_account_id == owner.as_uuid() => {
            let issuer = s
                .pairing_issuer
                .as_ref()
                .context("shared authorization unavailable")?;
            let acknowledged = issuer.with_shared_device_runtime(|store| {
                let i = s.inner.lock().unwrap();
                let Some((_, connection)) = exact_device(&i, owner, stamp) else {
                    return Ok(false);
                };
                let store = store.native_route(
                    i.devices
                        .get(&stamp.device_id())
                        .and_then(|d| d.conn.as_ref())
                        .and_then(|c| c.cluster_route),
                );
                let accepted = store.revoke_local_consent(
                    owner,
                    &current_stamp,
                    &consent,
                    chrono::Utc::now().timestamp(),
                )?;
                if accepted {
                    connection
                        .receipts
                        .lock()
                        .map_err(|_| anyhow::anyhow!("shared receipt state unavailable"))?
                        .remove(&consent.share_epoch);
                }
                Ok(accepted)
            })?;
            if acknowledged {
                s.shared_results
                    .purge_share(consent.space_id, consent.share_epoch);
                send_json(
                    socket,
                    &SharedConsentFrame::LocalRevokeAck {
                        consent,
                        stamp: current_stamp,
                    },
                )
                .await?;
            }
            Ok(())
        }
        _ => anyhow::bail!("unexpected local shared withdrawal frame"),
    }
}

/// One short probe exchange. A new peer with the authenticated owner
/// delegation can synthesize its durable per-space receipt without a
/// repeat local prompt; older peers retain existing receipts and wait for upgrade on new requests.
pub(super) async fn synchronize(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    owner: AccountId,
    cursor: &mut usize,
    pending_epoch: &mut Option<Uuid>,
) -> Result<()> {
    let issuer = s
        .pairing_issuer
        .as_ref()
        .context("shared authorization unavailable")?;
    let current_stamp = FamilyStamp::from_stamp(stamp);
    poll_local_revoke(s, socket, stamp, owner).await?;
    let (member_revocations, revocations, probes) = issuer.with_shared_device_runtime(|store| {
        let i = s.inner.lock().unwrap();
        let Some((_, connection)) = exact_device(&i, owner, stamp) else {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        };
        let mut probes = store.native_consent_probes(owner, &current_stamp)?;
        if probes.iter().any(|probe| probe.expected.is_none())
            && (!connection.owner_managed || !store.cluster_owner_managed_ready()?)
        {
            // Do not issue new local approval prompts from the new Cloud.
            // Previously issued receipts remain valid and independently
            // rechecked/revoked as before. New requests wait for both the
            // Agent and all live Cloud nodes to support the new semantics.
            probes.retain(|probe| probe.expected.is_some());
        }
        Ok((
            store.native_member_revocations(owner, &current_stamp)?,
            store.native_revocations(owner, &current_stamp)?,
            probes,
        ))
    })?;
    if let Some(revoke) = member_revocations.first() {
        let frame = SharedConsentFrame::RevokeMember {
            consent: revoke.consent.clone(),
            stamp: current_stamp.clone(),
            account_id: revoke.member_account,
            member_epoch: revoke.member_epoch,
        };
        send_json(socket, &frame).await?;
        let raw = tokio::time::timeout(Duration::from_secs(3), receive_text(socket)).await??;
        let reply = parse_shared_consent(raw.as_bytes()).map_err(anyhow::Error::msg)?;
        ensure!(
            reply
                == (SharedConsentFrame::MemberRevoked {
                    consent: revoke.consent.clone(),
                    stamp: current_stamp.clone(),
                    account_id: revoke.member_account,
                    member_epoch: revoke.member_epoch
                }),
            "member revocation acknowledgement changed"
        );
        issuer.with_shared_device_runtime(|store| {
            let i = s.inner.lock().unwrap();
            if exact_device(&i, owner, stamp).is_some() {
                let store = store.native_route(
                    i.devices
                        .get(&stamp.device_id())
                        .and_then(|d| d.conn.as_ref())
                        .and_then(|c| c.cluster_route),
                );
                if !store.acknowledge_native_member_revocation(owner, revoke)? {
                    return Ok(());
                }
                let member = AccountId::from_db(&revoke.member_account.to_string())?;
                s.shared_results
                    .purge_member(revoke.consent.space_id, member, revoke.member_epoch);
            }
            Ok(())
        })?;
    }
    if let Some(revoke) = revocations.first() {
        let frame = if let Some(consent) = revoke
            .expected
            .as_ref()
            .filter(|c| revoke.request.matches_consent(c))
        {
            SharedConsentFrame::Revoke {
                consent: consent.clone(),
                stamp: current_stamp.clone(),
            }
        } else {
            SharedConsentFrame::Cancel {
                request: revoke.request.clone(),
            }
        };
        send_json(socket, &frame).await?;
        let raw = tokio::time::timeout(Duration::from_secs(3), receive_text(socket)).await??;
        let reply = parse_shared_consent(raw.as_bytes()).map_err(anyhow::Error::msg)?;
        let matched = match (frame, reply) {
            (
                SharedConsentFrame::Revoke { consent, .. },
                SharedConsentFrame::Revoked { consent: echoed },
            ) => consent == echoed,
            (
                SharedConsentFrame::Cancel { request },
                SharedConsentFrame::Cancelled {
                    request_id,
                    stamp: echoed,
                },
            ) => request_id == request.request_id && echoed == current_stamp,
            _ => false,
        };
        ensure!(matched, "shared revocation acknowledgement changed");
        issuer.with_shared_device_runtime(|store| {
            let i = s.inner.lock().unwrap();
            if let Some((_, connection)) = exact_device(&i, owner, stamp) {
                connection
                    .receipts
                    .lock()
                    .map_err(|_| anyhow::anyhow!("shared receipt state unavailable"))?
                    .remove(&revoke.request.share_epoch);
                let store = store.native_route(
                    i.devices
                        .get(&stamp.device_id())
                        .and_then(|d| d.conn.as_ref())
                        .and_then(|c| c.cluster_route),
                );
                if !store.acknowledge_native_revocation(owner, &revoke.request)? {
                    return Ok(());
                }
                s.shared_results
                    .purge_share(revoke.request.space_id, revoke.request.share_epoch);
            }
            Ok(())
        })?;
    }
    if probes.is_empty() {
        *pending_epoch = None;
        return Ok(());
    }
    // Process at most one pending prompt and one active receipt per turn. This
    // prevents a large shared-space set from monopolizing the device socket.
    let pending = probes
        .iter()
        .find(|p| p.expected.is_none() && Some(p.request.share_epoch) == *pending_epoch)
        .or_else(|| probes.iter().find(|p| p.expected.is_none()));
    *pending_epoch = pending.map(|p| p.request.share_epoch);
    let active: Vec<_> = probes.iter().filter(|p| p.expected.is_some()).collect();
    let confirmed = if active.is_empty() {
        None
    } else {
        let row = active[*cursor % active.len()];
        *cursor = cursor.wrapping_add(1);
        Some(row)
    };
    for probe in [pending, confirmed].into_iter().flatten() {
        send_json(
            socket,
            &SharedConsentFrame::Probe {
                request: probe.request.clone(),
                expected: probe.expected.clone(),
            },
        )
        .await?;
        let raw = tokio::time::timeout(Duration::from_secs(3), receive_text(socket)).await??;
        let frame = parse_shared_consent(raw.as_bytes()).map_err(anyhow::Error::msg)?;
        let SharedConsentFrame::Status {
            request_id,
            decision,
        } = frame
        else {
            anyhow::bail!("unexpected shared consent response")
        };
        ensure!(
            request_id == probe.request.request_id,
            "shared consent response identity changed"
        );
        issuer.with_shared_device_runtime(|store| {
            let i = s.inner.lock().unwrap();
            let Some((_, connection)) = exact_device(&i, owner, stamp) else {
                return Ok(());
            };
            let store = store.native_route(
                i.devices
                    .get(&stamp.device_id())
                    .and_then(|d| d.conn.as_ref())
                    .and_then(|c| c.cluster_route),
            );
            let mut receipts = connection
                .receipts
                .lock()
                .map_err(|_| anyhow::anyhow!("shared receipt state unavailable"))?;
            match decision.as_ref() {
                Some(SharedSpaceConsentDecision::Approved { consent, .. }) => {
                    if !decision.as_ref().unwrap().matches_request(&probe.request)
                        || probe
                            .expected
                            .as_ref()
                            .is_some_and(|expected| expected != consent)
                    {
                        receipts.remove(&probe.request.share_epoch);
                        anyhow::bail!("shared consent receipt identity changed");
                    }
                    if store.activate_device_consent(
                        owner,
                        &current_stamp,
                        decision.as_ref().unwrap(),
                        chrono::Utc::now().timestamp(),
                    )? {
                        receipts.insert(consent.share_epoch, consent.clone());
                        #[cfg(feature = "scope-fixture")]
                        if crate::shared_scope_drafts::dynamic_fixture_enabled() {
                            // Existing receipt activation is already committed.
                            // Failure leaves the new scope pending, not granted.
                            let _ = crate::shared_spaces::dynamic_candidate::receipt_confirmed(
                                &store,
                                i.tenant_db()?,
                                owner,
                                chrono::Utc::now().timestamp(),
                            );
                        }
                    } else {
                        receipts.remove(&probe.request.share_epoch);
                    }
                }
                Some(SharedSpaceConsentDecision::Declined { request_id })
                    if *request_id == probe.request.request_id =>
                {
                    store.cancel_device(
                        probe.request.space_id,
                        owner,
                        stamp.device_id(),
                        probe.request.share_epoch,
                        chrono::Utc::now().timestamp(),
                    )?;
                    receipts.remove(&probe.request.share_epoch);
                }
                Some(SharedSpaceConsentDecision::Revoked { consent })
                    if probe.request.matches_consent(consent) =>
                {
                    store.revoke_local_consent(
                        owner,
                        &current_stamp,
                        consent,
                        chrono::Utc::now().timestamp(),
                    )?;
                    receipts.remove(&consent.share_epoch);
                }
                None => {
                    receipts.remove(&probe.request.share_epoch);
                }
                _ => anyhow::bail!("shared native receipt mismatch"),
            }
            Ok(())
        })?;
    }
    Ok(())
}

async fn send_shared(
    socket: &mut WebSocket,
    binding: &SharedFamilyBinding,
    frame: Frame,
) -> Result<()> {
    let env = SharedRuntimeEnvelope {
        shared: binding.clone(),
        frame,
    };
    ensure!(env.valid(), "invalid delegated outbound frame");
    send_json(socket, &env).await
}

const SHARED_LEASE: Duration = Duration::from_secs(FAMILY_LEASE_SECS);
const SHARED_RENEW: Duration = Duration::from_secs(FAMILY_RENEW_INTERVAL_SECS);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct LeaseKey {
    actor: Uuid,
    client_digest: [u8; 32],
    oauth_family: Uuid,
    space: Uuid,
    share_epoch: Uuid,
    local_consent: Uuid,
    member_epoch: Uuid,
}
impl LeaseKey {
    fn from_call(call: &SharedCall) -> Self {
        Self {
            actor: call.actor.account.as_uuid(),
            client_digest: RuntimeFamilyAuthority::client_digest(&call.actor.client_id),
            oauth_family: call.actor.family,
            space: call.access.space.id,
            share_epoch: call.access.consent.share_epoch,
            local_consent: call.access.consent.local_consent_id,
            member_epoch: call.access.member_epoch,
        }
    }
    fn authority(&self) -> RuntimeFamilyAuthority {
        RuntimeFamilyAuthority {
            account_id: self.actor,
            client_id_digest: self.client_digest,
            oauth_family_id: self.oauth_family,
        }
    }
}
struct SharedLease {
    binding: SharedFamilyBinding,
    lease: FamilyLeaseBinding,
    actor: TransferGrant,
    access: MemberDeviceAccess,
    expires: Instant,
    renew_due: Instant,
    job_sequence: u64,
    renew_sequence: u64,
    pending_renew: Option<(u64, Instant)>,
    withdraw_sent: Option<Instant>,
    _memory: MemoryReservation,
}
impl SharedLease {
    fn current(&self, s: &Relay, stamp: &FullRuntimeStamp) -> bool {
        self.expires > Instant::now()
            && self.binding.stamp.matches(stamp)
            && current(s, &self.actor, &self.access, stamp)
    }
}

/// Shared family contexts live only on this authenticated device connection.
/// Unlike ordinary owner families, they are never offered for resume.
#[derive(Default)]
pub(super) struct Session {
    entries: HashMap<LeaseKey, SharedLease>,
}
impl Session {
    pub(super) fn has_entries(&self) -> bool {
        !self.entries.is_empty()
    }

    pub(super) fn has_pending_controls(&self) -> bool {
        self.entries
            .values()
            .any(|e| e.pending_renew.is_some() || e.withdraw_sent.is_some())
    }

    /// Send shared family controls without consuming any transfer frame.
    /// The caller must route exact acknowledgement envelopes to control_text.
    pub(super) async fn drive(
        &mut self,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
    ) -> Result<()> {
        for entry in self.entries.values_mut() {
            let now = Instant::now();
            if let Some(sent) = entry.withdraw_sent {
                ensure!(
                    now.duration_since(sent) < Duration::from_secs(5),
                    "shared withdrawal acknowledgement timed out"
                );
                continue;
            }
            if !entry.current(s, stamp) {
                send_shared(
                    socket,
                    &entry.binding,
                    Frame::Withdraw {
                        lease: entry.lease.clone(),
                    },
                )
                .await?;
                entry.withdraw_sent = Some(now);
                continue;
            }
            if let Some((_, sent)) = entry.pending_renew {
                ensure!(
                    now.duration_since(sent) < Duration::from_secs(5),
                    "shared renewal acknowledgement timed out"
                );
                continue;
            }
            if now >= entry.renew_due {
                let sequence = entry
                    .renew_sequence
                    .checked_add(1)
                    .context("shared renewal sequence exhausted")?;
                let frame = Frame::Renew {
                    lease: entry.lease.clone(),
                    renewal_sequence: sequence,
                };
                if send_authorized(
                    s,
                    socket,
                    stamp,
                    &entry.actor,
                    &entry.access,
                    &entry.binding,
                    frame,
                    None,
                    |_| Ok(()),
                )
                .await?
                {
                    entry.pending_renew = Some((sequence, now));
                } else {
                    send_shared(
                        socket,
                        &entry.binding,
                        Frame::Withdraw {
                            lease: entry.lease.clone(),
                        },
                    )
                    .await?;
                    entry.withdraw_sent = Some(now);
                }
            }
        }
        Ok(())
    }

    /// Strict demultiplexing: only previously issued shared lease controls
    /// can be consumed here. Ordinary, transfer and consent frames are not
    /// shared-control acknowledgements.
    pub(super) fn control_text(&mut self, raw: &[u8]) -> Result<bool> {
        let Ok(env) = parse_shared_runtime(raw) else {
            return Ok(false);
        };
        let key = self
            .entries
            .iter()
            .find(|(_, entry)| entry.binding.lease_id == env.shared.lease_id)
            .map(|(key, _)| key.clone())
            .context("unknown shared control lease")?;
        let entry = self
            .entries
            .get_mut(&key)
            .context("shared control disappeared")?;
        ensure!(
            entry.binding == env.shared,
            "shared control identity changed"
        );
        match env.frame {
            Frame::Renewed {
                lease,
                renewal_sequence,
            } => {
                let (seq, sent) = entry
                    .pending_renew
                    .take()
                    .context("unsolicited shared renewal")?;
                ensure!(
                    lease == entry.lease && renewal_sequence == seq,
                    "shared renewal acknowledgement mismatch"
                );
                entry.renew_sequence = seq;
                if entry.withdraw_sent.is_none() {
                    entry.expires = sent + SHARED_LEASE;
                    entry.renew_due = sent + SHARED_RENEW;
                }
            }
            Frame::Unavailable {
                lease,
                operation: FamilyOperation::Renew,
                sequence: Some(echoed),
            } => {
                let (seq, _) = entry
                    .pending_renew
                    .take()
                    .context("unsolicited shared renewal refusal")?;
                ensure!(
                    lease == entry.lease && echoed == seq,
                    "shared renewal refusal mismatch"
                );
                entry.expires = Instant::now();
            }
            Frame::Withdrawn { lease }
            | Frame::Unavailable {
                lease,
                operation: FamilyOperation::Withdraw,
                sequence: None,
            } => {
                ensure!(
                    lease == entry.lease
                        && entry.withdraw_sent.is_some()
                        && entry.pending_renew.is_none(),
                    "shared withdrawal acknowledgement mismatch"
                );
                self.entries.remove(&key);
            }
            _ => anyhow::bail!("unexpected shared control acknowledgement"),
        }
        Ok(true)
    }

    /// No outstanding shared control responses escape this exchange. We
    /// drain exact revocations/renewals before unrelated socket operations.
    pub(super) async fn maintain(
        &mut self,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
    ) -> Result<()> {
        let keys: Vec<_> = self.entries.keys().cloned().collect();
        for key in keys {
            let Some(entry) = self.entries.remove(&key) else {
                continue;
            };
            if let Some(entry) = refresh_entry(s, socket, stamp, entry, false).await? {
                self.entries.insert(key, entry);
            }
        }
        Ok(())
    }

    async fn open(
        &mut self,
        s: &Relay,
        socket: &mut WebSocket,
        stamp: &FullRuntimeStamp,
        call: &SharedCall,
        key: &LeaseKey,
        open_sequence: u64,
    ) -> Result<Option<SharedLease>> {
        if let Some(entry) = self.entries.remove(key) {
            return refresh_entry(s, socket, stamp, entry, true).await;
        }
        let Ok(memory) = global_memory_budget().reserve(METADATA_BYTES) else {
            return Ok(None);
        };
        let binding = SharedFamilyBinding {
            stamp: FamilyStamp::from_stamp(stamp),
            consent: call.access.consent.clone(),
            actor: key.authority(),
            member_epoch: key.member_epoch,
            lease_id: Uuid::new_v4(),
        };
        let opened_at = Instant::now();
        if !send_fenced(
            s,
            socket,
            stamp,
            call,
            &binding,
            Frame::Open {
                stamp: binding.stamp.clone(),
                authority: binding.actor.clone(),
                lease_id: binding.lease_id,
                open_sequence,
            },
            false,
        )
        .await?
        {
            return Ok(None);
        }
        let frame =
            tokio::time::timeout(Duration::from_secs(3), recv_shared(socket, &binding)).await??;
        let lease = match frame {
            Frame::Opened {
                lease,
                open_sequence: echoed,
            } if echoed == open_sequence
                && lease.matches(stamp)
                && lease.authority == binding.actor
                && lease.lease_id == binding.lease_id =>
            {
                lease
            }
            Frame::OpenRejected {
                stamp: echoed_stamp,
                authority,
                lease_id,
                open_sequence: echoed,
                ..
            } if echoed == open_sequence
                && echoed_stamp == binding.stamp
                && authority == binding.actor
                && lease_id == binding.lease_id =>
            {
                return Ok(None);
            }
            _ => anyhow::bail!("unexpected delegated open reply"),
        };
        let entry = SharedLease {
            binding,
            lease,
            actor: call.actor.clone(),
            access: call.access.clone(),
            expires: opened_at + SHARED_LEASE,
            renew_due: opened_at + SHARED_RENEW,
            job_sequence: 0,
            renew_sequence: 0,
            pending_renew: None,
            withdraw_sent: None,
            _memory: memory,
        };
        refresh_entry(s, socket, stamp, entry, true).await
    }
}

/// Drain ordinary and shared controls before switching to a strict consent,
/// job, or update exchange. Neither registry accepts the other's frames.
pub(super) async fn quiesce_mixed(
    owner: &mut runtime_family::Session,
    shared: &mut Session,
    socket: &mut WebSocket,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while owner.has_pending_controls() || shared.has_pending_controls() {
        let raw = tokio::time::timeout_at(deadline, receive_text(socket)).await??;
        if !shared.control_text(raw.as_bytes())? {
            ensure!(
                owner.control_text(raw.as_bytes())?,
                "unexpected control frame before shared exchange"
            );
        }
    }
    Ok(())
}

/// A synchronous authorization fence at the exact socket admission point.
/// The current user's grant and receipt are checked again after readiness.
async fn send_authorized(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    actor: &TransferGrant,
    access: &MemberDeviceAccess,
    binding: &SharedFamilyBinding,
    frame: Frame,
    pending: Option<&Arc<results::Entry>>,
    before_send: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<()>,
) -> Result<bool> {
    let admission = matches!(&frame, Frame::Open { .. } | Frame::Job { .. });
    let env = SharedRuntimeEnvelope {
        shared: binding.clone(),
        frame,
    };
    ensure!(env.valid(), "invalid delegated outbound frame");
    let raw = serde_json::to_string(&env)?;
    tokio::time::timeout(
        Duration::from_secs(3),
        std::future::poll_fn(|cx| Pin::new(&mut *socket).poll_ready(cx)),
    )
    .await??;
    let admitted = with_current_shared(s, actor, access, stamp, admission, |store| {
        let admit = || {
            before_send(store)?;
            Pin::new(&mut *socket).start_send(Message::Text(raw.into()))?;
            Ok(())
        };
        if let Some(entry) = pending {
            Ok(s.shared_results.while_pending(entry, admit)?.is_some())
        } else {
            admit()?;
            Ok(true)
        }
    })?
    .unwrap_or(false);
    if admitted {
        tokio::time::timeout(Duration::from_secs(3), socket.flush()).await??;
    }
    Ok(admitted)
}
async fn send_fenced(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    call: &SharedCall,
    binding: &SharedFamilyBinding,
    frame: Frame,
    audit_start: bool,
) -> Result<bool> {
    if !s.shared_results.is_pending(&call.result) {
        return Ok(false);
    }
    send_authorized(
        s,
        socket,
        stamp,
        &call.actor,
        &call.access,
        binding,
        frame,
        Some(&call.result),
        |store| {
            if audit_start {
                audit_record(store, call, binding.lease_id, "started")?;
            }
            Ok(())
        },
    )
    .await
}
async fn recv_shared(socket: &mut WebSocket, binding: &SharedFamilyBinding) -> Result<Frame> {
    let raw = receive_text(socket).await?;
    let env = parse_shared_runtime(raw.as_bytes()).map_err(anyhow::Error::msg)?;
    ensure!(env.shared == *binding, "delegated frame identity changed");
    Ok(env.frame)
}

async fn refresh_entry(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    mut entry: SharedLease,
    for_call: bool,
) -> Result<Option<SharedLease>> {
    ensure!(
        entry.pending_renew.is_none() && entry.withdraw_sent.is_none(),
        "shared control must be drained before synchronous exchange"
    );
    if !entry.current(s, stamp) {
        close_lease(socket, &entry.binding, entry.lease, None).await?;
        return Ok(None);
    }
    let now = Instant::now();
    if now < entry.renew_due && (!for_call || entry.expires > now + Duration::from_secs(10)) {
        return Ok(Some(entry));
    }
    let seq = entry
        .renew_sequence
        .checked_add(1)
        .context("shared renewal sequence exhausted")?;
    let sent = Instant::now();
    let admitted = send_authorized(
        s,
        socket,
        stamp,
        &entry.actor,
        &entry.access,
        &entry.binding,
        Frame::Renew {
            lease: entry.lease.clone(),
            renewal_sequence: seq,
        },
        None,
        |_| Ok(()),
    )
    .await?;
    if admitted {
        match tokio::time::timeout(Duration::from_secs(3), recv_shared(socket, &entry.binding))
            .await??
        {
            Frame::Renewed {
                lease,
                renewal_sequence,
            } if lease == entry.lease && renewal_sequence == seq => {
                entry.renew_sequence = seq;
                entry.expires = sent + SHARED_LEASE;
                entry.renew_due = sent + SHARED_RENEW;
                if entry.current(s, stamp) {
                    return Ok(Some(entry));
                }
            }
            Frame::Unavailable {
                lease,
                operation: FamilyOperation::Renew,
                sequence: Some(echoed),
            } if lease == entry.lease && echoed == seq => {}
            _ => anyhow::bail!("shared renewal acknowledgement mismatch"),
        }
    }
    close_lease(socket, &entry.binding, entry.lease, None).await?;
    Ok(None)
}

pub(super) async fn execute(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    session: &mut Session,
    call: SharedCall,
    open_sequence: u64,
) -> Result<()> {
    let actor = call.actor.account;
    let id = call.id;
    if !s.shared_results.is_pending(&call.result) || !current(s, &call.actor, &call.access, stamp) {
        reject_queued(s, call);
        return Ok(());
    }
    let key = LeaseKey::from_call(&call);
    let mut entry = match session
        .open(s, socket, stamp, &call, &key, open_sequence)
        .await
    {
        Ok(Some(entry)) => entry,
        Ok(None) => {
            if call.metered {
                settle(s, actor, id, false);
            }
            s.shared_results.finish(
                s,
                &call.result,
                Completion {
                    value: fail("shared local consent or capacity unavailable"),
                    outcome: Outcome::Denied,
                    uncertain: false,
                },
            );
            return Ok(());
        }
        Err(error) => {
            reject_queued(s, call);
            return Err(error);
        }
    };
    let lease_id = entry.binding.lease_id;
    let mut consumed = false;
    let mut outcome = "denied";
    let mut retain = false;
    let sequence = entry
        .job_sequence
        .checked_add(1)
        .context("shared job sequence exhausted")?;
    let result: Result<Value> = async {
        let job = FullRuntimeJob {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            id,
            tool: call.tool.clone(),
            args: call.args.clone(),
        };
        outcome = "interrupted";
        if !send_fenced(
            s, socket, stamp, &call, &entry.binding,
            Frame::Job { lease: entry.lease.clone(), job_sequence: sequence, job },
            true,
        ).await? {
            if entry.current(s, stamp) {
                retain = true;
                outcome = "denied";
                return Ok(fail("shared call not admitted; nothing ran"));
            }
            close_lease(socket, &entry.binding, entry.lease.clone(), None).await?;
            outcome = "revoked";
            return Ok(fail("shared authorization revoked; nothing ran"));
        }
        entry.job_sequence = sequence;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
        let mut check = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = check.tick() => {
                    if !entry.current(s, stamp) || !s.shared_results.is_pending(&call.result) {
                        close_lease(socket, &entry.binding, entry.lease.clone(), Some(sequence)).await?;
                        outcome = "revoked";
                        return Ok(fail("shared authorization revoked; outcome uncertain"));
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    close_lease(socket, &entry.binding, entry.lease.clone(), Some(sequence)).await?;
                    return Ok(fail("shared invocation interrupted; outcome uncertain"));
                }
                frame = recv_shared(socket, &entry.binding) => {
                    match frame? {
                        Frame::Reply { lease: echoed, job_sequence, reply }
                            if echoed == entry.lease && job_sequence == sequence && stamp.matches_reply(id, &reply) => {
                            consumed = true;
                            retain = true;
                            outcome = if reply.result["isError"] == true { "failed" } else { "completed" };
                            return Ok(reply.result);
                        }
                        Frame::Unavailable { lease: echoed, operation: FamilyOperation::Job, sequence: Some(seq) }
                            if echoed == entry.lease && seq == sequence => {
                            close_lease(socket, &entry.binding, entry.lease.clone(), None).await?;
                            return Ok(fail("shared native invocation unavailable"));
                        }
                        _ => anyhow::bail!("unexpected delegated invocation response"),
                    }
                }
            }
        }
    }.await;
    if call.metered {
        settle(s, actor, id, consumed);
    }
    match result {
        Ok(value) if consumed && matches!(outcome, "completed" | "failed") => {
            // The audit fence precedes the independent fenced memory registry
            // publication; polling never reads ordinary owner call results.
            let audited =
                with_current_shared(s, &call.actor, &call.access, stamp, false, |store| {
                    audit_record(store, &call, lease_id, outcome)
                });
            if matches!(&audited, Ok(Some(()))) && retain {
                let delivery = Completion {
                    value,
                    outcome: if outcome == "completed" {
                        Outcome::Completed
                    } else {
                        Outcome::Failed
                    },
                    uncertain: false,
                };
                let published = s.shared_results.finish(s, &call.result, delivery);
                if published || current(s, &call.actor, &call.access, stamp) {
                    session.entries.insert(key, entry);
                } else {
                    close_lease(socket, &entry.binding, entry.lease, None).await?;
                }
            } else {
                close_lease(socket, &entry.binding, entry.lease, None).await?;
                if matches!(&audited, Ok(None)) {
                    let _ = audit_shared(s, &call, lease_id, "revoked");
                }
                s.shared_results.discard(&call.result);
            }
            Ok(())
        }
        Ok(value) => {
            let _ = audit_shared(s, &call, lease_id, outcome);
            if retain {
                session.entries.insert(key, entry);
            }
            let status = match outcome {
                "revoked" => Outcome::Revoked,
                "interrupted" => Outcome::Interrupted,
                _ => Outcome::Denied,
            };
            s.shared_results.finish(
                s,
                &call.result,
                Completion {
                    value,
                    outcome: status,
                    uncertain: matches!(status, Outcome::Interrupted | Outcome::Revoked),
                },
            );
            Ok(())
        }
        Err(error) => {
            let _ = audit_shared(s, &call, lease_id, "interrupted");
            s.shared_results.finish(
                s,
                &call.result,
                Completion {
                    value: fail("shared transport interrupted; outcome uncertain"),
                    outcome: Outcome::Interrupted,
                    uncertain: true,
                },
            );
            Err(error)
        }
    }
}

async fn close_lease(
    socket: &mut WebSocket,
    binding: &SharedFamilyBinding,
    lease: FamilyLeaseBinding,
    mut pending_job: Option<u64>,
) -> Result<()> {
    send_shared(
        socket,
        binding,
        Frame::Withdraw {
            lease: lease.clone(),
        },
    )
    .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut withdrawn = false;
    while pending_job.is_some() || !withdrawn {
        match tokio::time::timeout_at(deadline, recv_shared(socket, binding)).await?? {
            Frame::Withdrawn { lease: echoed } if echoed == lease => withdrawn = true,
            Frame::Unavailable {
                lease: echoed,
                operation: FamilyOperation::Withdraw,
                sequence: None,
            } if echoed == lease => withdrawn = true,
            Frame::Reply {
                lease: echoed,
                job_sequence,
                ..
            } if echoed == lease && pending_job == Some(job_sequence) => pending_job = None,
            Frame::Unavailable {
                lease: echoed,
                operation: FamilyOperation::Job,
                sequence: Some(seq),
            } if echoed == lease && pending_job == Some(seq) => pending_job = None,
            _ => anyhow::bail!("shared lease cleanup mismatch"),
        }
    }
    Ok(())
}
