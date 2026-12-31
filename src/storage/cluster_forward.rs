//! Transient, node-addressed forwarding for MCP requests. Payloads never
//! belong in the SQL registry. The receiver must reauthenticate the exact
//! original access-token digest and route before admitting a native job.
use super::Route;
use crate::account_auth::AccountId;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

// Bound the envelope by the existing native protocol/result limits, plus
// metadata and duplicated MCP result projection. NATS is configured above
// this envelope bound; file contents still use the existing transfer path.
pub(super) const MAX_FORWARD_BYTES: usize = 3 * 1024 * 1024;
const REQUEST_LIFETIME_SECS: u64 = 12;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Source-side failure class. Transport errors and malformed replies are
/// ambiguous; only failures before the NATS request are known not sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardFailure {
    NotSent,
    Unknown,
}
impl std::fmt::Display for ForwardFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotSent => "cluster forward not sent; nothing ran",
            Self::Unknown => "cluster forwarded call outcome uncertain; do not retry automatically",
        })
    }
}
impl std::error::Error for ForwardFailure {}

/// Immutable delegated authority; the account in ForwardRequest remains
/// the actual member, never the physical owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SharedRouteProof {
    pub(crate) consent: ai_commander_protocol::shared_space::SharedDeviceConsent,
    pub(crate) member_epoch: Uuid,
}
impl SharedRouteProof {
    pub(crate) fn from_access(access: &crate::shared_spaces::MemberDeviceAccess) -> Self {
        Self {
            consent: access.consent.clone(),
            member_epoch: access.member_epoch,
        }
    }
    pub(crate) fn owner(&self) -> Result<AccountId> {
        AccountId::from_db(&self.consent.owner_account_id.to_string())
    }
    pub(crate) fn matches(&self, access: &crate::shared_spaces::MemberDeviceAccess) -> bool {
        self.consent == access.consent
            && self.member_epoch == access.member_epoch
            && self.consent.owner_account_id == access.owner.as_uuid()
    }
    fn valid(&self, actor: AccountId, device: Uuid) -> bool {
        self.consent.valid()
            && self.consent.device_id == device
            && !self.member_epoch.is_nil()
            && self.consent.owner_account_id != actor.as_uuid()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ForwardRequest {
    pub(crate) version: u8,
    pub(crate) id: Uuid,
    pub(crate) from: Uuid,
    pub(crate) route: Route,
    pub(crate) account: String,
    pub(crate) device: Uuid,
    pub(crate) client: String,
    pub(crate) family: Uuid,
    // Only a digest of the authenticated request bearer is forwarded; never
    // expose it in an error, audit, SQL, or Debug output.
    pub(crate) credential_digest: [u8; 32],
    pub(crate) deadline: u64,
    pub(crate) tool: String,
    pub(crate) args: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shared: Option<SharedRouteProof>,
}

impl ForwardRequest {
    pub(crate) fn new(
        from: Uuid,
        route: Route,
        account: AccountId,
        device: Uuid,
        grant: &crate::oauth_issuer::TransferGrant,
        credential_digest: [u8; 32],
        tool: String,
        args: Value,
    ) -> Result<Self> {
        ensure!(grant.account == account, "forwarded account mismatch");
        let request = Self {
            version: 1,
            id: Uuid::new_v4(),
            from,
            route,
            account: account.db(),
            device,
            client: grant.client_id.clone(),
            family: grant.family,
            credential_digest,
            deadline: now().saturating_add(REQUEST_LIFETIME_SECS),
            tool,
            args,
            shared: None,
        };
        request.validate(route.node)?;
        Ok(request)
    }

    pub(crate) fn shared(
        from: Uuid,
        route: Route,
        grant: &crate::oauth_issuer::TransferGrant,
        credential_digest: [u8; 32],
        proof: SharedRouteProof,
        tool: String,
        args: Value,
    ) -> Result<Self> {
        let mut request = Self::new(
            from,
            route,
            grant.account,
            proof.consent.device_id,
            grant,
            credential_digest,
            tool,
            args,
        )?;
        request.version = 2;
        request.shared = Some(proof);
        request.validate(route.node)?;
        Ok(request)
    }

    pub(crate) fn validate(&self, destination: Uuid) -> Result<AccountId> {
        let time = now();
        ensure!(
            matches!((self.version, &self.shared), (1, None) | (2, Some(_)))
                && !destination.is_nil()
                && !self.id.is_nil()
                && !self.from.is_nil()
                && self.from != destination
                && self.route.node == destination
                && !self.route.generation.is_nil()
                && self.route.fence > 0
                && !self.device.is_nil()
                && !self.family.is_nil()
                && self.credential_digest != [0; 32]
                && crate::device_binding::valid_client_id(&self.client)
                && !self.tool.is_empty()
                && self.args.is_object()
                && self.deadline > time
                && self.deadline <= time.saturating_add(REQUEST_LIFETIME_SECS),
            "invalid or expired forwarded request"
        );
        let actor = AccountId::from_db(&self.account)?;
        ensure!(
            self.shared
                .as_ref()
                .is_none_or(|proof| proof.valid(actor, self.device)),
            "invalid delegated forwarding proof"
        );
        Ok(actor)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ForwardReply {
    version: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
    route: Route,
    device: Uuid,
    result: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared: Option<SharedRouteProof>,
}
impl ForwardReply {
    pub(super) fn new(request: &ForwardRequest, result: Value) -> Self {
        Self {
            version: request.version,
            id: request.id,
            from: request.route.node,
            to: request.from,
            route: request.route,
            device: request.device,
            result,
            shared: request.shared.clone(),
        }
    }
    pub(super) fn into_result(self, request: &ForwardRequest) -> Result<Value> {
        ensure!(
            self.version == request.version
                && self.shared == request.shared
                && self.id == request.id
                && self.from == request.route.node
                && self.to == request.from
                && self.route == request.route
                && self.device == request.device,
            "forwarded reply identity mismatch"
        );
        Ok(self.result)
    }
}
