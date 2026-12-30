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
        };
        request.validate(route.node)?;
        Ok(request)
    }

    pub(crate) fn validate(&self, destination: Uuid) -> Result<AccountId> {
        let time = now();
        ensure!(
            self.version == 1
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
        AccountId::from_db(&self.account)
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
        }
    }
    pub(super) fn into_result(self, request: &ForwardRequest) -> Result<Value> {
        ensure!(
            self.version == 1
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
