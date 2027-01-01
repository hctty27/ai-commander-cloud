//! Typed owner disconnect on authenticated node-addressed NATS control.
//! Strict envelope separate from MCP calls and web update; no Agent changes.
use super::Route;
use crate::account_auth::AccountId;
use anyhow::{Result, ensure};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub(crate) const MAX_WIRE: usize = 64 * 1024;
const MAX_HEADERS: usize = 12 * 1024;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisconnectRequest {
    protocol: u8,
    action: String,
    pub(crate) id: Uuid,
    pub(crate) from: Uuid,
    pub(crate) route: Route,
    account: String,
    pub(crate) device: Uuid,
    deadline: u64,
    headers: Vec<(String, Vec<u8>)>,
}
impl DisconnectRequest {
    pub(crate) fn new(
        from: Uuid,
        route: Route,
        account: AccountId,
        device: Uuid,
        h: &HeaderMap,
    ) -> Result<Self> {
        let headers = h
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"))
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        let out = Self {
            protocol: 1,
            action: "disconnect".into(),
            id: Uuid::new_v4(),
            from,
            route,
            account: account.db(),
            device,
            deadline: now() + 15,
            headers,
        };
        out.validate(route.node)?;
        Ok(out)
    }
    pub(crate) fn validate(&self, node: Uuid) -> Result<(AccountId, HeaderMap)> {
        let t = now();
        ensure!(
            self.protocol == 1
                && self.action == "disconnect"
                && !self.id.is_nil()
                && !self.from.is_nil()
                && self.from != node
                && self.route.node == node
                && !node.is_nil()
                && !self.route.generation.is_nil()
                && self.route.fence > 0
                && !self.device.is_nil()
                && self.deadline > t
                && self.deadline <= t + 15
                && self.headers.len() <= 16
                && self
                    .headers
                    .iter()
                    .try_fold(0usize, |sum, (k, v)| sum
                        .checked_add(k.len())?
                        .checked_add(v.len()))
                    .is_some_and(|n| n <= MAX_HEADERS),
            "invalid disconnect envelope"
        );
        let mut headers = HeaderMap::new();
        for (k, v) in &self.headers {
            ensure!(
                matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"),
                "invalid disconnect headers"
            );
            headers.append(
                HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid disconnect headers"))?,
                HeaderValue::from_bytes(v)
                    .map_err(|_| anyhow::anyhow!("invalid disconnect headers"))?,
            );
        }
        ensure!(
            headers.get_all(header::ORIGIN).iter().count() == 1
                && headers.get_all("x-aic-csrf").iter().count() == 1
                && headers.get_all(header::COOKIE).iter().count() > 0,
            "invalid disconnect headers"
        );
        Ok((AccountId::from_db(&self.account)?, headers))
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DisconnectOutcome {
    Disconnected,
    Unauthorized,
    Unavailable,
    Stale,
    Busy,
    Unknown,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DisconnectReply {
    protocol: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
    route: Route,
    device: Uuid,
    pub(crate) outcome: DisconnectOutcome,
}
impl DisconnectReply {
    pub(crate) fn new(r: &DisconnectRequest, outcome: DisconnectOutcome) -> Self {
        Self {
            protocol: 1,
            id: r.id,
            from: r.route.node,
            to: r.from,
            route: r.route,
            device: r.device,
            outcome,
        }
    }
    pub(crate) fn validate(&self, r: &DisconnectRequest) -> Result<()> {
        ensure!(
            self.protocol == 1
                && self.id == r.id
                && self.from == r.route.node
                && self.to == r.from
                && self.route == r.route
                && self.device == r.device,
            "invalid disconnect reply"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disconnect_envelope_is_exact_and_never_carries_other_authority() {
        let source = Uuid::new_v4();
        let target = Uuid::new_v4();
        let route = Route {
            node: target,
            generation: Uuid::new_v4(),
            fence: 3,
        };
        let account = AccountId::from_db(&Uuid::new_v4().to_string()).unwrap();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("session=test"));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://localhost"),
        );
        h.insert("x-aic-csrf", HeaderValue::from_static("test"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer must-not-forward"),
        );
        let mut r = DisconnectRequest::new(source, route, account, Uuid::new_v4(), &h).unwrap();
        let (_, forwarded) = r.validate(target).unwrap();
        assert!(forwarded.get(header::AUTHORIZATION).is_none());
        assert!(r.validate(source).is_err());
        let reply = DisconnectReply::new(&r, DisconnectOutcome::Disconnected);
        assert!(reply.validate(&r).is_ok());
        r.route.fence += 1;
        assert!(reply.validate(&r).is_err());
        r.headers
            .push(("origin".into(), b"https://another.example".to_vec()));
        assert!(r.validate(target).is_err());
    }
    #[test]
    fn browser_shared_probe_requires_distinct_membership_and_exact_receipt() {
        let source = Uuid::new_v4();
        let node = Uuid::new_v4();
        let route = Route {
            node,
            generation: Uuid::new_v4(),
            fence: 4,
        };
        let mut r = SharedProbeRequest {
            protocol: 1,
            action: "shared_connection_probe".into(),
            id: Uuid::new_v4(),
            from: source,
            route,
            actor: AccountId::new().db(),
            owner: AccountId::new().db(),
            device: Uuid::new_v4(),
            space: Uuid::new_v4(),
            member_epoch: Uuid::new_v4(),
            share_epoch: Uuid::new_v4(),
            receipt: Uuid::new_v4(),
            deadline: now() + 10,
            headers: vec![("cookie".into(), b"session=test".to_vec())],
        };
        assert!(r.validate(node).is_ok());
        let reply = SharedProbeReply::new(&r, true);
        assert!(reply.validate(&r).is_ok());
        r.receipt = Uuid::new_v4();
        assert!(reply.validate(&r).is_err());
        r.actor = r.owner.clone();
        assert!(r.validate(node).is_err());
    }
}

// Read-only browser member presence uses a different exact typed envelope.
// Durable approval alone is never proof of a live native share receipt.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SharedProbeRequest {
    protocol: u8,
    action: String,
    pub(crate) id: Uuid,
    pub(crate) from: Uuid,
    pub(crate) route: Route,
    pub(crate) actor: String,
    pub(crate) owner: String,
    pub(crate) device: Uuid,
    pub(crate) space: Uuid,
    pub(crate) member_epoch: Uuid,
    pub(crate) share_epoch: Uuid,
    pub(crate) receipt: Uuid,
    deadline: u64,
    headers: Vec<(String, Vec<u8>)>,
}
impl SharedProbeRequest {
    pub(crate) fn new(
        from: Uuid,
        route: Route,
        actor: AccountId,
        row: &crate::shared_spaces::MemberDeviceAccess,
        h: &HeaderMap,
    ) -> Result<Self> {
        let headers = h
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"))
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        let out = Self {
            protocol: 1,
            action: "shared_connection_probe".into(),
            id: Uuid::new_v4(),
            from,
            route,
            actor: actor.db(),
            owner: row.owner.db(),
            device: row.consent.device_id,
            space: row.space.id,
            member_epoch: row.member_epoch,
            share_epoch: row.consent.share_epoch,
            receipt: row.consent.local_consent_id,
            deadline: now() + 10,
            headers,
        };
        out.validate(route.node)?;
        Ok(out)
    }
    pub(crate) fn validate(&self, node: Uuid) -> Result<(AccountId, AccountId, HeaderMap)> {
        let t = now();
        ensure!(
            self.protocol == 1
                && self.action == "shared_connection_probe"
                && !self.id.is_nil()
                && !self.from.is_nil()
                && self.from != node
                && self.route.node == node
                && !node.is_nil()
                && !self.route.generation.is_nil()
                && self.route.fence > 0
                && [
                    self.device,
                    self.space,
                    self.member_epoch,
                    self.share_epoch,
                    self.receipt
                ]
                .into_iter()
                .all(|id| !id.is_nil())
                && self.deadline > t
                && self.deadline <= t + 10
                && self.headers.len() <= 16
                && self
                    .headers
                    .iter()
                    .try_fold(0usize, |sum, (k, v)| sum
                        .checked_add(k.len())?
                        .checked_add(v.len()))
                    .is_some_and(|n| n <= MAX_HEADERS),
            "invalid shared presence envelope"
        );
        let mut h = HeaderMap::new();
        for (k, v) in &self.headers {
            ensure!(
                matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"),
                "invalid shared presence headers"
            );
            h.append(
                HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid shared presence headers"))?,
                HeaderValue::from_bytes(v)
                    .map_err(|_| anyhow::anyhow!("invalid shared presence headers"))?,
            );
        }
        ensure!(
            h.get_all(header::COOKIE).iter().count() > 0
                && h.get_all(header::ORIGIN).iter().count() <= 1
                && h.get_all("x-aic-csrf").iter().count() <= 1,
            "invalid shared presence headers"
        );
        let actor = AccountId::from_db(&self.actor)?;
        let owner = AccountId::from_db(&self.owner)?;
        ensure!(actor != owner, "invalid shared actor");
        Ok((actor, owner, h))
    }
    pub(crate) fn matches_access(&self, row: &crate::shared_spaces::MemberDeviceAccess) -> bool {
        row.owner.db() == self.owner
            && row.space.id == self.space
            && row.member_epoch == self.member_epoch
            && row.consent.device_id == self.device
            && row.consent.share_epoch == self.share_epoch
            && row.consent.local_consent_id == self.receipt
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SharedProbeReply {
    protocol: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
    route: Route,
    device: Uuid,
    receipt: Uuid,
    pub(crate) confirmed: bool,
}
impl SharedProbeReply {
    pub(crate) fn new(r: &SharedProbeRequest, confirmed: bool) -> Self {
        Self {
            protocol: 1,
            id: r.id,
            from: r.route.node,
            to: r.from,
            route: r.route,
            device: r.device,
            receipt: r.receipt,
            confirmed,
        }
    }
    pub(crate) fn validate(&self, r: &SharedProbeRequest) -> Result<()> {
        ensure!(
            self.protocol == 1
                && self.id == r.id
                && self.from == r.route.node
                && self.to == r.from
                && self.route == r.route
                && self.device == r.device
                && self.receipt == r.receipt,
            "invalid shared presence reply"
        );
        Ok(())
    }
}
