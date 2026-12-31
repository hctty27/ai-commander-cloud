//! Private, typed owner web update messages. Unlike generic HTTP forwarding,
//! the receiver can execute only this exact device/offer operation. Original
//! browser credentials exist only in the bounded TLS NATS envelope; never
//! derive Debug or emit their parse errors.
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
pub(crate) struct WebUpdateRequest {
    protocol: u8,
    pub(crate) id: Uuid,
    pub(crate) from: Uuid,
    pub(crate) route: Route,
    pub(crate) account: String,
    pub(crate) device: Uuid,
    pub(crate) offer: Uuid,
    pub(crate) background: bool,
    deadline: u64,
    headers: Vec<(String, Vec<u8>)>,
}
impl WebUpdateRequest {
    pub(crate) fn new(
        from: Uuid,
        route: Route,
        account: AccountId,
        device: Uuid,
        offer: Uuid,
        background: bool,
        h: &HeaderMap,
    ) -> Result<Self> {
        let headers = h
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"))
            .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
            .collect();
        let out = Self {
            protocol: 1,
            id: Uuid::new_v4(),
            from,
            route,
            account: account.db(),
            device,
            offer,
            background,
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
                && !self.id.is_nil()
                && !self.from.is_nil()
                && self.from != node
                && self.route.node == node
                && !node.is_nil()
                && !self.route.generation.is_nil()
                && self.route.fence > 0
                && !self.device.is_nil()
                && !self.offer.is_nil()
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
            "invalid web update message"
        );
        let mut h = HeaderMap::new();
        for (k, v) in &self.headers {
            ensure!(
                matches!(k.as_str(), "cookie" | "origin" | "x-aic-csrf"),
                "invalid web update headers"
            );
            h.append(
                HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid web update headers"))?,
                HeaderValue::from_bytes(v)
                    .map_err(|_| anyhow::anyhow!("invalid web update headers"))?,
            );
        }
        ensure!(
            h.get_all(header::ORIGIN).iter().count() == 1
                && h.get_all("x-aic-csrf").iter().count() == 1
                && h.get_all(header::COOKIE).iter().count() > 0,
            "invalid web update headers"
        );
        Ok((AccountId::from_db(&self.account)?, h))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Outcome {
    Requested { version: String, accepted: bool },
    Unauthorized,
    Unavailable,
    Stale,
    Busy,
    Declined,
    Unknown,
}
impl Outcome {
    fn valid(&self) -> bool {
        match self {
            Self::Requested { version, .. } => {
                ai_commander_protocol::official_update::StableVersion::parse(version)
                    .is_ok_and(|v| v.canonical() == *version)
            }
            _ => true,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebUpdateReply {
    protocol: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
    route: Route,
    device: Uuid,
    offer: Uuid,
    pub(crate) outcome: Outcome,
}
impl WebUpdateReply {
    pub(crate) fn new(request: &WebUpdateRequest, outcome: Outcome) -> Self {
        Self {
            protocol: 1,
            id: request.id,
            from: request.route.node,
            to: request.from,
            route: request.route,
            device: request.device,
            offer: request.offer,
            outcome,
        }
    }
    pub(crate) fn validate(&self, request: &WebUpdateRequest) -> Result<()> {
        ensure!(
            self.protocol == 1
                && self.id == request.id
                && self.from == request.route.node
                && self.to == request.from
                && self.route == request.route
                && self.device == request.device
                && self.offer == request.offer
                && self.outcome.valid(),
            "invalid web update reply"
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_peer_route_and_headers() {
        let from = Uuid::new_v4();
        let to = Uuid::new_v4();
        let route = Route {
            node: to,
            generation: Uuid::new_v4(),
            fence: 9,
        };
        let account = AccountId::new();
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("synthetic=fixture"),
        );
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://fixture.invalid"),
        );
        h.insert("x-aic-csrf", HeaderValue::from_static("fixture-csrf"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer not-forwarded"),
        );
        let r = WebUpdateRequest::new(
            from,
            route,
            account,
            Uuid::new_v4(),
            Uuid::new_v4(),
            true,
            &h,
        )
        .unwrap();
        let encoded = serde_json::to_vec(&r).unwrap();
        assert!(serde_json::from_slice::<super::super::forward::ForwardRequest>(&encoded).is_err());
        let (owner, headers) = r.validate(to).unwrap();
        assert_eq!(owner, account);
        assert!(!headers.contains_key(header::AUTHORIZATION));
        assert!(r.validate(from).is_err());
        let mut reply = WebUpdateReply::new(
            &r,
            Outcome::Requested {
                version: "v0.5.2".into(),
                accepted: true,
            },
        );
        assert!(reply.validate(&r).is_ok());
        reply.offer = Uuid::new_v4();
        assert!(reply.validate(&r).is_err());
    }
}
