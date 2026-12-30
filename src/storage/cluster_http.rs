//! Bounded internal OAuth HTTP messages. These contain live credentials in
//! transit only: never derive Debug, persist them, or log a parse error.
use super::transient::FlowKey;
use anyhow::{Result, ensure};
use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub(super) const MAX_HTTP_WIRE: usize = 1024 * 1024;
const MAX_BODY: usize = 16 * 1024;
const MAX_REPLY: usize = 128 * 1024;
const MAX_HEADERS: usize = 32 * 1024;
const MAX_LIFETIME: u64 = 30;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

const REQUEST_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "origin",
    "authorization",
    "content-type",
    "accept",
    "referer",
    "user-agent",
    "x-aic-csrf",
];
const RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "location",
    "set-cookie",
    "cache-control",
    "pragma",
    "referrer-policy",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "www-authenticate",
    "vary",
    "expires",
];

type WireHeaders = Vec<(String, Vec<u8>)>;

fn encode_headers(headers: &HeaderMap, allowed: &[&str]) -> Result<WireHeaders> {
    let values = headers
        .iter()
        .filter(|(name, _)| allowed.contains(&name.as_str()))
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect::<Vec<_>>();
    decode_headers(&values, allowed)?;
    Ok(values)
}

fn decode_headers(values: &WireHeaders, allowed: &[&str]) -> Result<HeaderMap> {
    ensure!(
        values.len() <= 64
            && values
                .iter()
                .try_fold(0usize, |n, (k, v)| n
                    .checked_add(k.len())?
                    .checked_add(v.len()))
                .is_some_and(|n| n <= MAX_HEADERS),
        "invalid cluster HTTP headers"
    );
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        ensure!(
            allowed.contains(&name.as_str()),
            "invalid cluster HTTP header"
        );
        let k = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP header"))?;
        let v = HeaderValue::from_bytes(value)
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP header"))?;
        headers.append(k, v);
    }
    Ok(headers)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpForward {
    version: u8,
    pub(crate) id: Uuid,
    pub(crate) from: Uuid,
    pub(crate) to: Uuid,
    pub(crate) key: FlowKey,
    deadline: u64,
    method: String,
    uri: String,
    headers: WireHeaders,
    body: Vec<u8>,
}

impl HttpForward {
    // The source must run the public host gate first. An HTTP/2 source must
    // normalize its already-validated authority to the canonical Host.
    pub(crate) fn new(
        from: Uuid,
        to: Uuid,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Self> {
        let key = crate::oauth_issuer::cluster_route_key(method, uri, headers, &body)
            .ok_or_else(|| anyhow::anyhow!("unroutable cluster HTTP request"))?;
        let request = Self {
            version: 1,
            id: Uuid::new_v4(),
            from,
            to,
            key,
            deadline: now().saturating_add(MAX_LIFETIME),
            method: method.as_str().into(),
            uri: uri.to_string(),
            headers: encode_headers(headers, REQUEST_HEADERS)?,
            body: body.to_vec(),
        };
        request.validate(to)?;
        Ok(request)
    }

    // The receiver independently recomputes the flow hash from its own
    // canonical parser, not from a trusted caller-supplied route identity.
    pub(crate) fn validate(&self, node: Uuid) -> Result<(Method, Uri, HeaderMap, Bytes)> {
        let time = now();
        ensure!(
            self.version == 1
                && self.to == node
                && !self.to.is_nil()
                && !self.from.is_nil()
                && self.from != self.to
                && !self.id.is_nil()
                && self.deadline > time
                && self.deadline <= time.saturating_add(MAX_LIFETIME)
                && self.uri.len() <= MAX_BODY
                && self.body.len() <= MAX_BODY,
            "invalid cluster HTTP request"
        );
        let method = Method::from_bytes(self.method.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP method"))?;
        let uri: Uri = self
            .uri
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid cluster HTTP URI"))?;
        ensure!(
            uri.scheme().is_none() && uri.authority().is_none(),
            "invalid cluster HTTP URI"
        );
        let headers = decode_headers(&self.headers, REQUEST_HEADERS)?;
        ensure!(
            headers.get_all("host").iter().count() == 1,
            "invalid cluster HTTP host"
        );
        let body = Bytes::copy_from_slice(&self.body);
        ensure!(
            crate::oauth_issuer::cluster_route_key(&method, &uri, &headers, &body)
                == Some(self.key),
            "invalid cluster HTTP flow"
        );
        Ok((method, uri, headers, body))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpReply {
    version: u8,
    id: Uuid,
    from: Uuid,
    to: Uuid,
    key: FlowKey,
    status: u16,
    headers: WireHeaders,
    body: Vec<u8>,
}

impl HttpReply {
    pub(crate) fn new(
        request: &HttpForward,
        status: StatusCode,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Self> {
        ensure!(body.len() <= MAX_REPLY, "invalid cluster HTTP reply size");
        Ok(Self {
            version: 1,
            id: request.id,
            from: request.to,
            to: request.from,
            key: request.key,
            status: status.as_u16(),
            headers: encode_headers(headers, RESPONSE_HEADERS)?,
            body: body.to_vec(),
        })
    }

    pub(crate) fn validate(&self, request: &HttpForward) -> Result<(StatusCode, HeaderMap, Bytes)> {
        ensure!(
            self.version == 1
                && self.id == request.id
                && self.from == request.to
                && self.to == request.from
                && self.key == request.key
                && self.body.len() <= MAX_REPLY,
            "invalid cluster HTTP reply"
        );
        let status = StatusCode::from_u16(self.status)?;
        ensure!(!status.is_informational(), "invalid cluster HTTP status");
        Ok((
            status,
            decode_headers(&self.headers, RESPONSE_HEADERS)?,
            Bytes::copy_from_slice(&self.body),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_and_response_bound_to_exact_flow() -> Result<()> {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("fixture.example"));
        h.append("cookie", HeaderValue::from_static("a=one"));
        h.append("cookie", HeaderValue::from_static("b=two"));
        h.insert("x-internal-cluster", HeaderValue::from_static("untrusted"));
        let mut request = HttpForward::new(
            a,
            b,
            &Method::GET,
            &"/authorize/resume?consent_id=abc".parse()?,
            &h,
            Bytes::new(),
        )?;
        let (_, _, received, _) = request.validate(b)?;
        assert_eq!(received.get_all("cookie").iter().count(), 2);
        assert!(!received.contains_key("x-internal-cluster"));
        assert!(request.validate(a).is_err());
        let mut response = HeaderMap::new();
        response.append("set-cookie", HeaderValue::from_static("a=one"));
        response.append("set-cookie", HeaderValue::from_static("b=two"));
        response.insert("location", HeaderValue::from_static("/"));
        let reply = HttpReply::new(&request, StatusCode::SEE_OTHER, &response, Bytes::new())?;
        let (status, received, _) = reply.validate(&request)?;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(received.get_all("set-cookie").iter().count(), 2);
        request.uri = "/authorize/resume?consent_id=other".into();
        assert!(request.validate(b).is_err());
        request.id = Uuid::new_v4();
        assert!(reply.validate(&request).is_err());
        Ok(())
    }
}
