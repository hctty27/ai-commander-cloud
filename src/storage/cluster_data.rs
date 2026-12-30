//! Streaming peer data plane for existing exact transfer coordinators.
//! Unlike bounded NATS control envelopes, bytes remain a backpressured HTTP
//! body. Only registry-owned private/fixture endpoints can be dialled.
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Request, Response, header},
};
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn private_endpoint(addr: SocketAddr, fixture: bool) -> bool {
    addr.port() != 0
        && match addr.ip() {
            std::net::IpAddr::V4(v4) => v4.is_private() || (fixture && v4.is_loopback()),
            _ => false,
        }
}

pub(crate) fn transfer_path(method: &Method, path: &str) -> Option<Uuid> {
    let raw = if method == Method::POST {
        path.strip_prefix("/file-transfer/upload/")?
    } else if method == Method::GET {
        path.strip_prefix("/file-transfer/download/")?
    } else {
        return None;
    };
    let id = Uuid::parse_str(raw).ok()?;
    (!id.is_nil() && raw == id.to_string()).then_some(id)
}

// This private capability path is never selected by public transfer routing.
fn copy_path(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    let Some((raw, operation)) = path
        .strip_prefix("/file-transfer/internal-copy/")
        .and_then(|p| p.split_once('/'))
    else {
        return false;
    };
    matches!(operation, "data" | "finish" | "abort")
        && Uuid::parse_str(raw).is_ok_and(|id| !id.is_nil() && raw == id.to_string())
}

pub(super) struct PeerData {
    tls: TlsConnector,
    server_name: ServerName<'static>,
    host: HeaderValue,
    fixture: bool,
}
impl PeerData {
    pub(super) fn new(issuer: &str, ca: &Path, fixture: bool) -> Result<Self> {
        let url = url::Url::parse(issuer)?;
        ensure!(url.scheme() == "https", "cluster data requires HTTPS");
        let (_, host) = issuer.split_once("://").context("invalid cluster issuer")?;
        let host = HeaderValue::from_str(host).context("invalid cluster issuer")?;
        let name = ServerName::try_from(
            url.host_str()
                .context("missing cluster issuer host")?
                .to_owned(),
        )?;
        let file = std::fs::File::open(ca).context("cluster data CA unavailable")?;
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(file)) {
            roots.add(cert?)?;
        }
        ensure!(!roots.is_empty(), "cluster data CA unavailable");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
            server_name: name,
            host,
            fixture,
        })
    }

    // Startup readiness probe: same exact registered private endpoint and
    // canonical TLS hostname as the streaming data path, no user credentials.
    pub(super) async fn probe_ready(&self, addr: SocketAddr) -> Result<()> {
        ensure!(
            private_endpoint(addr, self.fixture),
            "invalid cluster data endpoint"
        );
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await?
            .map_err(|_| anyhow::anyhow!("cluster peer TLS readiness connect failed"))?;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("cluster peer TLS readiness verification failed"))?;
        let (mut sender, connection) =
            tokio::time::timeout(CONNECT_TIMEOUT, http1::handshake(TokioIo::new(tls)))
                .await?
                .map_err(|_| anyhow::anyhow!("cluster peer TLS readiness handshake failed"))?;
        let connection = tokio::spawn(connection);
        let request = Request::builder()
            .method(Method::GET)
            .uri("/health/ready")
            .header(header::HOST, self.host.clone())
            .header(header::CONNECTION, "close")
            .body(Body::empty())?;
        let reply = tokio::time::timeout(CONNECT_TIMEOUT, sender.send_request(request)).await;
        connection.abort();
        let reply =
            reply?.map_err(|_| anyhow::anyhow!("cluster peer TLS readiness response failed"))?;
        ensure!(
            reply.status() == axum::http::StatusCode::OK,
            "cluster peer is not ready over HTTPS"
        );
        Ok(())
    }

    pub(super) async fn forward(
        &self,
        addr: SocketAddr,
        request: Request<Body>,
        guard: crate::storage::ClusterGuard,
    ) -> Result<Response<Body>> {
        ensure!(
            transfer_path(request.method(), request.uri().path()).is_some(),
            "invalid transfer data path"
        );
        self.forward_inner(addr, request, guard).await
    }

    pub(super) async fn forward_copy(
        &self,
        addr: SocketAddr,
        request: Request<Body>,
        guard: crate::storage::ClusterGuard,
    ) -> Result<Response<Body>> {
        ensure!(
            copy_path(request.method(), request.uri().path()),
            "invalid copy data path"
        );
        self.forward_inner(addr, request, guard).await
    }

    async fn forward_inner(
        &self,
        addr: SocketAddr,
        request: Request<Body>,
        guard: crate::storage::ClusterGuard,
    ) -> Result<Response<Body>> {
        ensure!(
            private_endpoint(addr, self.fixture),
            "invalid cluster data endpoint"
        );
        ensure!(
            request.uri().query().is_none(),
            "invalid cluster data query"
        );
        ensure!(
            request.headers().get_all(header::HOST).iter().count() <= 1,
            "invalid cluster data host"
        );
        let (parts, body) = request.into_parts();
        let mut outgoing = Request::builder()
            .method(parts.method)
            .uri(parts.uri.path())
            .body(body)?;
        // The public canonical host gate ran before selecting the route.
        // Preserve original capability, cookie and byte range without trusting
        // forwarded network metadata, hop headers, or caller-supplied authority.
        let h = outgoing.headers_mut();
        for key in [
            header::AUTHORIZATION,
            header::COOKIE,
            header::ORIGIN,
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_RANGE,
            header::RANGE,
            header::ACCEPT,
        ] {
            for v in parts.headers.get_all(&key) {
                h.append(key.clone(), v.clone());
            }
        }
        h.insert(header::HOST, self.host.clone());
        h.insert(header::CONNECTION, HeaderValue::from_static("close"));
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await?
            .map_err(|_| anyhow::anyhow!("cluster data connect unavailable"))?;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await?
        .map_err(|_| anyhow::anyhow!("cluster data TLS verification failed"))?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| anyhow::anyhow!("cluster data handshake failed"))?;
        let body_guard = guard
            .continue_with(crate::storage::ClusterWork::Transfer)
            .context("cluster data stream unavailable")?;
        // Keep the ingress node alive through the upstream connection and
        // through response consumption separately, including slow clients.
        tokio::spawn(async move {
            let _guard = guard;
            let _ = connection.await;
        });
        // No retries or redirect following: the receiver may already have
        // committed an upload chunk when its reply gets lost.
        let response = sender
            .send_request(outgoing)
            .await
            .map_err(|_| anyhow::anyhow!("cluster data outcome uncertain"))?;
        let (parts, incoming) = response.into_parts();
        let body = incoming.map_frame(move |frame| {
            let _ = &body_guard;
            frame
        });
        let mut response = Response::new(Body::new(body));
        *response.status_mut() = parts.status;
        let headers: &mut HeaderMap = response.headers_mut();
        for key in [
            header::CONTENT_TYPE,
            header::CONTENT_LENGTH,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::CONTENT_DISPOSITION,
            header::CACHE_CONTROL,
            header::X_CONTENT_TYPE_OPTIONS,
            header::REFERRER_POLICY,
            header::CONTENT_SECURITY_POLICY,
        ] {
            for value in parts.headers.get_all(&key) {
                headers.append(key.clone(), value.clone());
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_endpoint_loopback_is_fixture_only_in_every_profile() {
        for (address, production, fixture) in [
            ("127.0.0.1:8765", false, true),
            ("172.19.0.2:8765", true, true),
            ("8.8.8.8:8765", false, false),
            ("0.0.0.0:8765", false, false),
            ("10.0.0.1:0", false, false),
            ("[::1]:8765", false, false),
        ] {
            let addr = address.parse().unwrap();
            assert_eq!(private_endpoint(addr, false), production);
            assert_eq!(private_endpoint(addr, true), fixture);
        }
    }
}
