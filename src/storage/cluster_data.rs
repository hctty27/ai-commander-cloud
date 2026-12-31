//! Streaming peer data plane for existing exact transfer coordinators.
//! Unlike bounded NATS control envelopes, bytes remain a backpressured HTTP
//! body. Only registry-owned private/fixture endpoints can be dialled.
use anyhow::{Context, Result, ensure};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Request, Response, header},
};
use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::io;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) type SharedHttpGate = Arc<dyn Fn() -> bool + Send + Sync>;
pub(crate) const SHARED_CAPABILITY_HEADER: &str = "x-aic-transfer-capability";

#[derive(Debug)]
pub(crate) struct SharedHttpRevoked;
impl std::fmt::Display for SharedHttpRevoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("transfer authorization unavailable")
    }
}
impl std::error::Error for SharedHttpRevoked {}

fn require_current(gate: Option<&SharedHttpGate>) -> Result<()> {
    if gate.is_some_and(|current| !current()) {
        return Err(SharedHttpRevoked.into());
    }
    Ok(())
}

// Hyper/TLS can deliver many small frames. Give the connection pump a short
// absolute gathering window, bounded by the existing native 1 MiB chunk.
// No authorization is cached: release each batch only after a fresh exact
// fence; an idle peer is checked even without another data frame.
const AUTHORIZED_CHUNK: usize = 1024 * 1024;
const GATHER_WINDOW: Duration = Duration::from_millis(2);
const AUTHORITY_POLL: Duration = Duration::from_millis(250);
// An in-flight request and response may each retain a batch and one input
// frame, plus HTTP/TLS framing. Input frames larger than a batch are rejected.
pub(crate) const SHARED_PROXY_WORKING_BYTES: u64 = 5 * AUTHORIZED_CHUNK as u64;

pub(crate) fn gated_data<S, E>(
    stream: S,
    gate: SharedHttpGate,
    lifetime: Option<crate::storage::ClusterGuard>,
) -> impl Stream<Item = std::result::Result<Bytes, io::Error>>
where
    S: Stream<Item = std::result::Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    futures_util::stream::unfold(
        (Box::pin(stream), gate, Bytes::new(), false, false, lifetime),
        |(mut stream, gate, mut pending, mut eof, mut failed, lifetime)| async move {
            if failed {
                return None;
            }
            let mut output = BytesMut::new();
            let mut gather_until = None;
            let mut empty_frames = 0usize;
            loop {
                if !pending.is_empty() {
                    if gather_until.is_none() {
                        gather_until = Some(tokio::time::Instant::now() + GATHER_WINDOW);
                        output.reserve(AUTHORIZED_CHUNK);
                    }
                    let count = (AUTHORIZED_CHUNK - output.len()).min(pending.len());
                    output.extend_from_slice(&pending.split_to(count));
                    if output.len() == AUTHORIZED_CHUNK {
                        break;
                    }
                }
                if eof {
                    break;
                }
                let next = if output.is_empty() {
                    // No bytes to forward yet; wake even if upstream is idle.
                    match tokio::time::timeout(AUTHORITY_POLL, stream.next()).await {
                        Ok(item) => Some(item),
                        Err(_) => {
                            if !gate() {
                                failed = true;
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    let until = gather_until.expect("nonempty batch has a deadline");
                    if tokio::time::Instant::now() >= until {
                        break;
                    }
                    tokio::time::timeout_at(until, stream.next()).await.ok()
                };
                match next {
                    None => break,
                    Some(None) => {
                        eof = true;
                        break;
                    }
                    Some(Some(Ok(bytes))) => {
                        if bytes.is_empty() {
                            empty_frames += 1;
                            if empty_frames == 32 {
                                if !gate() {
                                    failed = true;
                                    break;
                                }
                                empty_frames = 0;
                                tokio::task::yield_now().await;
                            }
                        } else {
                            empty_frames = 0;
                            // The supported HTTP transports produce bounded
                            // frames. Never retain an oversized input frame.
                            if bytes.len() > AUTHORIZED_CHUNK {
                                failed = true;
                                break;
                            }
                            pending = bytes;
                        }
                    }
                    Some(Some(Err(_))) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed || !gate() {
                return Some((
                    Err(io::Error::other("transfer interrupted")),
                    (stream, gate, Bytes::new(), eof, true, lifetime),
                ));
            }
            if output.is_empty() {
                return None;
            }
            Some((
                Ok(output.freeze()),
                (stream, gate, pending, eof, false, lifetime),
            ))
        },
    )
}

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
        shared_gate: Option<SharedHttpGate>,
    ) -> Result<Response<Body>> {
        ensure!(
            transfer_path(request.method(), request.uri().path()).is_some(),
            "invalid transfer data path"
        );
        self.forward_inner(addr, request, guard, shared_gate).await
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
        self.forward_inner(addr, request, guard, None).await
    }

    async fn forward_inner(
        &self,
        addr: SocketAddr,
        request: Request<Body>,
        guard: crate::storage::ClusterGuard,
        shared_gate: Option<SharedHttpGate>,
    ) -> Result<Response<Body>> {
        require_current(shared_gate.as_ref())?;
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
        let body = match shared_gate.clone() {
            Some(gate) => Body::from_stream(gated_data(body.into_data_stream(), gate, None)),
            None => body,
        };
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
            if shared_gate.is_some() && (key == header::COOKIE || key == header::ORIGIN) {
                continue;
            }
            for v in parts.headers.get_all(&key) {
                h.append(key.clone(), v.clone());
            }
        }
        if shared_gate.is_some() {
            // Only this exact, independently authenticated delegated route may
            // forward the second capability header. Coordinator rechecks it.
            let name = header::HeaderName::from_static(SHARED_CAPABILITY_HEADER);
            for value in parts.headers.get_all(&name) {
                h.append(name.clone(), value.clone());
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
        require_current(shared_gate.as_ref())?;
        let body_guard = guard
            .continue_with(crate::storage::ClusterWork::Transfer)
            .context("cluster data stream unavailable")?;
        // Keep the ingress node alive through the upstream connection and
        // through response consumption separately, including slow clients.
        let connection = tokio::spawn(async move {
            let _guard = guard;
            let _ = connection.await;
        });
        // No retries or redirect following: the receiver may already have
        // committed an upload chunk when its reply gets lost.
        let response = if let Some(gate) = shared_gate.as_ref() {
            let future = sender.send_request(outgoing);
            tokio::pin!(future);
            loop {
                tokio::select! {
                    biased;
                    value = &mut future => break value,
                    _ = tokio::time::sleep(AUTHORITY_POLL) => {
                        if !gate() {
                            connection.abort();
                            return Err(SharedHttpRevoked.into());
                        }
                    }
                }
            }
        } else {
            sender.send_request(outgoing).await
        };
        let response = match response {
            Ok(response) => response,
            Err(_) => {
                if let Err(error) = require_current(shared_gate.as_ref()) {
                    connection.abort();
                    return Err(error);
                }
                return Err(anyhow::anyhow!("cluster data outcome uncertain"));
            }
        };
        if let Err(error) = require_current(shared_gate.as_ref()) {
            connection.abort();
            return Err(error);
        }
        let (parts, incoming) = response.into_parts();
        let body = match shared_gate {
            Some(gate) => Body::from_stream(gated_data(
                incoming.into_data_stream(),
                gate,
                Some(body_guard),
            )),
            None => Body::new(incoming.map_frame(move |frame| {
                let _ = &body_guard;
                frame
            })),
        };
        let mut response = Response::new(body);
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
    #[tokio::test]
    async fn shared_proxy_bounds_and_preserves_ready_bytes() {
        let gate: SharedHttpGate = Arc::new(|| true);
        let total = AUTHORIZED_CHUNK * 2 + 17;
        let input = Bytes::from((0..total).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let chunks = input
            .chunks(4093)
            .map(Bytes::copy_from_slice)
            .map(Ok::<_, io::Error>)
            .collect::<Vec<_>>();
        let data = gated_data(futures_util::stream::iter(chunks), gate, None);
        futures_util::pin_mut!(data);
        let mut out = Vec::new();
        while let Some(chunk) = data.next().await {
            let chunk = chunk.unwrap();
            assert!(!chunk.is_empty() && chunk.len() <= AUTHORIZED_CHUNK);
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, input);
    }

    #[tokio::test]
    async fn shared_proxy_stalled_stream_and_buffered_bytes_stop_on_revoke() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let active = Arc::new(AtomicBool::new(true));
        let gate: SharedHttpGate = {
            let active = active.clone();
            Arc::new(move || active.load(Ordering::Acquire))
        };
        let data = gated_data(
            futures_util::stream::iter([
                Ok::<_, io::Error>(Bytes::from(vec![7; AUTHORIZED_CHUNK / 2])),
                Ok::<_, io::Error>(Bytes::from(vec![7; AUTHORIZED_CHUNK])),
            ]),
            gate.clone(),
            None,
        );
        futures_util::pin_mut!(data);
        assert_eq!(data.next().await.unwrap().unwrap().len(), AUTHORIZED_CHUNK);
        active.store(false, Ordering::Release);
        assert!(data.next().await.unwrap().is_err());
        assert!(data.next().await.is_none());

        active.store(true, Ordering::Release);
        let stalled = gated_data(
            futures_util::stream::pending::<std::result::Result<Bytes, io::Error>>(),
            gate,
            None,
        );
        futures_util::pin_mut!(stalled);
        let revoke = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            active.store(false, Ordering::Release);
        };
        let (result, _) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(2), stalled.next()),
            revoke
        );
        assert!(result.unwrap().unwrap().is_err());
        assert!(stalled.next().await.is_none());
    }

    #[tokio::test]
    async fn shared_proxy_gathers_yielding_frames_without_waiting_for_slow_input() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let checks = Arc::new(AtomicUsize::new(0));
        let gate: SharedHttpGate = {
            let checks = checks.clone();
            Arc::new(move || {
                checks.fetch_add(1, Ordering::Relaxed);
                true
            })
        };
        let input = futures_util::stream::iter(0..64).then(|_| async {
            // A connection pump yields between frames, rather than exposing
            // all 64 in a single synchronous poll.
            tokio::task::yield_now().await;
            Ok::<_, io::Error>(Bytes::from_static(&[7; 4096]))
        });
        let data = gated_data(input, gate.clone(), None);
        futures_util::pin_mut!(data);
        let mut count = 0;
        while let Some(part) = data.next().await {
            count += part.unwrap().len();
        }
        assert_eq!(count, 64 * 4096);
        assert!(checks.load(Ordering::Relaxed) < 64, "no microbatching");

        let later = Arc::new(AtomicBool::new(false));
        let input =
            futures_util::stream::once(async { Ok::<_, io::Error>(Bytes::from_static(b"a")) })
                .chain(futures_util::stream::once({
                    let later = later.clone();
                    async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        later.store(true, Ordering::Release);
                        Ok::<_, io::Error>(Bytes::from_static(b"b"))
                    }
                }));
        let data = gated_data(input, gate, None);
        futures_util::pin_mut!(data);
        assert_eq!(data.next().await.unwrap().unwrap(), b"a"[..]);
        assert!(
            !later.load(Ordering::Acquire),
            "waited past gather deadline"
        );
        assert_eq!(data.next().await.unwrap().unwrap(), b"b"[..]);
        assert!(data.next().await.is_none());
    }

    #[tokio::test]
    async fn shared_proxy_revocation_during_gather_discards_unreleased_batch() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let active = Arc::new(AtomicBool::new(true));
        let gate: SharedHttpGate = {
            let active = active.clone();
            Arc::new(move || active.load(Ordering::Acquire))
        };
        let input = futures_util::stream::once(async {
            Ok::<_, io::Error>(Bytes::from_static(b"never released"))
        })
        .chain(futures_util::stream::once({
            let active = active.clone();
            async move {
                active.store(false, Ordering::Release);
                futures_util::future::pending::<std::result::Result<Bytes, io::Error>>().await
            }
        }));
        let data = gated_data(input, gate, None);
        futures_util::pin_mut!(data);
        let result = tokio::time::timeout(Duration::from_millis(100), data.next()).await;
        assert!(!active.load(Ordering::Acquire));
        assert!(result.unwrap().unwrap().is_err());
        assert!(data.next().await.is_none());

        let oversized = gated_data(
            futures_util::stream::once(async {
                Ok::<_, io::Error>(Bytes::from(vec![0; AUTHORIZED_CHUNK + 1]))
            }),
            Arc::new(|| true),
            None,
        );
        futures_util::pin_mut!(oversized);
        assert!(oversized.next().await.unwrap().is_err());
        assert!(oversized.next().await.is_none());
    }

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

impl PeerData {
    pub(super) async fn send_retained_result(
        &self,
        addr: SocketAddr,
        id: Uuid,
        attempt: Uuid,
        token: &str,
        bytes: Vec<u8>,
    ) -> Result<[u8; 32]> {
        ensure!(
            private_endpoint(addr, self.fixture)
                && !id.is_nil()
                && !attempt.is_nil()
                && !bytes.is_empty()
                && bytes.len() <= crate::call_results::MAX_RESULT_BYTES
                && token.len() <= 128,
            "invalid result handoff"
        );
        let len = bytes.len();
        let data = Bytes::from(bytes);
        let body = Body::from_stream(futures_util::stream::unfold(data, |mut data| async move {
            if data.is_empty() {
                None
            } else {
                let chunk = data.split_to(data.len().min(128 * 1024));
                Some((Ok::<_, io::Error>(chunk), data))
            }
        }));
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("/internal/retained-result/{id}/{attempt}"))
            .header(header::HOST, self.host.clone())
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_LENGTH, len.to_string())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONNECTION, "close")
            .body(body)?;
        let tcp =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await??;
        let tls = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await??;
        let (mut sender, connection) =
            tokio::time::timeout(CONNECT_TIMEOUT, http1::handshake(TokioIo::new(tls))).await??;
        let conn = tokio::spawn(connection);
        // Don't detach a sensitive-data HTTP task after timeout/cancellation.
        struct Abort(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);
        impl Drop for Abort {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _conn = Abort(conn);
        let response =
            tokio::time::timeout(CONNECT_TIMEOUT, sender.send_request(request)).await??;
        ensure!(
            response.status() == axum::http::StatusCode::OK,
            "retained result peer refused"
        );
        let body = tokio::time::timeout(
            CONNECT_TIMEOUT,
            axum::body::to_bytes(Body::new(response.into_body()), 32),
        )
        .await??;
        body.as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid retained result ACK"))
    }
}
