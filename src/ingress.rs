//! Per-connection planned retirement for clustered public/private HTTPS.
//! TCP proxy drain selects new connections only. Hyper's graceful transition
//! stops HTTP/1 keep-alive and sends HTTP/2 GOAWAY without dropping an accepted
//! request body/response. The listener remains available to peer TLS until seal.
use anyhow::Result;
use axum::{Router, body::Body, extract::ConnectInfo};
use hyper::{Request, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    task::JoinSet,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Ready,
    Draining,
    Sealed,
}

pub(crate) struct IngressDrain {
    mode: watch::Sender<Mode>,
    active: AtomicUsize,
    listener_closed: std::sync::atomic::AtomicBool,
}
impl IngressDrain {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            mode: watch::channel(Mode::Ready).0,
            active: AtomicUsize::new(0),
            listener_closed: false.into(),
        })
    }
    pub(crate) fn begin(&self) {
        self.mode.send_if_modified(|m| {
            if *m == Mode::Ready {
                *m = Mode::Draining;
                true
            } else {
                false
            }
        });
    }
    pub(crate) fn cancel(&self) {
        self.mode.send_if_modified(|m| {
            if *m == Mode::Draining {
                *m = Mode::Ready;
                true
            } else {
                false
            }
        });
    }
    pub(crate) fn seal(&self) {
        self.mode.send_replace(Mode::Sealed);
    }
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
    pub(crate) fn quiescent(&self) -> bool {
        self.listener_closed.load(Ordering::Acquire) && self.active() == 0
    }
    pub(crate) fn retiring(&self) -> bool {
        *self.mode.borrow() != Mode::Ready
    }
}
struct Active(Arc<IngressDrain>);
impl Active {
    fn new(drain: Arc<IngressDrain>) -> Self {
        drain.active.fetch_add(1, Ordering::AcqRel);
        Self(drain)
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

// Connections that were already established when drain began retire at once.
// Connections accepted while draining get one admission opportunity: this is
// required by private TLS result/transfer peers and health checks. No unrelated
// business work is admitted by the transport; the existing runtime gates decide.
async fn retirement(mut mode: watch::Receiver<Mode>, initially: Mode, first: Arc<Notify>) {
    let mut first_seen = false;
    let mut established_ready = initially == Mode::Ready;
    loop {
        let current = *mode.borrow_and_update();
        if current == Mode::Sealed
            || (current == Mode::Draining && (established_ready || first_seen))
        {
            return;
        }
        if current == Mode::Ready {
            established_ready = true;
        }
        tokio::select! {
            changed = mode.changed() => { if changed.is_err() { return; } }
            _ = first.notified(), if !first_seen => { first_seen = true; }
        }
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    router: Router,
    acceptor: TlsAcceptor,
    drain: Arc<IngressDrain>,
) -> Result<()> {
    let mut mode = drain.mode.subscribe();
    let mut tasks = JoinSet::new();
    let mut shutdown = Box::pin(shutdown_signal());
    let mut process_stopping = false;
    loop {
        if *mode.borrow_and_update() == Mode::Sealed {
            break;
        }
        tokio::select! {
            biased;
            _ = &mut shutdown => { process_stopping = true; drain.seal(); break; }
            changed = mode.changed() => { if changed.is_err() { break; } }
            result = tasks.join_next(), if !tasks.is_empty() => { if let Some(Err(e)) = result { eprintln!("HTTPS ingress task ended unexpectedly: {}", e); } }
            accepted = listener.accept() => {
                let (socket, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) => {
                        // A transient accept error is not permission to abort
                        // already admitted connection tasks.
                        eprintln!("HTTPS ingress accept unavailable: {}", error);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let mode = drain.mode.subscribe();
                let initial = *mode.borrow();
                // The listener-close flag is set only after the accept loop
                // has exited; therefore no active increment can race quiescence.
                if initial == Mode::Sealed { drop(socket); continue; }
                let active = Active::new(drain.clone());
                let acceptor = acceptor.clone();
                let router = router.clone();
                tasks.spawn(async move {
                    let _active = active;
                    // Bound a TLS handshake only. Never impose a transport
                    // timeout on an already accepted request or stream.
                    let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(socket)).await else { return; };
                    http_connection(stream, router, peer, mode, initial).await;
                    // An upgraded WebSocket is owned by the relay's existing
                    // Connection/Session/Transfer guards, not this HTTP task.
                });
            }
        }
    }
    drop(listener);
    drain.listener_closed.store(true, Ordering::Release);
    // Sealing is not process termination. Keep the local operator socket and
    // cluster peer workers alive until the operator explicitly stops the node.
    while let Some(res) = tasks.join_next().await {
        if let Err(e) = res {
            eprintln!("HTTPS ingress task ended unexpectedly: {}", e);
        }
    }
    if !process_stopping {
        shutdown.await;
    }
    Ok(())
}
async fn http_connection<I>(
    stream: I,
    router: Router,
    peer: SocketAddr,
    mode: watch::Receiver<Mode>,
    initial: Mode,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let first = Arc::new(Notify::new());
    let request_first = first.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let router = router.clone();
        let first = request_first.clone();
        async move {
            let mut req = req.map(Body::new);
            req.extensions_mut().insert(ConnectInfo::<SocketAddr>(peer));
            // Register the accepted request before requesting
            // GOAWAY; Hyper retains the service future/body.
            first.notify_one();
            let reply = router
                .oneshot(req)
                .await
                .expect("Router error is Infallible");
            Ok::<_, Infallible>(reply)
        }
    });
    let builder = Builder::new(TokioExecutor::new());
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let retire = retirement(mode, initial, first);
    tokio::pin!(retire);
    tokio::select! {
        _ = &mut connection => {}
        _ = &mut retire => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    // Actual HTTP/1 and HTTP/2 protocol connection engines, no timers standing
    // in for the request handler. A completed, accepted POST remains delivered
    // even while the connection is retiring. No POST is replayed by the test.
    async fn protocol_connection(h2: bool, initial: Mode, streaming: bool) {
        use axum::{response::IntoResponse, routing::post};
        use http_body_util::BodyExt;
        let d = IngressDrain::new();
        if initial == Mode::Draining {
            d.begin();
        }
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let router = Router::new().route(
            "/work",
            post({
                let started = started.clone();
                let release = release.clone();
                let calls = calls.clone();
                move || {
                    let started = started.clone();
                    let release = release.clone();
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::AcqRel);
                        if streaming {
                            axum::response::Response::new(Body::from_stream(
                                futures_util::stream::once(async move {
                                    started.notify_one();
                                    release.notified().await;
                                    Ok::<_, Infallible>(bytes::Bytes::from_static(
                                        b"accepted response",
                                    ))
                                }),
                            ))
                        } else {
                            started.notify_one();
                            release.notified().await;
                            "accepted response".into_response()
                        }
                    }
                }
            }),
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let node = tokio::spawn(http_connection(
            server,
            router,
            "127.0.0.1:1".parse().unwrap(),
            d.mode.subscribe(),
            initial,
        ));
        let request = Request::builder()
            .method("POST")
            .uri(if h2 { "http://localhost/work" } else { "/work" })
            .header("host", "localhost")
            .body(Body::from("one marker"))
            .unwrap();
        let response = if h2 {
            let (mut tx, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::spawn(async move { tx.send_request(request).await.unwrap() })
        } else {
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::spawn(async move { tx.send_request(request).await.unwrap() })
        };
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        d.begin();
        release.notify_one();
        let response = tokio::time::timeout(Duration::from_secs(2), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "accepted response"
        );
        tokio::time::timeout(Duration::from_secs(3), node)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }
    #[tokio::test]
    async fn actual_http1_and_http2_retire_after_accepted_post() {
        for protocol in [false, true] {
            for streaming in [false, true] {
                protocol_connection(protocol, Mode::Ready, streaming).await;
                protocol_connection(protocol, Mode::Draining, streaming).await;
            }
        }
    }

    #[tokio::test]
    async fn retirement_is_per_connection_and_seal_waits_for_active_tasks() {
        let d = IngressDrain::new();
        let pending = Active::new(d.clone());
        let old = d.mode.subscribe();
        d.begin();
        retirement(old, Mode::Ready, Arc::new(Notify::new())).await;
        let first = Arc::new(Notify::new());
        let new = retirement(d.mode.subscribe(), Mode::Draining, first.clone());
        tokio::pin!(new);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut new)
                .await
                .is_err()
        );
        first.notify_one();
        new.await;
        d.seal();
        assert!(!d.quiescent());
        d.listener_closed.store(true, Ordering::Release);
        assert!(!d.quiescent());
        drop(pending);
        assert!(d.quiescent());
        d.cancel();
        assert_eq!(*d.mode.borrow(), Mode::Sealed);
    }
}
