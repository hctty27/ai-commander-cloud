//! A remote copy stages native bytes on the destination node before a
//! separate, exact commit. No file-sized Cloud spool or NATS file payload.
//! The public MCP call remains one metered parent on the source owner.
use super::*;
use crate::storage::cluster_runtime::{CopyEndpoint, CopyPairAuthority, CopySink};

const INTERNAL_OPEN: &str = "_cluster_copy_sink_open";

pub(super) struct RemoteSink {
    descriptor: CopySink,
    pair: Option<CopyPairAuthority>,
    audit_started: AtomicBool,
    entry: Arc<Entry>,
    size: u64,
    sha: String,
    serial: tokio::sync::Mutex<SinkPhase>,
    // Fail-fast reservation avoids a distributed AB/BA wait. A busy remote
    // destination is not mutated and no unrelated job is interrupted.
    device: Mutex<Option<tokio::sync::OwnedMutexGuard<()>>>,
    working: Mutex<Option<MemoryReservation>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SinkPhase {
    Opening,
    Waiting,
    Receiving,
    Prepared,
    Finishing,
    Terminal,
}

impl RemoteSink {
    pub(super) fn device(&self) -> Uuid {
        self.descriptor.destination.device
    }
    async fn current(&self, relay: &Relay) -> bool {
        self.entry.live(relay)
            && match relay.cluster.as_ref() {
                Some(cluster) => {
                    let current = if let Some(pair) = self.pair {
                        cluster
                            .shared_copy_sink_current(pair, self.entry.grant.clone())
                            .await
                    } else {
                        cluster
                            .copy_sink_current(self.descriptor, self.entry.grant.clone())
                            .await
                    };
                    matches!(current, Ok(true))
                }
                None => false,
            }
    }
}

async fn remove_sink(relay: &Relay, sink: &Arc<RemoteSink>, abort: bool) {
    // Caller holds the per-sink serial guard through native cleanup.
    if abort {
        cleanup(relay, &sink.entry).await;
    }
    if sink.audit_started.swap(false, Ordering::AcqRel) {
        // The child does not reserve/settle usage. Audit only its actual
        // shared destination role using the parent operation correlation.
        if abort {
            let prior = sink.entry.state.lock().unwrap().phase;
            sink.entry.phase(if prior == "finishing" {
                "commit_uncertain"
            } else {
                "failed"
            });
            audit_transfer(relay, &sink.entry, "failed_or_cancelled");
        } else {
            sink.entry.phase("completed");
            audit_transfer(relay, &sink.entry, "completed");
        }
    }
    if let Some(cluster) = relay.cluster.as_ref() {
        let _ = cluster.retire_copy_sink(sink.descriptor).await;
    }
    if let Ok(mut rows) = relay.file_transfers.copy_sinks.lock() {
        if rows
            .get(&sink.descriptor.child)
            .is_some_and(|current| Arc::ptr_eq(current, sink))
        {
            rows.remove(&sink.descriptor.child);
        }
    }
    // Terminal serial guard remains held by the caller. Native cleanup,
    // exact route retirement and registry removal have completed. Release
    // reservations now, not when a watchdog's temporary Arc happens to drop.
    // No terminal sink can issue another native frame.
    let _ = sink.device.lock().unwrap_or_else(|p| p.into_inner()).take();
    let _ = sink
        .working
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    sink.entry.release_cluster();
}

fn open_failure(error: &anyhow::Error, authority: bool) -> Value {
    json!({"ok":false,"failure":safe_terminal_failure(error,"failed",authority)})
}

pub(super) fn is_open(name: &str) -> bool {
    name == INTERNAL_OPEN
}

pub(super) async fn receive_open(
    relay: &Relay,
    request: &crate::storage::cluster_forward::ForwardRequest,
    grant: TransferGrant,
) -> Value {
    let outcome = open_remote_sink(relay, request, grant).await;
    match outcome {
        Ok(key) => json!({"ok":true,"capability":key}),
        Err(error) => open_failure(&error, true),
    }
}

async fn open_remote_sink(
    relay: &Relay,
    request: &crate::storage::cluster_forward::ForwardRequest,
    grant: TransferGrant,
) -> Result<String> {
    let cluster = relay.cluster.as_ref().context("cluster unavailable")?;
    ensure!(request.tool == INTERNAL_OPEN, "invalid internal copy");
    let pair = if request.args.get("pair").is_some() {
        ensure!(
            shared_runtime::enabled() && fields(&request.args, &["pair", "path", "size", "sha256"]),
            "invalid shared internal copy"
        );
        let pair: CopyPairAuthority = serde_json::from_value(request.args["pair"].clone())?;
        ensure!(pair.valid_for(&grant), "invalid shared copy authority");
        Some(pair)
    } else {
        ensure!(
            fields(&request.args, &["sink", "path", "size", "sha256"]),
            "invalid internal copy"
        );
        None
    };
    let descriptor = if let Some(pair) = pair {
        pair.sink()
    } else {
        serde_json::from_value(request.args["sink"].clone())?
    };
    ensure!(
        descriptor.source.route.node == request.from
            && descriptor.destination.route == request.route
            && descriptor.destination.device == request.device
            && descriptor.destination.route.node == cluster.node(),
        "copy route mismatch"
    );
    let path = path_arg(&request.args, "path").context("invalid copy path")?;
    let size = request.args["size"].as_u64().context("invalid copy size")?;
    let sha = request.args["sha256"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .context("invalid copy hash")?
        .to_owned();
    let endpoint = if let Some(pair) = pair {
        relay.transfer_endpoint_exact(&grant, pair.destination, FileTransferRole::Destination)
    } else {
        relay.transfer_endpoint(&grant, descriptor.destination.device)
    }
    .context("destination unavailable")?;
    ensure!(
        endpoint.cluster_route == Some(descriptor.destination.route),
        "copy destination generation changed"
    );
    let guard = cluster
        .admit(crate::storage::ClusterWork::Transfer)
        .context("copy destination draining")?;
    let device = endpoint.lock.clone().try_lock_owned().map_err(|_| {
        trace_copy(descriptor.child, "sink_open_device_busy", None);
        anyhow::anyhow!("destination transfer busy; nothing ran")
    })?;
    let working = relay.file_transfers.memory.reserve(WORKING_BYTES)?;
    let metadata = relay.file_transfers.memory.reserve(METADATA_BYTES)?;
    let key = secret();
    let entry = Arc::new(Entry {
        id: descriptor.child,
        grant,
        endpoints: vec![endpoint],
        remote_copy_pair: pair,
        shared_http: false,
        cluster_work: Mutex::new(ClusterTransferWork::Active(guard)),
        lease: Mutex::new(Lease::new(Instant::now())),
        capability: Mutex::new(Capability::new(&key)),
        native_started: AtomicBool::new(false),
        usage_started: AtomicBool::new(false),
        native_id: OnceLock::new(),
        request_sequence: relay.file_transfers.request_sequence.clone(),
        _metadata: metadata,
        cancelled: AtomicBool::new(false),
        cancel_notify: tokio::sync::Notify::new(),
        state: Mutex::new(TransferState {
            phase: "preparing",
            failure: None,
            offset: 0,
            size: Some(size),
            sha: Some(sha.clone()),
            transport: "relay",
            spool: None,
            filename: "download.bin".into(),
            upload_target: None,
            upload_spool: None,
            upload_total: None,
        }),
    });
    if size > entry.max_bytes() {
        return Err(PeerFileLimit.into());
    }
    entry.assign_native_id(&relay.file_transfers)?;
    let registered = if let Some(pair) = pair {
        cluster
            .register_shared_copy_sink(pair, entry.grant.clone())
            .await?
    } else {
        cluster
            .register_copy_sink(descriptor, entry.grant.clone())
            .await?
    };
    ensure!(registered, "copy sink registration refused");
    let sink = Arc::new(RemoteSink {
        descriptor,
        pair,
        audit_started: AtomicBool::new(false),
        entry,
        size,
        sha,
        serial: tokio::sync::Mutex::new(SinkPhase::Opening),
        device: Mutex::new(Some(device)),
        working: Mutex::new(Some(working)),
    });
    let mut phase = sink.serial.lock().await;
    // Same map lock order as browser update admission. Registration alone
    // cannot create an active native operation or grant a user entry.
    let admitted = {
        match relay.file_transfers.copy_sinks.lock() {
            Ok(mut rows)
                if !rows.contains_key(&descriptor.child) && sink.entry.admissible(relay) =>
            {
                rows.insert(descriptor.child, sink.clone());
                true
            }
            _ => false,
        }
    };
    if !admitted || !sink.current(relay).await {
        remove_sink(relay, &sink, true).await;
        anyhow::bail!("copy destination unavailable");
    }
    if pair.is_some_and(|p| p.destination.shared.is_some()) {
        sink.audit_started.store(true, Ordering::Release);
        audit_transfer(relay, &sink.entry, "started");
    }
    let opened = open_sink(
        relay,
        &sink.entry,
        &sink.entry.endpoints[0],
        path,
        size,
        &sink.sha,
        false,
    )
    .await;
    if let Err(error) = opened {
        *phase = SinkPhase::Terminal;
        remove_sink(relay, &sink, true).await;
        return Err(error);
    }
    if !sink.current(relay).await {
        *phase = SinkPhase::Terminal;
        remove_sink(relay, &sink, true).await;
        anyhow::bail!("copy authority expired");
    }
    *phase = SinkPhase::Waiting;
    sink.entry.phase("receiving");
    drop(phase);
    let weak = Arc::downgrade(&sink);
    let r = relay.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Some(sink) = weak.upgrade() else {
                return;
            };
            if sink.current(&r).await {
                continue;
            }
            sink.entry.cancel();
            let mut phase = sink.serial.lock().await;
            if *phase != SinkPhase::Terminal {
                *phase = SinkPhase::Terminal;
                remove_sink(&r, &sink, true).await;
            }
            return;
        }
    });
    Ok(key)
}

fn sink_for(relay: &Relay, id: Uuid, h: &HeaderMap) -> Option<Arc<RemoteSink>> {
    let sink = relay
        .file_transfers
        .copy_sinks
        .lock()
        .ok()?
        .get(&id)?
        .clone();
    entry_capability(&sink.entry, h).then_some(sink)
}

fn trace_copy(id: Uuid, stage: &'static str, error: Option<&anyhow::Error>) {
    if !cfg!(debug_assertions)
        || std::env::var("AIC_NAMED_HTTPS_MODE").ok().as_deref() != Some("fixture")
        || std::env::var("AIC_TEST_SHARED_CLUSTER_TRACE")
            .ok()
            .as_deref()
            != Some("1")
    {
        return;
    }
    let class = if let Some(error) = error {
        if let Some(native) = error.downcast_ref::<NativeTransferFailure>() {
            native.safe_reason()
        } else {
            let text = error.to_string();
            [
                "copy authority lost",
                "copy cancelled",
                "copy body interrupted",
                "copy body exceeds exact length",
                "copy route lost",
                "copy digest or authority mismatch",
                "copy source interrupted",
                "copy source digest mismatch",
                "remote copy operation refused or interrupted",
                "cluster data outcome uncertain",
                "cluster data connect unavailable",
                "cluster data TLS verification failed",
                "cluster data handshake failed",
                "copy destination route lost",
                "shared copy authority lost",
                "finish mismatch",
                "unexpected finish response",
                "native transfer interrupted",
                "copy source guard unavailable",
            ]
            .into_iter()
            .find(|v| text.contains(v))
            .unwrap_or("other")
        }
    } else {
        "none"
    };
    eprintln!("AIC_SYNTHETIC_CLUSTER_TRANSFER stage={stage} transfer={id} class={class}");
}

async fn receive_bytes(relay: &Relay, sink: &Arc<RemoteSink>, body: Body) -> Result<()> {
    let mut stream = body.into_data_stream();
    let mut offset = 0u64;
    let mut hash = Sha256::new();
    let mut buffer = Vec::with_capacity(CHUNK);
    loop {
        ensure!(
            !sink.entry.cancelled.load(Ordering::Acquire) && sink.entry.deadline() > Instant::now(),
            "copy authority lost"
        );
        let next = tokio::select! {
            biased;
            _=sink.entry.cancel_notify.notified()=>anyhow::bail!("copy cancelled"),
            item=tokio::time::timeout_at(tokio::time::Instant::from_std(sink.entry.deadline()),stream.next())=>item.map_err(|_|anyhow::anyhow!("copy body interrupted"))?,
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|_| anyhow::anyhow!("copy body interrupted"))?;
        ensure!(
            offset
                .checked_add(buffer.len() as u64)
                .and_then(|n| n.checked_add(chunk.len() as u64))
                .is_some_and(|n| n <= sink.size),
            "copy body exceeds exact length"
        );
        crate::abuse::record_relay_in(chunk.len() as u64);
        let mut remaining = chunk.as_ref();
        while !remaining.is_empty() {
            let count = (CHUNK - buffer.len()).min(remaining.len());
            buffer.extend_from_slice(&remaining[..count]);
            remaining = &remaining[count..];
            if buffer.len() == CHUNK {
                // Only one bounded native write per sink; checked source
                // and sink routes and exact grant before each raw chunk.
                ensure!(sink.current(relay).await, "copy route lost");
                hash.update(&buffer);
                let n = buffer.len() as u64;
                write_data(
                    relay,
                    &sink.entry,
                    &sink.entry.endpoints[0],
                    offset,
                    std::mem::replace(&mut buffer, Vec::with_capacity(CHUNK)),
                )
                .await?;
                offset += n;
                sink.entry.progress(offset);
                sink.entry.touch_upload();
            }
        }
    }
    if !buffer.is_empty() {
        ensure!(sink.current(relay).await, "copy route lost");
        hash.update(&buffer);
        let n = buffer.len() as u64;
        write_data(relay, &sink.entry, &sink.entry.endpoints[0], offset, buffer).await?;
        offset += n;
        sink.entry.progress(offset);
        sink.entry.touch_upload();
    }
    ensure!(
        offset == sink.size
            && format!("{:x}", hash.finalize()) == sink.sha
            && sink.current(relay).await,
        "copy digest or authority mismatch"
    );
    Ok(())
}

pub(super) async fn http_data(
    State(relay): State<Relay>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(sink) = sink_for(&relay, id, &h) else {
        trace_copy(id, "sink_data_missing_capability", None);
        return http_error(StatusCode::NOT_FOUND);
    };
    let Ok(mut phase) = sink.serial.try_lock() else {
        trace_copy(id, "sink_data_busy", None);
        return http_error(StatusCode::CONFLICT);
    };
    if *phase != SinkPhase::Waiting || !sink.current(&relay).await {
        trace_copy(id, "sink_data_phase_or_authority", None);
        return http_error(StatusCode::CONFLICT);
    }
    if h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) != Some("application/octet-stream")
        || h.get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            != Some(sink.size)
    {
        trace_copy(id, "sink_data_headers", None);
        return http_error(StatusCode::BAD_REQUEST);
    }
    *phase = SinkPhase::Receiving;
    if let Err(error) = receive_bytes(&relay, &sink, body).await {
        trace_copy(id, "sink_data_receive", Some(&error));
        *phase = SinkPhase::Terminal;
        remove_sink(&relay, &sink, true).await;
        return http_error(StatusCode::CONFLICT);
    }
    *phase = SinkPhase::Prepared;
    sink.entry.touch_upload();
    private_response(StatusCode::OK.into_response())
}

pub(super) async fn http_finish(
    State(relay): State<Relay>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
) -> Response {
    let Some(sink) = sink_for(&relay, id, &h) else {
        return http_error(StatusCode::NOT_FOUND);
    };
    let Ok(mut phase) = sink.serial.try_lock() else {
        return http_error(StatusCode::CONFLICT);
    };
    if *phase != SinkPhase::Prepared || !sink.current(&relay).await {
        return http_error(StatusCode::CONFLICT);
    }
    if h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) != Some("0") {
        return http_error(StatusCode::BAD_REQUEST);
    }
    *phase = SinkPhase::Finishing;
    let result = finish(
        &relay,
        &sink.entry,
        &sink.entry.endpoints[0],
        sink.size,
        &sink.sha,
        true,
    )
    .await;
    // Once this commit was attempted, a lost/negative reply never authorizes
    // re-opening or retrying. Cancel only discards uncommitted staging.
    let success = result.is_ok() && (sink.pair.is_none() || sink.current(&relay).await);
    *phase = SinkPhase::Terminal;
    remove_sink(&relay, &sink, !success).await;
    private_response(
        if success {
            StatusCode::OK
        } else {
            StatusCode::CONFLICT
        }
        .into_response(),
    )
}

pub(super) async fn http_abort(
    State(relay): State<Relay>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
) -> Response {
    let Some(sink) = sink_for(&relay, id, &h) else {
        return http_error(StatusCode::NOT_FOUND);
    };
    if h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) != Some("0") {
        return http_error(StatusCode::BAD_REQUEST);
    }
    // The one-use secret can discard its own uncommitted staging even if
    // authorization was revoked; it can never finish or operate on another ID.
    sink.entry.cancel();
    let mut phase = sink.serial.lock().await;
    if *phase != SinkPhase::Terminal {
        *phase = SinkPhase::Terminal;
        remove_sink(&relay, &sink, true).await;
    }
    private_response(StatusCode::OK.into_response())
}

async fn data_request(
    relay: &Relay,
    e: &Arc<Entry>,
    sink: CopySink,
    key: &str,
    op: &str,
    body: Body,
    length: u64,
) -> Result<()> {
    let cluster = relay.cluster.as_ref().context("cluster unavailable")?;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/file-transfer/internal-copy/{}/{op}", sink.child))
        .header(header::AUTHORIZATION, format!("AICTransfer {key}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, length.to_string())
        .body(body)?;
    let guard = e.hold_cluster()?.context("copy source guard unavailable")?;
    let response = if let Some(pair) = e.remote_copy_pair {
        ensure!(pair.sink() == sink, "shared copy identity mismatch");
        if op != "abort" {
            ensure!(e.live(relay), "shared copy authority lost");
        }
        cluster
            .forward_shared_copy_data(pair, e.grant.clone(), request, guard)
            .await
            .map_err(|error| {
                trace_copy(e.id, "remote_http_forward", Some(&error));
                error
            })?
    } else {
        cluster
            .forward_copy_data(sink, e.grant.clone(), request, guard)
            .await?
    };
    if response.status() != StatusCode::OK {
        let stage = match (op, response.status().as_u16()) {
            ("data", 409) => "remote_http_data_conflict",
            ("data", 404) => "remote_http_data_not_found",
            ("finish", 409) => "remote_http_finish_conflict",
            ("finish", 404) => "remote_http_finish_not_found",
            _ => "remote_http_status_failure",
        };
        trace_copy(e.id, stage, None);
        anyhow::bail!("remote copy operation refused or interrupted");
    }
    if e.remote_copy_pair.is_some() && op != "abort" {
        ensure!(
            e.live(relay),
            "shared copy authority lost before result publication"
        );
    }
    Ok(())
}

pub(super) async fn copy_worker_remote(
    relay: &Relay,
    e: &Arc<Entry>,
    source: String,
    destination: String,
    dest: CopyEndpoint,
    digest: [u8; 32],
) -> Result<()> {
    copy_worker_remote_inner(relay, e, source, destination, dest, None, digest).await
}

pub(super) async fn copy_worker_remote_shared(
    relay: &Relay,
    e: &Arc<Entry>,
    source: String,
    destination: String,
    pair: CopyPairAuthority,
    digest: [u8; 32],
) -> Result<()> {
    ensure!(
        pair.valid_for(&e.grant) && pair.parent == e.id && e.remote_copy_pair == Some(pair),
        "shared copy pair unavailable"
    );
    copy_worker_remote_inner(
        relay,
        e,
        source,
        destination,
        pair.destination.endpoint,
        Some(pair),
        digest,
    )
    .await
}

async fn copy_worker_remote_inner(
    relay: &Relay,
    e: &Arc<Entry>,
    source: String,
    destination: String,
    dest: CopyEndpoint,
    pair: Option<CopyPairAuthority>,
    digest: [u8; 32],
) -> Result<()> {
    let cluster = relay.cluster.as_ref().context("cluster unavailable")?;
    let src = &e.endpoints[0];
    let source_endpoint = CopyEndpoint {
        device: src.stamp.device_id(),
        route: src.cluster_route.context("source route missing")?,
    };
    let sink = if let Some(pair) = pair {
        ensure!(
            pair.source.endpoint == source_endpoint
                && pair.destination.endpoint == dest
                && e.live(relay),
            "shared copy source or destination authority changed"
        );
        pair.sink()
    } else {
        CopySink {
            parent: e.id,
            child: Uuid::new_v4(),
            source: source_endpoint,
            destination: dest,
        }
    };
    let (size, sha) = open_source(relay, e, src, source).await?;
    let open_args = if let Some(pair) = pair {
        ensure!(
            e.live(relay),
            "shared copy authority lost before remote open"
        );
        json!({"pair":pair,"path":destination,"size":size,"sha256":sha})
    } else {
        json!({"sink":sink,"path":destination,"size":size,"sha256":sha})
    };
    let request = crate::storage::cluster_forward::ForwardRequest::new(
        cluster.node(),
        dest.route,
        e.grant.account,
        dest.device,
        &e.grant,
        digest,
        INTERNAL_OPEN.into(),
        open_args,
    )?;
    let guard = e.hold_cluster()?.context("copy source guard unavailable")?;
    let reply = cluster.forward_copy_open(&request, guard).await?;
    if reply["ok"] != true {
        use FileTransferErrorCode as Code;
        let code = match reply["failure"].as_str() {
            Some("destination_path_not_found") => Code::NotFound,
            Some("destination_permission_denied") => Code::PermissionDenied,
            Some("destination_conflict_or_exists") => Code::PendingConflict,
            Some("destination_unavailable") => Code::IoFailure,
            Some("peer_capacity_limit") => Code::LimitExceeded,
            _ => anyhow::bail!("remote copy destination refused"),
        };
        return Err(native_failure(NativeTransferStage::DestinationOpen, code));
    }
    let key = reply["capability"]
        .as_str()
        .filter(|k| crate::wire::canonical_device_secret(k))
        .context("copy capability unavailable")?;
    e.phase("transferring");
    let state = (
        (*relay).clone(),
        Arc::clone(e),
        (*src).clone(),
        0u64,
        Sha256::new(),
        sha.clone(),
    );
    let content = futures_util::stream::try_unfold(
        state,
        move |(r, entry, ep, offset, mut hash, expected)| async move {
            if offset == size {
                return Ok::<_, std::io::Error>(None);
            }
            let data = read_data(&r, &entry, &ep, offset, size)
                .await
                .map_err(|_| std::io::Error::other("copy source interrupted"))?;
            hash.update(&data);
            let next = offset + data.len() as u64;
            if next == size && format!("{:x}", hash.clone().finalize()) != expected {
                return Err(std::io::Error::other("copy source digest mismatch"));
            }
            entry.progress(next);
            crate::abuse::record_relay_out(data.len() as u64);
            Ok(Some((
                axum::body::Bytes::from(data),
                (r, entry, ep, next, hash, expected),
            )))
        },
    );
    let transfer = async {
        data_request(
            relay,
            e,
            sink,
            key,
            "data",
            Body::from_stream(content),
            size,
        )
        .await?;
        // Source finishes and proves its hash before a separate destination
        // commit. Never automatically replay an uncertain final request.
        finish(relay, e, src, size, &sha, false).await?;
        e.phase("finishing");
        data_request(relay, e, sink, key, "finish", Body::empty(), 0).await?;
        let _ = e.finish_native();
        e.phase("completed");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(error) = &transfer {
        trace_copy(e.id, "remote_copy_parent_terminal", Some(error));
        let _ = data_request(relay, e, sink, key, "abort", Body::empty(), 0).await;
    }
    transfer
}
