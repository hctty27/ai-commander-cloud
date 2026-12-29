//! Short-lived same-account file transfer coordinator. No arbitrary URLs,
//! filesystem paths, or peer addresses are accepted by Cloud data routes.
use super::*;
use anyhow::Context;
#[path = "file_transfer_attachment.rs"]
mod attachment;
#[path = "file_transfer_resources.rs"]
mod resources;
use crate::oauth_issuer::TransferGrant;
use crate::wire::{
    DIRECT_FILE_TRANSFER_HEADER, DIRECT_FILE_TRANSFER_VERSION, DirectStatus,
    FILE_TRANSFER_BINARY_HEADER, FILE_TRANSFER_BINARY_VERSION, FILE_TRANSFER_HEADER,
    FILE_TRANSFER_VERSION, FileTransferBinaryChunk, FileTransferBinaryKind, FileTransferContext,
    FileTransferOperation as Op, FileTransferRequest, FileTransferResponse,
    FileTransferResult as Res, FileTransferRole, FileTransferState,
};
use attachment::Spool;
use axum::{
    body::Body,
    extract::Path,
    http::{HeaderValue, header},
};
use resources::{
    IDLE_LEASE, Lease, METADATA_BYTES, MemoryBudget, MemoryReservation, WORKING_BYTES,
};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::FileExt,
    sync::atomic::{AtomicBool, Ordering},
};
const CHUNK: usize = 1024 * 1024;
const STREAM_MAX: u64 = 1024 * 1024 * 1024;
const HTTP_REQUEST_MAX: u64 = 32 * 1024 * 1024;
const NATIVE_TIMEOUT: Duration = Duration::from_secs(10);
const HASH_OPERATION_TIMEOUT: Duration = Duration::from_secs(120);
#[derive(Clone)]
pub(super) struct TransferCaller(pub TransferGrant);
#[derive(Clone)]
struct Endpoint {
    stamp: FullRuntimeStamp,
    direct: bool,
    lock: Arc<tokio::sync::Mutex<()>>,
}
struct Entry {
    id: Uuid,
    grant: TransferGrant,
    endpoints: Vec<Endpoint>,
    lease: Mutex<Lease>,
    capability: Mutex<Capability>,
    native_started: AtomicBool,
    _metadata: MemoryReservation,
    cancelled: AtomicBool,
    cancel_notify: tokio::sync::Notify,
    state: Mutex<TransferState>,
}
struct Capability {
    hash: [u8; 32],
    expires: Instant,
}
impl Capability {
    fn new(key: &str) -> Self {
        Self {
            hash: digest(key),
            expires: Instant::now() + IDLE_LEASE,
        }
    }
    fn matches(&self, key: &str, now: Instant) -> bool {
        self.expires > now && bool::from(digest(key).ct_eq(&self.hash))
    }
}
struct TransferState {
    phase: &'static str,
    offset: u64,
    size: Option<u64>,
    sha: Option<String>,
    transport: &'static str,
    spool: Option<Arc<Mutex<Option<Spool>>>>,
    filename: String,
    upload_target: Option<(String, bool)>,
    upload_spool: Option<Spool>,
    upload_total: Option<u64>,
}
impl TransferState {
    fn clear_download(&mut self) {
        if let Some(shared) = self.spool.take() {
            drop(shared.lock().unwrap_or_else(|p| p.into_inner()).take());
        }
    }
    fn active(&self) -> bool {
        matches!(
            self.phase,
            "queued"
                | "waiting_upload"
                | "receiving"
                | "transferring"
                | "preparing"
                | "finishing"
                | "cancelling"
        )
    }
    fn status(&self, id: Uuid) -> Value {
        json!({"transfer_id":id,"phase":self.phase,"bytes_transferred":self.offset,"size":self.size,"sha256":self.sha,"transport":self.transport})
    }
}
pub(super) struct TransferStore {
    entries: Mutex<HashMap<Uuid, Arc<Entry>>>,
    memory: Arc<MemoryBudget>,
}
impl Default for TransferStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            memory: Arc::new(MemoryBudget::default()),
        }
    }
}
// Expiry owns the actual entry, not just its registry ID. An eager
// registry prune cannot leave a stalled response's anonymous file alive.
fn expire_entry(store: &TransferStore, entry: &Arc<Entry>) {
    if let Ok(mut rows) = store.entries.lock() {
        if rows
            .get(&entry.id)
            .is_some_and(|current| Arc::ptr_eq(current, entry))
        {
            rows.remove(&entry.id);
        }
    }
    entry.cancel();
    let mut state = entry.state.lock().unwrap_or_else(|p| p.into_inner());
    state.clear_download();
    state.upload_spool = None;
    state.upload_target = None;
}
pub(super) struct TransferDispatch {
    entry: Arc<Entry>,
    command: TransferCommand,
    reply: oneshot::Sender<Option<TransferReply>>,
}
enum TransferCommand {
    Control(FileTransferRequest),
    Write {
        context: FileTransferContext,
        offset: u64,
        data: Vec<u8>,
    },
}
impl TransferCommand {
    fn context(&self) -> &FileTransferContext {
        match self {
            Self::Control(r) => &r.context,
            Self::Write { context, .. } => context,
        }
    }
    fn timeout(&self) -> Duration {
        if matches!(self, Self::Control(r) if matches!(r.operation, Op::OpenRead { .. } | Op::Finish))
        {
            HASH_OPERATION_TIMEOUT
        } else {
            NATIVE_TIMEOUT
        }
    }
    fn cleanup(&self) -> bool {
        matches!(self,Self::Control(r) if matches!(r.operation,Op::Cancel))
    }
}
enum TransferReply {
    Control(FileTransferResponse),
    Chunk { offset: u64, data: Vec<u8> },
}
pub(super) fn negotiated(h: &HeaderMap) -> bool {
    fn exact(h: &HeaderMap, header: &str, value: &str) -> bool {
        let mut values = h.get_all(header).iter();
        values
            .next()
            .is_some_and(|v| v.to_str().ok() == Some(value))
            && values.next().is_none()
    }
    exact(h, FILE_TRANSFER_HEADER, FILE_TRANSFER_VERSION)
        && exact(h, FILE_TRANSFER_BINARY_HEADER, FILE_TRANSFER_BINARY_VERSION)
}
pub(super) fn direct_negotiated(h: &HeaderMap) -> bool {
    let mut values = h.get_all(DIRECT_FILE_TRANSFER_HEADER).iter();
    values
        .next()
        .is_some_and(|v| v.to_str().ok() == Some(DIRECT_FILE_TRANSFER_VERSION))
        && values.next().is_none()
}
pub(super) fn advertise(response: &mut Response, enabled: bool, direct: bool) {
    if enabled {
        response.headers_mut().insert(
            FILE_TRANSFER_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_VERSION),
        );
        response.headers_mut().insert(
            FILE_TRANSFER_BINARY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_BINARY_VERSION),
        );
        if direct {
            response.headers_mut().insert(
                DIRECT_FILE_TRANSFER_HEADER,
                HeaderValue::from_static(DIRECT_FILE_TRANSFER_VERSION),
            );
        }
    }
}
fn context(e: &Entry, ep: &Endpoint) -> FileTransferContext {
    FileTransferContext {
        device_id: ep.stamp.device_id(),
        access_grant: ep.stamp.access_grant().clone(),
        session_generation: ep.stamp.session_generation(),
        transfer_id: e.id,
        request_id: Uuid::new_v4(),
    }
}
fn scoped_endpoint(
    i: &Inner,
    grant: &TransferGrant,
    id: Uuid,
) -> Option<(Endpoint, mpsc::Sender<TransferDispatch>)> {
    if !i.healthy {
        return None;
    }
    let device = i.devices.get(&id)?;
    let access = Access {
        scope: Scope::Tenant(grant.account),
        client: Some(grant.client_id.clone()),
    };
    if device.revoked || !device.wire_ready() || !device.allows(&access) {
        return None;
    }
    let c = device.conn.as_ref()?;
    let stamp = c.runtime.as_ref()?.clone();
    if c.scope != access.scope
        || c.generation != stamp.session_generation()
        || device.binding.as_ref()?.access_grant().as_ref() != Some(stamp.access_grant())
    {
        return None;
    }
    Some((
        Endpoint {
            stamp,
            direct: c.transfer_direct,
            lock: c.transfer_lock.clone(),
        },
        c.transfer_queue.as_ref()?.clone(),
    ))
}
fn all_current(i: &Inner, e: &Entry) -> bool {
    e.endpoints.iter().all(|ep| {
        scoped_endpoint(i, &e.grant, ep.stamp.device_id())
            .is_some_and(|(now, _)| now.stamp == ep.stamp)
    })
}
impl Entry {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_one();
    }
    fn deadline(&self) -> Instant {
        self.lease.lock().unwrap().deadline()
    }
    fn advance(&self) -> bool {
        self.lease.lock().unwrap().advance(Instant::now())
    }
    fn start_native(&self) -> bool {
        if self.native_started.swap(true, Ordering::AcqRel) {
            return self.deadline() > Instant::now();
        }
        self.lease
            .lock()
            .unwrap()
            .start_native(Instant::now(), true)
    }
    fn finish_native(&self) -> bool {
        self.lease.lock().unwrap().finish_native(Instant::now())
    }
    fn touch_upload(&self) {
        if self.advance() {
            self.capability.lock().unwrap().expires = Instant::now() + IDLE_LEASE;
        }
    }
    fn ready_capability(&self) {
        self.capability.lock().unwrap().expires = Instant::now() + IDLE_LEASE;
    }
    fn renew_ready(&self) -> Option<String> {
        let state = self.state.lock().unwrap();
        if state.phase != "ready" || self.cancelled.load(Ordering::Acquire) || !self.advance() {
            return None;
        }
        let mut capability = self.capability.lock().unwrap();
        if capability.expires > Instant::now() + Duration::from_secs(60) {
            return None;
        }
        let key = secret();
        *capability = Capability::new(&key);
        Some(key)
    }
    fn max_bytes(&self) -> u64 {
        STREAM_MAX
    }
    fn live(&self, relay: &Relay) -> bool {
        !self.cancelled.load(Ordering::Acquire)
            && self.deadline() > Instant::now()
            && relay.pairing_issuer.as_ref().and_then(|issuer| {
                issuer
                    .with_transfer_grant(&self.grant, || {
                        relay
                            .inner
                            .lock()
                            .ok()
                            .is_some_and(|i| all_current(&i, self))
                    })
                    .ok()
                    .flatten()
            }) == Some(true)
    }
    fn status(&self) -> Value {
        self.state.lock().unwrap().status(self.id)
    }
    fn phase(&self, v: &'static str) {
        self.state.lock().unwrap().phase = v;
    }
    fn progress(&self, n: u64) {
        let mut state = self.state.lock().unwrap();
        if n > state.offset {
            self.advance();
        }
        state.offset = n;
    }
    fn size(&self, n: u64, sha: &str) {
        let mut s = self.state.lock().unwrap();
        s.size = Some(n);
        s.sha = Some(sha.to_owned());
    }
    fn lookup_queue(
        &self,
        relay: &Relay,
        ep: &Endpoint,
        cleanup: bool,
    ) -> Option<mpsc::Sender<TransferDispatch>> {
        let check = || {
            let i = relay.inner.lock().ok()?;
            let (current, q) = scoped_endpoint(&i, &self.grant, ep.stamp.device_id())?;
            if current.stamp != ep.stamp {
                return None;
            }
            if !cleanup && !all_current(&i, self) {
                return None;
            }
            Some(q)
        };
        if cleanup {
            return check();
        }
        if self.cancelled.load(Ordering::Acquire) || self.deadline() <= Instant::now() {
            return None;
        }
        relay
            .pairing_issuer
            .as_ref()?
            .with_transfer_grant(&self.grant, check)
            .ok()
            .flatten()
            .flatten()
    }
}
impl Relay {
    fn transfer_endpoint(&self, grant: &TransferGrant, id: Uuid) -> Option<Endpoint> {
        self.pairing_issuer
            .as_ref()?
            .with_transfer_grant(grant, || {
                let i = self.inner.lock().ok()?;
                scoped_endpoint(&i, grant, id).map(|v| v.0)
            })
            .ok()
            .flatten()
            .flatten()
    }
    fn reserve_transfer(
        &self,
        grant: TransferGrant,
        endpoints: Vec<Endpoint>,
        phase: &'static str,
        filename: String,
    ) -> Result<(Arc<Entry>, String)> {
        ensure!(
            !endpoints.is_empty() && endpoints.len() <= 2,
            "invalid endpoint count"
        );
        ensure!(
            endpoints.len() == 1
                || endpoints[0].stamp.device_id() != endpoints[1].stamp.device_id(),
            "source and destination must be different devices"
        );
        let mut entries = self
            .file_transfers
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("transfer store unavailable"))?;
        // Reserve bounded metadata, not an arbitrary file/account count.
        // Working buffers are separately reserved when a queued job runs.
        let metadata = self.file_transfers.memory.reserve(METADATA_BYTES)?;
        let key = secret();
        let entry = Arc::new(Entry {
            id: Uuid::new_v4(),
            grant,
            endpoints,
            lease: Mutex::new(Lease::new(Instant::now())),
            capability: Mutex::new(Capability::new(&key)),
            native_started: AtomicBool::new(false),
            _metadata: metadata,
            cancelled: AtomicBool::new(false),
            cancel_notify: tokio::sync::Notify::new(),
            state: Mutex::new(TransferState {
                phase,
                offset: 0,
                size: None,
                sha: None,
                transport: "relay",
                spool: None,
                filename,
                upload_target: None,
                upload_spool: None,
                upload_total: None,
            }),
        });
        ensure!(entry.live(self), "device transfer authority unavailable");
        entries.insert(entry.id, entry.clone());
        drop(entries);
        let store = self.file_transfers.clone();
        let expiring = entry.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep_until(tokio::time::Instant::from_std(expiring.deadline())).await;
                if expiring.deadline() <= Instant::now() {
                    break;
                }
            }
            expire_entry(&store, &expiring);
        });
        Ok((entry, key))
    }
    fn transfer_entry(&self, id: Uuid) -> Option<Arc<Entry>> {
        self.file_transfers
            .entries
            .lock()
            .ok()?
            .get(&id)
            .filter(|e| e.deadline() > Instant::now())
            .cloned()
    }
}
async fn exchange_step(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    command: TransferCommand,
) -> Result<TransferReply> {
    let cleanup = command.cleanup();
    let timeout = command.timeout() + Duration::from_secs(2);
    let q = e
        .lookup_queue(relay, ep, cleanup)
        .context("transfer authority unavailable")?;
    let (tx, rx) = oneshot::channel();
    q.try_send(TransferDispatch {
        entry: e.clone(),
        command,
        reply: tx,
    })
    .map_err(|_| anyhow::anyhow!("transfer channel unavailable"))?;
    let reply = tokio::time::timeout(timeout, rx)
        .await
        .map_err(|_| anyhow::anyhow!("transfer interrupted"))?
        .ok()
        .flatten()
        .context("transfer interrupted")?;
    if !cleanup {
        ensure!(e.live(relay), "transfer authority changed")
    }
    Ok(reply)
}
async fn step(relay: &Relay, e: &Arc<Entry>, ep: &Endpoint, op: Op) -> Result<Res> {
    let TransferReply::Control(reply) = exchange_step(
        relay,
        e,
        ep,
        TransferCommand::Control(FileTransferRequest::new(context(e, ep), op)),
    )
    .await?
    else {
        anyhow::bail!("unexpected binary response")
    };
    match reply.result {
        Res::Error { .. } => anyhow::bail!("native transfer refused"),
        result => Ok(result),
    }
}
pub(super) async fn execute_step(
    relay: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    d: TransferDispatch,
    stop: &mut watch::Receiver<ConnectionStop>,
) -> Option<bool> {
    let cleanup = d.command.cleanup();
    let timeout = d.command.timeout();
    let ctx = d.command.context();
    if !ctx.matches_stamp(stamp)
        || ctx.transfer_id != d.entry.id
        || !d.entry.endpoints.iter().any(|ep| ep.stamp == *stamp)
        || (!cleanup && !d.entry.live(relay))
    {
        let _ = d.reply.send(None);
        return Some(false);
    }
    let exchange = async {
        let expected_read = match &d.command {
            TransferCommand::Control(request) => {
                ensure!(request.valid_for(stamp), "invalid transfer request");
                let raw = serde_json::to_string(request)?;
                ensure!(raw.len() <= 256 * 1024, "transfer control frame bound");
                socket.send(Message::Text(raw.into())).await?;
                if let Op::Read { offset, limit } = &request.operation {
                    Some((*offset, *limit))
                } else {
                    None
                }
            }
            TransferCommand::Write {
                context,
                offset,
                data,
            } => {
                let frame = FileTransferBinaryChunk::encode(
                    FileTransferBinaryKind::WriteChunk,
                    context,
                    *offset,
                    data,
                )
                .map_err(|_| anyhow::anyhow!("invalid binary request"))?;
                socket.send(Message::Binary(frame.into())).await?;
                None
            }
        };
        let mut heartbeat = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
        );
        loop {
            let frame = tokio::select! {
                _ = heartbeat.tick() => {
                    socket.send(Message::Ping(vec![1].into())).await?;
                    continue;
                }
                frame = socket.next() => frame,
            };
            let Some(frame) = frame else {
                break;
            };
            match frame? {
                Message::Binary(bytes) => {
                    let Some((offset, limit)) = expected_read else {
                        anyhow::bail!("unexpected binary response")
                    };
                    let chunk = FileTransferBinaryChunk::decode(&bytes)
                        .map_err(|_| anyhow::anyhow!("invalid binary response"))?;
                    ensure!(
                        chunk.context == *ctx
                            && chunk.kind == FileTransferBinaryKind::ReadChunk
                            && chunk.offset == offset
                            && chunk.payload.len() == limit as usize,
                        "binary response mismatch"
                    );
                    return Ok::<_, anyhow::Error>(TransferReply::Chunk {
                        offset,
                        data: chunk.payload.to_vec(),
                    });
                }
                Message::Text(text) => {
                    ensure!(text.len() <= 256 * 1024, "transfer response bound");
                    let reply: FileTransferResponse = serde_json::from_str(&text)?;
                    ensure!(
                        reply.context == *ctx
                            && reply.result.valid()
                            && expected_read
                                .is_none_or(|_| matches!(&reply.result, Res::Error { .. })),
                        "transfer response context mismatch"
                    );
                    return Ok(TransferReply::Control(reply));
                }
                Message::Ping(p) => socket.send(Message::Pong(p)).await?,
                Message::Pong(_) => {}
                _ => anyhow::bail!("transfer connection terminated"),
            }
        }
        anyhow::bail!("transfer connection terminated")
    };
    let r = tokio::select! {biased;_=stop.changed()=>None,v=tokio::time::timeout(timeout,exchange)=>v.ok().and_then(Result::ok)};
    let alive = r.is_some();
    let r = r.filter(|_| cleanup || d.entry.live(relay));
    let _ = d.reply.send(r);
    alive.then_some(true)
}
fn opened(
    result: Res,
    role: FileTransferRole,
    expected: Option<(u64, &str)>,
) -> Result<(u64, String)> {
    let Res::Opened {
        role: got,
        size,
        sha256,
        offset,
    } = result
    else {
        anyhow::bail!("unexpected open response")
    };
    ensure!(
        got == role
            && offset == 0
            && size <= STREAM_MAX
            && sha256.len() == 64
            && sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid open result"
    );
    ensure!(
        expected.is_none_or(|(n, sha)| n == size && sha == sha256),
        "destination size or digest mismatch"
    );
    Ok((size, sha256))
}
async fn open_source(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    path: String,
) -> Result<(u64, String)> {
    ensure!(e.start_native(), "transfer authority expired");
    let v = opened(
        step(relay, e, ep, Op::OpenRead { path }).await?,
        FileTransferRole::Source,
        None,
    )?;
    e.size(v.0, &v.1);
    Ok(v)
}
async fn open_sink(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    path: String,
    size: u64,
    sha: &str,
    overwrite: bool,
) -> Result<()> {
    ensure!(e.start_native(), "transfer authority expired");
    opened(
        step(
            relay,
            e,
            ep,
            Op::OpenWrite {
                path,
                size,
                sha256: sha.to_owned(),
                overwrite,
            },
        )
        .await?,
        FileTransferRole::Destination,
        Some((size, sha)),
    )?;
    Ok(())
}
async fn read_data(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    offset: u64,
    total: u64,
) -> Result<Vec<u8>> {
    let limit = (total - offset).min(CHUNK as u64) as u32;
    let cmd = TransferCommand::Control(FileTransferRequest::new(
        context(e, ep),
        Op::Read { offset, limit },
    ));
    let TransferReply::Chunk {
        offset: actual,
        data,
    } = exchange_step(relay, e, ep, cmd).await?
    else {
        anyhow::bail!("source read refused")
    };
    ensure!(
        offset == actual && data.len() == limit as usize,
        "source chunk mismatch"
    );
    Ok(data)
}
async fn write_data(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    offset: u64,
    b: Vec<u8>,
) -> Result<()> {
    let len = b.len() as u64;
    let cmd = TransferCommand::Write {
        context: context(e, ep),
        offset,
        data: b,
    };
    let TransferReply::Control(reply) = exchange_step(relay, e, ep, cmd).await? else {
        anyhow::bail!("unexpected destination response")
    };
    let Res::Ack { offset: next } = reply.result else {
        anyhow::bail!("destination write refused")
    };
    ensure!(next == offset + len, "destination offset mismatch");
    Ok(())
}
async fn finish(
    relay: &Relay,
    e: &Arc<Entry>,
    ep: &Endpoint,
    size: u64,
    sha: &str,
    commit: bool,
) -> Result<()> {
    if commit {
        e.phase("finishing")
    }
    let Res::Finished {
        size: n,
        sha256,
        committed,
    } = step(relay, e, ep, Op::Finish).await?
    else {
        anyhow::bail!("unexpected finish response")
    };
    ensure!(
        n == size && sha256 == sha && committed == commit,
        "finish mismatch"
    );
    Ok(())
}
async fn cleanup(relay: &Relay, e: &Arc<Entry>) {
    e.cancel();
    if !e.native_started.load(Ordering::Acquire) {
        return;
    }
    for ep in &e.endpoints {
        let _ = step(relay, e, ep, Op::Cancel).await;
    }
}
fn audit_transfer(relay: &Relay, e: &Entry, outcome: &str) {
    if let Ok(mut i) = relay.inner.lock() {
        for ep in &e.endpoints {
            if i.devices
                .get(&ep.stamp.device_id())
                .is_some_and(|d| d.scope == Scope::Tenant(e.grant.account))
            {
                audit(
                    &mut i,
                    Some(ep.stamp.device_id()),
                    "file_transfer",
                    None,
                    outcome,
                );
            }
        }
    }
}
async fn acquire_devices(
    relay: &Relay,
    e: &Arc<Entry>,
) -> Result<Vec<tokio::sync::OwnedMutexGuard<()>>> {
    let mut endpoints = e.endpoints.clone();
    endpoints.sort_by_key(|ep| ep.stamp.device_id());
    let mut guards = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let wait = endpoint.lock.lock_owned();
        tokio::pin!(wait);
        loop {
            ensure!(e.live(relay), "queued transfer authority expired");
            tokio::select! {
                biased;
                _ = e.cancel_notify.notified() => anyhow::bail!("queued transfer cancelled"),
                guard = &mut wait => {
                    guards.push(guard);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }
    ensure!(e.live(relay), "queued transfer authority expired");
    Ok(guards)
}
async fn reserve_work(relay: &Relay, e: &Entry) -> Result<MemoryReservation> {
    loop {
        ensure!(e.live(relay), "queued transfer authority expired");
        if let Ok(reservation) = relay.file_transfers.memory.reserve(WORKING_BYTES) {
            return Ok(reservation);
        }
        tokio::select! {
            biased;
            _ = e.cancel_notify.notified() => anyhow::bail!("queued transfer cancelled"),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}
async fn run(relay: Relay, e: Arc<Entry>, work: impl std::future::Future<Output = Result<()>>) {
    audit_transfer(&relay, &e, "started");
    let prior = e.state.lock().unwrap().phase;
    e.phase("queued");
    // Current-generation per-device FIFO locks are held until the worker's
    // exact cleanup finishes. Two-device work acquires both in UUID order.
    let guards = acquire_devices(&relay, &e).await;
    let working = if guards.is_ok() {
        reserve_work(&relay, &e).await.ok()
    } else {
        None
    };
    let result = if working.is_some() && e.live(&relay) {
        e.phase(prior);
        work.await
    } else {
        Err(anyhow::anyhow!("queued transfer unavailable"))
    };
    if result.is_err() {
        let prior = e.state.lock().unwrap().phase;
        let terminal = if prior == "finishing" {
            "commit_uncertain"
        } else if e.cancelled.load(Ordering::Acquire) {
            "cancelled"
        } else {
            "failed"
        };
        if prior != "finishing" {
            e.phase("cancelling");
        }
        cleanup(&relay, &e).await;
        e.phase(terminal);
        audit_transfer(&relay, &e, "failed_or_cancelled");
    } else {
        audit_transfer(&relay, &e, "completed")
    }
    drop(working);
    drop(guards);
}
// The direct listener descriptor comes only from the already-authenticated
// source. Both native peers independently check the LAN interface, exact
// transfer IDs, pinned ephemeral certificate and single-use secret.
fn direct_state(result: Res, size: u64) -> Result<(DirectStatus, u64)> {
    let Res::DirectState { state, offset } = result else {
        anyhow::bail!("invalid direct transfer response")
    };
    ensure!(offset <= size, "invalid direct transfer offset");
    Ok((state, offset))
}
async fn attempt_direct(
    relay: &Relay,
    e: &Arc<Entry>,
    source: &Endpoint,
    sink: &Endpoint,
    size: u64,
) -> Result<()> {
    let key = secret();
    let Res::DirectOffered { endpoint } = step(
        relay,
        e,
        source,
        Op::DirectListen {
            peer_device_id: sink.stamp.device_id(),
            secret: key.clone(),
        },
    )
    .await?
    else {
        anyhow::bail!("direct route unavailable")
    };
    ensure!(endpoint.valid(), "invalid direct endpoint");
    let _ = direct_state(
        step(
            relay,
            e,
            sink,
            Op::DirectConnect {
                peer_device_id: source.stamp.device_id(),
                secret: key,
                endpoint,
            },
        )
        .await?,
        size,
    )?;
    let mut progressed = Instant::now();
    let mut last = 0;
    loop {
        let (a, b) = tokio::join!(
            step(relay, e, source, Op::DirectStatus),
            step(relay, e, sink, Op::DirectStatus)
        );
        let (sa, oa) = direct_state(a?, size)?;
        let (sb, ob) = direct_state(b?, size)?;
        if sa == DirectStatus::Complete && sb == DirectStatus::Complete {
            ensure!(oa == size && ob == size, "direct size mismatch");
            e.progress(size);
            return Ok(());
        }
        ensure!(
            !matches!(sa, DirectStatus::Failed | DirectStatus::Cancelled)
                && !matches!(sb, DirectStatus::Failed | DirectStatus::Cancelled),
            "direct path unavailable"
        );
        if ob > last {
            last = ob;
            progressed = Instant::now();
            e.progress(ob)
        }
        ensure!(
            progressed.elapsed() < Duration::from_secs(10),
            "direct path stalled"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}
async fn abort_direct(
    relay: &Relay,
    e: &Arc<Entry>,
    source: &Endpoint,
    sink: &Endpoint,
    size: u64,
    sha: &str,
) -> Result<u64> {
    let (a, b) = tokio::join!(
        step(relay, e, source, Op::DirectAbort),
        step(relay, e, sink, Op::DirectAbort)
    );
    for result in [a?, b?] {
        let (state, _) = direct_state(result, size)?;
        ensure!(
            matches!(
                state,
                DirectStatus::Cancelled | DirectStatus::Failed | DirectStatus::Complete
            ),
            "direct cleanup unconfirmed"
        );
    }
    let (a, b) = tokio::join!(
        step(relay, e, source, Op::Status),
        step(relay, e, sink, Op::Status)
    );
    let mut destination_offset = 0;
    for (v, role) in [
        (a?, FileTransferRole::Source),
        (b?, FileTransferRole::Destination),
    ] {
        let Res::Status {
            role: r,
            size: n,
            sha256,
            offset,
            state,
        } = v
        else {
            anyhow::bail!("direct fallback state unavailable")
        };
        ensure!(
            r == role
                && n == size
                && sha256 == sha
                && offset <= size
                && state == FileTransferState::Active,
            "direct fallback state mismatch"
        );
        if role == FileTransferRole::Destination {
            destination_offset = offset
        }
    }
    Ok(destination_offset)
}
async fn copy_worker(
    relay: &Relay,
    e: &Arc<Entry>,
    source: String,
    dest: String,
    overwrite: bool,
) -> Result<()> {
    let source_ep = &e.endpoints[0];
    let sink_ep = &e.endpoints[1];
    let (size, sha) = open_source(relay, e, source_ep, source).await?;
    open_sink(relay, e, sink_ep, dest, size, &sha, overwrite).await?;
    e.phase("transferring");
    let mut offset = 0;
    let mut hash = Sha256::new();
    if source_ep.direct && sink_ep.direct && size > 0 {
        e.state.lock().unwrap().transport = "direct";
        if attempt_direct(relay, e, source_ep, sink_ep, size)
            .await
            .is_ok()
        {
            finish(relay, e, source_ep, size, &sha, false).await?;
            finish(relay, e, sink_ep, size, &sha, true).await?;
            let _ = e.finish_native();
            e.phase("completed");
            return Ok(());
        }
        // Never retry or switch channels after an uncertain native commit.
        // Direct only stages; require BOTH exact terminal aborts and current
        // staged offset before using relay from that exact position.
        offset = abort_direct(relay, e, source_ep, sink_ep, size, &sha).await?;
        e.state.lock().unwrap().transport = "relay_fallback";
        e.progress(offset);
    }
    let start_offset = offset;
    let mut pending = if offset < size {
        Some(read_data(relay, e, source_ep, offset, size).await?)
    } else {
        None
    };
    while let Some(b) = pending {
        let next = offset + b.len() as u64;
        hash.update(&b);
        // One in-flight operation per peer; read N+1 concurrently with
        // write N. Exactly two raw chunks, no file-sized memory or disk.
        if next < size {
            let (written, read) = tokio::join!(
                write_data(relay, e, sink_ep, offset, b),
                read_data(relay, e, source_ep, next, size)
            );
            written?;
            pending = Some(read?);
        } else {
            write_data(relay, e, sink_ep, offset, b).await?;
            pending = None
        }
        offset = next;
        e.progress(offset);
    }
    // If direct already staged a prefix, both native endpoints independently
    // validate the full pinned SHA/size at finish; no full-file reread on Cloud.
    if start_offset == 0 {
        ensure!(
            format!("{:x}", hash.finalize()) == sha,
            "source digest mismatch"
        );
    }
    finish(relay, e, source_ep, size, &sha, false).await?;
    finish(relay, e, sink_ep, size, &sha, true).await?;
    let _ = e.finish_native();
    e.phase("completed");
    Ok(())
}
async fn install_spool(
    relay: &Relay,
    e: &Arc<Entry>,
    mut spool: Spool,
    path: String,
    overwrite: bool,
) -> Result<()> {
    let size = spool.size;
    let sha = spool.sha256();
    e.size(size, &sha);
    spool.rewind()?;
    let ep = &e.endpoints[0];
    open_sink(relay, e, ep, path, size, &sha, overwrite).await?;
    e.phase("transferring");
    e.progress(0);
    let mut offset = 0;
    while offset < size {
        let chunk = spool.chunk(CHUNK)?;
        ensure!(!chunk.is_empty(), "temporary file interrupted");
        let len = chunk.len() as u64;
        write_data(relay, e, ep, offset, chunk).await?;
        offset += len;
        e.progress(offset);
    }
    finish(relay, e, ep, size, &sha, true).await?;
    let _ = e.finish_native();
    e.phase("completed");
    Ok(())
}
async fn download_worker(relay: &Relay, e: &Arc<Entry>, source: String) -> Result<()> {
    let ep = &e.endpoints[0];
    let (size, sha) = open_source(relay, e, ep, source).await?;
    ensure!(
        size <= e.max_bytes(),
        "file exceeds peer or OS offset limit"
    );
    let mut spool = Spool::create(e.max_bytes())?;
    e.phase("transferring");
    while spool.size < size {
        let chunk = read_data(relay, e, ep, spool.size, size).await?;
        spool.append(&chunk)?;
        e.progress(spool.size);
    }
    ensure!(spool.sha256() == sha, "source digest mismatch");
    finish(relay, e, ep, size, &sha, false).await?;
    ensure!(
        e.finish_native() && e.live(relay),
        "transfer authority changed"
    );
    let mut s = e.state.lock().unwrap();
    s.spool = Some(Arc::new(Mutex::new(Some(spool))));
    s.phase = "ready";
    e.ready_capability();
    Ok(())
}
fn exact_id(a: &Value, key: &str) -> Option<Uuid> {
    a.get(key)?
        .as_str()?
        .parse::<Uuid>()
        .ok()
        .filter(|id| !id.is_nil())
}
fn path_arg(a: &Value, key: &str) -> Option<String> {
    a.get(key)?
        .as_str()
        .filter(|p| !p.is_empty() && p.len() <= 4096 && !p.chars().any(|c| c.is_control()))
        .map(str::to_owned)
}
fn safe_name(raw: &str) -> String {
    let n: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(120)
        .collect();
    if n.is_empty() || n == "." || n == ".." {
        String::from("download.bin")
    } else {
        n
    }
}
fn overwrite_arg(a: &Value) -> Option<bool> {
    a.get("overwrite").map_or(Some(false), Value::as_bool)
}
fn fields(a: &Value, allowed: &[&str]) -> bool {
    a.as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}
fn result(v: Value) -> Value {
    ok(v.to_string())
}
fn https_origin(relay: &Relay) -> Option<&str> {
    relay
        .admin_session
        .as_ref()
        .map(|(o, _)| o.as_str())
        .filter(|o| o.starts_with("https://"))
}
pub(super) fn is_tool(name: &str) -> bool {
    matches!(
        name,
        "upload_attachment"
            | "prepare_file_upload"
            | "download_device_file"
            | "copy_device_file"
            | "file_transfer_status"
            | "cancel_file_transfer"
    )
}
fn props_path() -> Value {
    json!({"type":"string","description":"Absolute native path on selected device"})
}
pub(super) fn tools() -> Vec<Tool> {
    let mut upload = tool(
        "upload_attachment",
        "Transfer a user-selected ChatGPT file to an authorized device. Existing destination is never overwritten.",
        json!({"deviceId":{"type":"string"},"path":props_path(),"overwrite":{"type":"boolean","default":false},"file":{"type":"object","properties":{"download_url":{"type":"string"},"file_id":{"type":"string"},"mime_type":{"type":"string"},"file_name":{"type":"string"}},"required":["download_url","file_id"],"additionalProperties":false}}),
        vec!["deviceId", "path", "file"],
    );
    // Ensure OpenAI file input metadata is serialized as the descriptor's
    // _meta field; use exact JSON conversion rather than a private schema.
    let mut encoded = serde_json::to_value(&upload).expect("static transfer descriptor");
    encoded["_meta"] = json!({"openai/fileParams":["file"]});
    upload = serde_json::from_value(encoded).expect("valid transfer descriptor");
    vec![
        upload,
        tool(
            "prepare_file_upload",
            "Prepare a short-lived one-file HTTPS upload grant for a local MCP client; call file_transfer_status afterwards.",
            json!({"deviceId":{"type":"string"},"path":props_path(),"overwrite":{"type":"boolean","default":false}}),
            vec!["deviceId", "path"],
        ),
        tool(
            "download_device_file",
            "Prepare a short-lived authenticated HTTPS download link for a file. Use file_transfer_status until ready; link requires current account login, or the returned one-file HTTP capability.",
            json!({"deviceId":{"type":"string"},"path":props_path(),"filename":{"type":"string"}}),
            vec!["deviceId", "path"],
        ),
        tool(
            "copy_device_file",
            "Copy one file between two authorized online devices without altering the source; inspect status and integrity when done.",
            json!({"sourceDeviceId":{"type":"string"},"sourcePath":props_path(),"destinationDeviceId":{"type":"string"},"destinationPath":props_path(),"overwrite":{"type":"boolean","default":false}}),
            vec![
                "sourceDeviceId",
                "sourcePath",
                "destinationDeviceId",
                "destinationPath",
            ],
        ),
        tool(
            "file_transfer_status",
            "Inspect only a transfer created by this exact OAuth account and grant family.",
            json!({"transferId":{"type":"string"}}),
            vec!["transferId"],
        ),
        tool(
            "cancel_file_transfer",
            "Cancel this transfer and discard uncommitted scratch data. Does not delete a completed destination.",
            json!({"transferId":{"type":"string"}}),
            vec!["transferId"],
        ),
    ]
}
pub(super) async fn call(relay: &Relay, grant: TransferGrant, name: &str, a: Value) -> Value {
    let Some(origin) = https_origin(relay).map(str::to_owned) else {
        return fail("file transfer requires named HTTPS Cloud");
    };
    if matches!(name, "file_transfer_status" | "cancel_file_transfer") {
        let Some(id) = exact_id(&a, "transferId").filter(|_| fields(&a, &["transferId"])) else {
            return fail("invalid transfer ID");
        };
        let Some(e) =
            relay.transfer_entry(id).filter(|e| {
                e.grant == grant
                    && relay.pairing_issuer.as_ref().and_then(|issuer| {
                        issuer.with_transfer_grant(&e.grant, || true).ok().flatten()
                    }) == Some(true)
            })
        else {
            return fail("transfer unavailable");
        };
        if !e.live(relay) && !e.cancelled.load(Ordering::Acquire) {
            let mut state = e.state.lock().unwrap();
            if matches!(state.phase, "waiting_upload" | "ready") {
                e.cancel();
                state.upload_target = None;
                state.upload_spool = None;
                state.clear_download();
                state.phase = "authorization_lost";
            }
        }
        if name == "cancel_file_transfer" {
            let mut state = e.state.lock().unwrap();
            if state.phase == "ready" {
                e.cancel();
                state.clear_download();
                state.phase = "cancelled";
            } else if state.active() {
                e.cancel();
                state.upload_spool = None;
                state.upload_target = None;
                // Before native dispatch, cancellation simply invalidates
                // intake; active worker performs exact native cleanup itself.
                if matches!(state.phase, "waiting_upload" | "receiving") {
                    state.phase = "cancelled";
                } else if state.phase != "finishing" {
                    state.phase = "cancelling";
                }
            }
        }
        let mut status = e.status();
        if status["phase"] == "queued" && name == "file_transfer_status" && e.live(relay) {
            // An exact authenticated caller still waiting is real demand;
            // a raw link or background heartbeat cannot keep a queue alive.
            e.advance();
        }
        if status["phase"] == "ready" && e.live(relay) {
            let url = format!("{origin}/file-transfer/download/{id}");
            status["download_url"] = json!(url);
            if let Some(key) = e.renew_ready() {
                status["authorization_header"] = json!(format!("AICTransfer {key}"));
                status["expires_in_seconds"] = json!(IDLE_LEASE.as_secs());
            }
            let mut reply = result(status);
            let state = e.state.lock().unwrap();
            if let Some(content) = reply["content"].as_array_mut() {
                content.push(json!({"type":"resource_link","uri":url,"name":state.filename,"mimeType":"application/octet-stream","size":state.size}));
            }
            return reply;
        }
        return result(status);
    }
    let Some(overwrite) = overwrite_arg(&a) else {
        return fail("invalid overwrite flag");
    };
    if overwrite {
        return fail(
            "overwrite is not supported by this safety-preserving native transfer; choose a new destination path",
        );
    }
    if name == "copy_device_file" {
        if !fields(
            &a,
            &[
                "sourceDeviceId",
                "sourcePath",
                "destinationDeviceId",
                "destinationPath",
                "overwrite",
            ],
        ) {
            return fail("invalid transfer arguments");
        }
        let Some(source) =
            exact_id(&a, "sourceDeviceId").and_then(|id| relay.transfer_endpoint(&grant, id))
        else {
            return fail("source device does not support this transfer");
        };
        let Some(dest) =
            exact_id(&a, "destinationDeviceId").and_then(|id| relay.transfer_endpoint(&grant, id))
        else {
            return fail("destination device does not support this transfer");
        };
        let (Some(src), Some(dst)) = (path_arg(&a, "sourcePath"), path_arg(&a, "destinationPath"))
        else {
            return fail("invalid native paths");
        };
        let Ok((e, _)) = relay.reserve_transfer(
            grant,
            vec![source, dest],
            "preparing",
            "download.bin".into(),
        ) else {
            return fail("transfer capacity or authority unavailable");
        };
        let (r, entry) = (relay.clone(), e.clone());
        tokio::spawn(async move {
            run(
                r.clone(),
                entry.clone(),
                copy_worker(&r, &entry, src, dst, overwrite),
            )
            .await
        });
        return result(e.status());
    }
    let Some(ep) = exact_id(&a, "deviceId").and_then(|id| relay.transfer_endpoint(&grant, id))
    else {
        return fail("device does not support this transfer");
    };
    let Some(path) = path_arg(&a, "path") else {
        return fail("invalid native path");
    };
    match name {
        "upload_attachment" => {
            if !fields(&a, &["deviceId", "path", "overwrite", "file"]) {
                return fail("invalid attachment arguments");
            }
            let Some(file) = a
                .get("file")
                .filter(|v| fields(v, &["download_url", "file_id", "mime_type", "file_name"]))
            else {
                return fail("invalid attachment");
            };
            if !file
                .get("file_id")
                .and_then(Value::as_str)
                .is_some_and(|id| {
                    !id.is_empty() && id.len() <= 512 && !id.chars().any(|c| c.is_control())
                })
            {
                return fail("invalid file reference");
            }
            if ["mime_type", "file_name"].iter().any(|k| {
                file.get(k).is_some_and(|v| {
                    !v.as_str()
                        .is_some_and(|s| s.len() <= 512 && !s.chars().any(|c| c.is_control()))
                })
            }) {
                return fail("invalid attachment metadata");
            }
            let raw_url = file.get("download_url").and_then(Value::as_str);
            let Some(url) = raw_url
                .filter(|u| attachment::trusted_url(u).is_some())
                .map(str::to_owned)
            else {
                return fail(&attachment::provider_rejection(raw_url));
            };
            let Ok((e, _)) =
                relay.reserve_transfer(grant, vec![ep], "receiving", "download.bin".into())
            else {
                return fail("transfer capacity or authority unavailable");
            };
            let (r, entry) = (relay.clone(), e.clone());
            tokio::spawn(async move {
                run(r.clone(), entry.clone(), async {
                    let spool = attachment::fetch(
                        &url,
                        entry.max_bytes(),
                        || entry.live(&r),
                        |n| entry.progress(n),
                    )
                    .await?;
                    install_spool(&r, &entry, spool, path, overwrite).await
                })
                .await
            });
            result(e.status())
        }
        "prepare_file_upload" => {
            if !fields(&a, &["deviceId", "path", "overwrite"]) {
                return fail("invalid upload arguments");
            }
            let Ok((e, key)) =
                relay.reserve_transfer(grant, vec![ep], "waiting_upload", "download.bin".into())
            else {
                return fail("transfer capacity or authority unavailable");
            };
            // Native destination is held only in this exact one-file entry,
            // not accepted back from the HTTP data sender.
            let mut s = e.state.lock().unwrap();
            s.upload_target = Some((path, overwrite));
            drop(s);
            result(
                json!({"transfer_id":e.id,"phase":"waiting_upload","upload_url":format!("{origin}/file-transfer/upload/{}",e.id),"authorization_header":format!("AICTransfer {key}"),"expires_in_seconds":IDLE_LEASE.as_secs(),"max_bytes":e.max_bytes(),"max_request_bytes":HTTP_REQUEST_MAX,"method":"POST","content_type":"application/octet-stream"}),
            )
        }
        "download_device_file" => {
            if !fields(&a, &["deviceId", "path", "filename"]) {
                return fail("invalid download arguments");
            }
            let filename = safe_name(
                a.get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| path.rsplit(['/', '\\']).next().unwrap_or("download.bin")),
            );
            let Ok((e, key)) = relay.reserve_transfer(grant, vec![ep], "preparing", filename)
            else {
                return fail("transfer capacity or authority unavailable");
            };
            let (r, entry) = (relay.clone(), e.clone());
            tokio::spawn(async move {
                run(r.clone(), entry.clone(), download_worker(&r, &entry, path)).await
            });
            result(
                json!({"transfer_id":e.id,"phase":"preparing","download_url":format!("{origin}/file-transfer/download/{}",e.id),"authorization_header":format!("AICTransfer {key}"),"expires_in_seconds":IDLE_LEASE.as_secs(),"note":"Wait for ready, then use authenticated browser or exact HTTP authorization header."}),
            )
        }
        _ => fail("file transfer operation unavailable"),
    }
}
fn entry_capability(e: &Entry, h: &HeaderMap) -> bool {
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("AICTransfer "))
        .is_some_and(|k| {
            crate::wire::canonical_device_secret(k)
                && e.capability.lock().unwrap().matches(k, Instant::now())
        })
        && values.next().is_none()
}
fn private_response(mut r: Response) -> Response {
    for (key, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        r.headers_mut().insert(key, HeaderValue::from_static(value));
    }
    r
}
fn http_error(code: StatusCode) -> Response {
    private_response(code.into_response())
}
// Range requests are deliberately one contiguous interval. No range may
// reopen a consumed grant, skip a byte, change total size, or select a path.
fn upload_range(h: &HeaderMap, max_bytes: u64) -> Option<Option<(u64, u64, u64)>> {
    let mut values = h.get_all(header::CONTENT_RANGE).iter();
    let Some(value) = values.next() else {
        return Some(None);
    };
    if values.next().is_some() {
        return None;
    }
    let (range, total) = value
        .to_str()
        .ok()?
        .strip_prefix("bytes ")?
        .split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end, total) = (
        start.parse::<u64>().ok()?,
        end.parse::<u64>().ok()?,
        total.parse::<u64>().ok()?,
    );
    (start <= end && end < total && total <= max_bytes).then_some(Some((start, end + 1, total)))
}
fn download_range(h: &HeaderMap, size: u64) -> Option<(u64, u64, bool)> {
    let mut values = h.get_all(header::RANGE).iter();
    let Some(value) = values.next() else {
        return Some((0, size, false));
    };
    if values.next().is_some() {
        return None;
    }
    let (start, end) = value
        .to_str()
        .ok()?
        .strip_prefix("bytes=")?
        .split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = if end.is_empty() {
        size
    } else {
        end.parse::<u64>().ok()?.checked_add(1)?.min(size)
    };
    (start < end && end <= size).then_some((start, end, true))
}
async fn http_upload(
    State(relay): State<Relay>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    body: Body,
) -> Response {
    let Some(e) = relay
        .transfer_entry(id)
        .filter(|e| entry_capability(e, &h) && e.live(&relay))
    else {
        return http_error(StatusCode::NOT_FOUND);
    };
    if h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) != Some("application/octet-stream")
    {
        return http_error(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Some(range) = upload_range(&h, e.max_bytes()) else {
        return http_error(StatusCode::BAD_REQUEST);
    };
    let length = h
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if length.is_some_and(|n| n > HTTP_REQUEST_MAX)
        || range.is_some_and(|(start, end, _)| end - start > HTTP_REQUEST_MAX)
    {
        return http_error(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if range.is_some_and(|(start, end, _)| length.is_some_and(|n| n != end - start)) {
        return http_error(StatusCode::BAD_REQUEST);
    }
    let Ok(_working) = relay.file_transfers.memory.reserve(WORKING_BYTES) else {
        return http_error(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (mut spool, limit, total) = {
        let mut s = e.state.lock().unwrap();
        if s.phase != "waiting_upload" || s.upload_target.is_none() {
            return http_error(StatusCode::CONFLICT);
        }
        let offset = s.upload_spool.as_ref().map_or(0, |p| p.size);
        let (limit, total) = match range {
            Some((start, end, total))
                if start == offset && s.upload_total.is_none_or(|n| n == total) =>
            {
                (end, Some(total))
            }
            None if offset == 0 && s.upload_total.is_none() => {
                (length.unwrap_or(HTTP_REQUEST_MAX), length)
            }
            _ => return http_error(StatusCode::CONFLICT),
        };
        let spool = match s.upload_spool.take() {
            Some(p) => p,
            None => match Spool::create(e.max_bytes()) {
                Ok(p) => p,
                Err(_) => return http_error(StatusCode::SERVICE_UNAVAILABLE),
            },
        };
        s.upload_total = range.map(|(_, _, total)| total);
        s.phase = "receiving";
        (spool, limit, total)
    };
    let checkpoint = spool.checkpoint();
    let start = spool.size;
    let mut stream = body.into_data_stream();
    let receive = async {
        loop {
            ensure!(e.live(&relay), "transfer authority changed");
            let next = tokio::select! {
                biased;
                _ = e.cancel_notify.notified() => anyhow::bail!("upload cancelled"),
                item = tokio::time::timeout_at(tokio::time::Instant::from_std(e.deadline()), stream.next()) => item.map_err(|_| anyhow::anyhow!("upload interrupted"))?,
            };
            let Some(chunk) = next else { break };
            let chunk = chunk.map_err(|_| anyhow::anyhow!("upload interrupted"))?;
            ensure!(e.live(&relay), "transfer authority changed");
            ensure!(spool.size.checked_add(chunk.len() as u64).is_some_and(|n| n <= limit), "upload exceeds declared range");
            spool.append(&chunk)?;
            e.progress(spool.size);
            if !chunk.is_empty() {
                e.touch_upload();
            }
        }
        ensure!(range.is_none() && length.is_none() || spool.size == limit, "truncated upload");
        ensure!(e.live(&relay), "transfer authority changed");
        Ok::<(), anyhow::Error>(())
    }.await;
    if receive.is_err() {
        let resumable = spool.rollback(checkpoint).is_ok() && e.live(&relay);
        let mut state = e.state.lock().unwrap();
        if resumable && !e.cancelled.load(Ordering::Acquire) {
            state.upload_spool = Some(spool);
            state.offset = start;
            state.phase = "waiting_upload";
        } else {
            state.phase = if e.cancelled.load(Ordering::Acquire) {
                "cancelled"
            } else {
                "failed"
            };
        }
        return http_error(StatusCode::BAD_REQUEST);
    }
    let received = spool.size;
    let complete = total.is_none_or(|n| n == received);
    let target = {
        let mut state = e.state.lock().unwrap();
        if e.cancelled.load(Ordering::Acquire) || e.deadline() <= Instant::now() {
            state.phase = "cancelled";
            return http_error(StatusCode::NOT_FOUND);
        }
        if !complete {
            state.upload_spool = Some(spool);
            state.offset = received;
            state.phase = "waiting_upload";
            return private_response((StatusCode::ACCEPTED, Json(json!({"accepted":true,"transfer_id":id,"offset":received,"complete":false}))).into_response());
        }
        let Some(target) = state.upload_target.take() else {
            return http_error(StatusCode::CONFLICT);
        };
        target
    };
    let (r, entry) = (relay.clone(), e.clone());
    tokio::spawn(async move {
        run(
            r.clone(),
            entry.clone(),
            install_spool(&r, &entry, spool, target.0, target.1),
        )
        .await
    });
    private_response(
        (
            StatusCode::ACCEPTED,
            Json(json!({"accepted":true,"transfer_id":id,"offset":received,"complete":true})),
        )
            .into_response(),
    )
}
async fn http_download(State(relay): State<Relay>, Path(id): Path<Uuid>, h: HeaderMap) -> Response {
    let Some(e) = relay.transfer_entry(id).filter(|e| {
        (relay.admin_get(&h) == Some(Scope::Tenant(e.grant.account)) || entry_capability(e, &h))
            && e.live(&relay)
    }) else {
        return http_error(StatusCode::NOT_FOUND);
    };
    let (spool, name) = {
        let s = e.state.lock().unwrap();
        if s.phase != "ready" {
            return http_error(StatusCode::CONFLICT);
        }
        let Some(p) = s.spool.clone() else {
            return http_error(StatusCode::NOT_FOUND);
        };
        (p, s.filename.clone())
    };
    let size = {
        let guard = spool.lock().unwrap_or_else(|p| p.into_inner());
        let Some(p) = guard.as_ref() else {
            return http_error(StatusCode::NOT_FOUND);
        };
        p.size
    };
    let Some((start, end, partial)) = download_range(&h, size) else {
        let mut r = http_error(StatusCode::RANGE_NOT_SATISFIABLE);
        r.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes */{size}")).unwrap(),
        );
        return r;
    };
    let Ok(working) = relay.file_transfers.memory.reserve(WORKING_BYTES) else {
        return http_error(StatusCode::SERVICE_UNAVAILABLE);
    };
    let stream = futures_util::stream::unfold(
        (relay, e, spool, start, working),
        move |(r, e, p, offset, working)| async move {
            if offset >= end {
                return None;
            }
            if !e.live(&r) {
                return Some((
                    Err::<bytes::Bytes, _>(std::io::Error::other("authorization changed")),
                    (r, e, p, u64::MAX, working),
                ));
            }
            let count = (end - offset).min(CHUNK as u64) as usize;
            let file = p.clone();
            let read = tokio::task::spawn_blocking(move || {
                let mut bytes = vec![0; count];
                let guard = file
                    .lock()
                    .map_err(|_| std::io::Error::other("download unavailable"))?;
                let spool = guard
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("download unavailable"))?;
                spool.file.read_exact_at(&mut bytes, offset)?;
                Ok::<_, std::io::Error>(bytes::Bytes::from(bytes))
            })
            .await;
            if !e.live(&r) {
                return Some((
                    Err(std::io::Error::other("authorization changed")),
                    (r, e, p, u64::MAX, working),
                ));
            }
            match read {
                Ok(Ok(bytes)) => {
                    e.advance();
                    Some((Ok(bytes), (r, e, p, offset + count as u64, working)))
                }
                _ => Some((
                    Err(std::io::Error::other("download interrupted")),
                    (r, e, p, u64::MAX, working),
                )),
            }
        },
    );
    let mut response = Body::from_stream(stream).into_response();
    if partial {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        response.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{}/{size}", end - 1)).unwrap(),
        );
    }
    response
        .headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&(end - start).to_string()).unwrap(),
    );
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")).unwrap(),
    );
    private_response(response)
}
pub(super) fn routes() -> Router<Relay> {
    Router::new()
        .route("/file-transfer/upload/{id}", post(http_upload))
        .route(
            "/file-transfer/download/{id}",
            get(http_download).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_negotiation_and_native_attachment_schema() {
        let mut h = HeaderMap::new();
        h.insert(
            FILE_TRANSFER_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_VERSION),
        );
        assert!(!negotiated(&h));
        h.insert(
            FILE_TRANSFER_BINARY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_BINARY_VERSION),
        );
        assert!(negotiated(&h));
        h.append(
            FILE_TRANSFER_BINARY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_BINARY_VERSION),
        );
        assert!(!negotiated(&h));
        let tools = tools();
        let upload = serde_json::to_value(&tools[0]).unwrap();
        assert_eq!(upload["_meta"]["openai/fileParams"], json!(["file"]));
        let props = &upload["inputSchema"]["properties"]["file"];
        assert_eq!(props["required"], json!(["download_url", "file_id"]));
        assert_eq!(props["properties"].as_object().unwrap().len(), 4);
    }
    #[test]
    fn cancel_closes_download_even_with_stalled_http_handle() {
        let mut spool = Spool::create(STREAM_MAX).unwrap();
        spool.append(b"synthetic").unwrap();
        let shared = Arc::new(Mutex::new(Some(spool)));
        let stalled = shared.clone();
        let mut state = TransferState {
            phase: "ready",
            offset: 9,
            size: Some(9),
            sha: None,
            transport: "relay",
            spool: Some(shared),
            filename: "fixture.bin".into(),
            upload_target: None,
            upload_spool: None,
            upload_total: None,
        };
        state.clear_download();
        assert!(state.spool.is_none());
        assert!(stalled.lock().unwrap().is_none());
    }
    #[test]
    fn expiry_closes_stalled_file_even_after_registry_prune() {
        let mut spool = Spool::create(STREAM_MAX).unwrap();
        spool.append(b"synthetic").unwrap();
        let stalled = Arc::new(Mutex::new(Some(spool)));
        let entry = Arc::new(Entry {
            id: Uuid::new_v4(),
            grant: TransferGrant {
                account: AccountId::from_db(&Uuid::new_v4().to_string()).unwrap(),
                client_id: "synthetic".into(),
                family: Uuid::new_v4(),
            },
            endpoints: Vec::new(),
            lease: Mutex::new(Lease::new(Instant::now())),
            capability: Mutex::new(Capability::new(&secret())),
            native_started: AtomicBool::new(false),
            _metadata: Arc::new(MemoryBudget::default())
                .reserve(METADATA_BYTES)
                .unwrap(),
            cancelled: AtomicBool::new(false),
            cancel_notify: tokio::sync::Notify::new(),
            state: Mutex::new(TransferState {
                phase: "ready",
                offset: 9,
                size: Some(9),
                sha: None,
                transport: "relay",
                spool: Some(stalled.clone()),
                filename: "fixture.bin".into(),
                upload_target: None,
                upload_spool: None,
                upload_total: None,
            }),
        });
        let store = TransferStore::default();
        store
            .entries
            .lock()
            .unwrap()
            .insert(entry.id, entry.clone());
        store.entries.lock().unwrap().remove(&entry.id);
        expire_entry(&store, &entry);
        assert!(entry.cancelled.load(Ordering::Acquire));
        assert!(entry.state.lock().unwrap().spool.is_none());
        assert!(stalled.lock().unwrap().is_none());
    }
    #[test]
    fn exact_ranges_reject_gaps_duplicates_overflows_and_bad_filename() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-4/10"),
        );
        assert_eq!(upload_range(&h, STREAM_MAX), Some(Some((0, 5, 10))));
        h.append(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 0-4/10"),
        );
        assert_eq!(upload_range(&h, STREAM_MAX), None);
        h.clear();
        for bad in [
            "bytes 0-10/10",
            "bytes 5-4/10",
            "bytes 0-1/1073741825",
            "bytes 0-1/*",
            "bytes 0-1/0",
        ] {
            h.insert(header::CONTENT_RANGE, HeaderValue::from_static(bad));
            assert_eq!(upload_range(&h, STREAM_MAX), None);
        }
        h.clear();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=5-"));
        assert_eq!(download_range(&h, 10), Some((5, 10, true)));
        h.insert(header::RANGE, HeaderValue::from_static("bytes=10-"));
        assert_eq!(download_range(&h, 10), None);
        h.insert(header::RANGE, HeaderValue::from_static("bytes=0-1,5-6"));
        assert_eq!(download_range(&h, 10), None);
        assert_eq!(safe_name(".."), "download.bin");
        assert!(!safe_name("foo\r\nbar").contains(['\r', '\n']));
    }
}
