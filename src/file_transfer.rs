//! Short-lived same-account file transfer coordinator. No arbitrary URLs,
//! filesystem paths, or peer addresses are accepted by Cloud data routes.
use super::*;
use anyhow::Context;
#[path = "file_transfer_attachment.rs"]
mod attachment;
use crate::oauth_issuer::TransferGrant;
use crate::resources;
use crate::shared_spaces::{MemberDeviceAccess, SharedSpaces};
use crate::storage::cluster_forward::SharedRouteProof;
use crate::storage::cluster_runtime::{CopyEndpoint, CopyPairAuthority, ExactCopyEndpoint};
use crate::wire::{
    DIRECT_FILE_TRANSFER_HEADER, DIRECT_FILE_TRANSFER_VERSION, DirectStatus,
    FILE_TRANSFER_BINARY_HEADER, FILE_TRANSFER_BINARY_VERSION, FILE_TRANSFER_CAPACITY_HEADER,
    FILE_TRANSFER_CAPACITY_VERSION, FILE_TRANSFER_HEADER, FILE_TRANSFER_MAX_NATIVE_BYTES,
    FILE_TRANSFER_VERSION, FileTransferBinaryChunk, FileTransferBinaryKind, FileTransferContext,
    FileTransferErrorCode, FileTransferOperation as Op, FileTransferProgress, FileTransferRequest,
    FileTransferResponse, FileTransferResult as Res, FileTransferRole, FileTransferState,
    PUBLIC_DIRECT_FILE_TRANSFER_HEADER, PUBLIC_DIRECT_FILE_TRANSFER_VERSION,
    public_direct_addresses, public_direct_ip,
};
use ai_commander_protocol::{
    runtime_family::{FamilyStamp, RuntimeFamilyAuthority},
    shared_file_transfer::{
        SHARED_FILE_TRANSFER_HEADER, SHARED_FILE_TRANSFER_VERSION,
        SHARED_TRANSFER_CONTROL_MAX_FRAME, SharedTransferBinaryChunk, SharedTransferBinding,
        SharedTransferFrame, parse_shared_transfer_frame,
    },
};
use attachment::Spool;
#[path = "cluster_copy.rs"]
mod cluster_copy;
use axum::{
    body::Body,
    extract::Path,
    http::{HeaderValue, header},
};
use futures_util::Sink;
use resources::{
    IDLE_LEASE, Lease, METADATA_BYTES, MemoryBudget, MemoryReservation, ScratchSpaceUnavailable,
    WORKING_BYTES,
};
use sha2::{Digest, Sha256};
use std::pin::Pin;
use std::{
    net::IpAddr,
    os::unix::fs::FileExt,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
const CHUNK: usize = 1024 * 1024;
const STREAM_MAX: u64 = 1024 * 1024 * 1024;
const HTTP_REQUEST_MAX: u64 = 32 * 1024 * 1024;
const NATIVE_TIMEOUT: Duration = Duration::from_secs(10);
const HASH_OPERATION_TIMEOUT: Duration = Duration::from_secs(120);
#[derive(Clone)]
pub(super) struct TransferCaller(pub TransferGrant);
#[derive(Clone)]
enum EndpointAuthority {
    Owned,
    Delegated {
        access: MemberDeviceAccess,
        role: FileTransferRole,
        binding_id: Uuid,
    },
}
#[derive(Clone)]
struct Endpoint {
    authority: EndpointAuthority,
    stamp: FullRuntimeStamp,
    cluster_route: Option<crate::storage::ClusterRoute>,
    direct: bool,
    public_ip: Option<IpAddr>,
    extended: bool,
    lock: Arc<tokio::sync::Mutex<()>>,
}
// A transfer's reservation survives between prepare, upload/download requests
// and the native worker. Separate continuations hold the drain open even
// when an expiry/cancel removes its reservation while a handler is running.
enum ClusterTransferWork {
    Standalone,
    Active(crate::storage::ClusterGuard),
    Finished,
}
impl ClusterTransferWork {
    fn hold(&self) -> Result<Option<crate::storage::ClusterGuard>> {
        match self {
            Self::Standalone => Ok(None),
            Self::Active(parent) => parent
                .continue_with(crate::storage::ClusterWork::Transfer)
                .map(Some)
                .context("cluster transfer continuation unavailable"),
            Self::Finished => anyhow::bail!("cluster transfer finished"),
        }
    }

    fn release(&mut self) {
        if matches!(self, Self::Active(_)) {
            *self = Self::Finished;
        }
    }
}
struct Entry {
    id: Uuid,
    grant: TransferGrant,
    endpoints: Vec<Endpoint>,
    remote_copy_pair: Option<CopyPairAuthority>,
    shared_http: bool,
    cluster_work: Mutex<ClusterTransferWork>,
    lease: Mutex<Lease>,
    capability: Mutex<Capability>,
    native_started: AtomicBool,
    usage_started: AtomicBool,
    native_id: OnceLock<Uuid>,
    request_sequence: Arc<AtomicU64>,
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
    failure: Option<&'static str>,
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
        let mut value = json!({"transfer_id":id,"phase":self.phase,"bytes_transferred":self.offset,"size":self.size,"sha256":self.sha,"transport":self.transport,"failure":self.failure});
        let recovery = match self.failure {
            Some("destination_path_not_found") => Some(
                "A required destination path or parent directory was not found. Use authorized get_file_info on the requested parent to check. If confirmed absent, explain the parent from the user's request and ask whether to create it. Use create_directory only after explicit approval, then retry the original transfer. Request a fresh attachment if its reference has expired.",
            ),
            Some("destination_unavailable") => Some(
                "The destination is unavailable; this Agent may not distinguish missing paths, conflicts or permissions. Check the requested parent using authorized get_file_info before suggesting any change.",
            ),
            Some("destination_conflict_or_exists") => Some(
                "The destination conflicts with an existing entry or transfer. Do not overwrite; ask the user for a different destination.",
            ),
            Some("commit_uncertain") => Some(
                "The final commit outcome is unknown. Check the requested destination; do not automatically retry or overwrite.",
            ),
            _ => None,
        };
        if let Some(recovery) = recovery {
            value["failure_recovery"] = json!(recovery);
        }
        value
    }
}
pub(super) struct TransferStore {
    entries: Mutex<HashMap<Uuid, Arc<Entry>>>,
    copy_sinks: Mutex<HashMap<Uuid, Arc<cluster_copy::RemoteSink>>>,
    memory: Arc<MemoryBudget>,
    transfer_sequence: AtomicU64,
    request_sequence: Arc<AtomicU64>,
}
impl TransferStore {
    // A completed upload/copy still has an exact status handle. Do not
    // silently shorten its existing lifetime by stopping the coordinator.
    pub(super) fn live_count(&self) -> Option<usize> {
        let now = Instant::now();
        let entries = self.entries.lock().ok()?;
        let sinks = self.copy_sinks.lock().ok()?;
        Some(entries.values().filter(|e| e.deadline() > now).count() + sinks.len())
    }

    // Admission and owner update share the existing registry -> issuer ->
    // relay lock order. Never hold this guard during a network await.
    pub(super) fn with_device_activity<R>(
        &self,
        device: Uuid,
        f: impl FnOnce(bool) -> R,
    ) -> Option<R> {
        let entries = self.entries.lock().ok()?;
        let sinks = self.copy_sinks.lock().ok()?;
        let active = entries.values().any(|e| {
            e.endpoints.iter().any(|ep| ep.stamp.device_id() == device)
                && e.state.lock().map_or(true, |state| state.active())
        }) || sinks.values().any(|sink| sink.device() == device);
        Some(f(active))
    }
}
impl Default for TransferStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            copy_sinks: Mutex::new(HashMap::new()),
            memory: resources::global_memory_budget(),
            transfer_sequence: AtomicU64::new(0),
            request_sequence: Arc::new(AtomicU64::new(0)),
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
    drop(state);
    entry.release_cluster();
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
#[derive(Debug)]
struct PeerFileLimit;
impl std::fmt::Display for PeerFileLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("file exceeds the current peer or native offset capacity")
    }
}
impl std::error::Error for PeerFileLimit {}

#[derive(Clone, Copy, Debug)]
enum NativeTransferStage {
    SourceOpen,
    DestinationOpen,
    SourceRead,
    DestinationWrite,
    SourceFinish,
    Control,
}
#[derive(Debug)]
struct NativeTransferFailure {
    stage: NativeTransferStage,
    code: FileTransferErrorCode,
}
impl std::fmt::Display for NativeTransferFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No paths, IDs, remote text or credential data may reach diagnostics.
        f.write_str(self.safe_reason())
    }
}
impl std::error::Error for NativeTransferFailure {}
impl NativeTransferFailure {
    fn safe_reason(&self) -> &'static str {
        use FileTransferErrorCode as Code;
        use NativeTransferStage as Stage;
        match (self.stage, self.code) {
            (Stage::SourceOpen, Code::NotFound) => "source_path_not_found",
            (Stage::DestinationOpen, Code::NotFound) => "destination_path_not_found",
            (_, Code::NotFound) => "native_path_or_transfer_not_found",
            (
                Stage::SourceOpen | Stage::SourceRead | Stage::SourceFinish,
                Code::PermissionDenied,
            ) => "source_permission_denied",
            (Stage::DestinationOpen | Stage::DestinationWrite, Code::PermissionDenied) => {
                "destination_permission_denied"
            }
            (_, Code::PermissionDenied) => "native_permission_denied",
            (Stage::DestinationOpen | Stage::DestinationWrite, Code::PendingConflict) => {
                "destination_conflict_or_exists"
            }
            (_, Code::PendingConflict) => "native_transfer_conflict",
            (_, Code::HashMismatch) => "integrity_mismatch",
            (_, Code::OffsetMismatch) => "offset_mismatch",
            (_, Code::LimitExceeded) => "peer_capacity_limit",
            (_, Code::Stale) => "native_transfer_stale",
            (_, Code::Unsupported) => "native_operation_unsupported",
            (_, Code::InvalidRequest) => "native_invalid_request",
            (Stage::DestinationOpen | Stage::DestinationWrite, Code::IoFailure) => {
                "destination_unavailable"
            }
            (Stage::SourceOpen | Stage::SourceRead | Stage::SourceFinish, Code::IoFailure) => {
                "source_unavailable"
            }
            (_, Code::IoFailure) => "native_io_failure",
        }
    }
}
fn native_failure(stage: NativeTransferStage, code: FileTransferErrorCode) -> anyhow::Error {
    if code == FileTransferErrorCode::LimitExceeded {
        PeerFileLimit.into()
    } else {
        NativeTransferFailure { stage, code }.into()
    }
}
fn safe_terminal_failure(
    error: &anyhow::Error,
    terminal: &str,
    authority_live: bool,
) -> Option<&'static str> {
    if terminal == "commit_uncertain" {
        // Even an authenticated error can follow a publish/fsync boundary.
        // Never imply failure-before-commit or encourage a blind retry.
        Some("commit_uncertain")
    } else if terminal == "cancelled" {
        None
    } else if error.is::<ScratchSpaceUnavailable>() {
        Some("insufficient_free_scratch_space")
    } else if error.is::<PeerFileLimit>() {
        Some("peer_capacity_limit")
    } else if let Some(native) = error.downcast_ref::<NativeTransferFailure>() {
        Some(native.safe_reason())
    } else if !authority_live {
        Some("transfer_authority_or_peer_unavailable")
    } else {
        Some("transfer_failed")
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
pub(super) fn capacity_negotiated(h: &HeaderMap) -> bool {
    let mut values = h.get_all(FILE_TRANSFER_CAPACITY_HEADER).iter();
    values
        .next()
        .is_some_and(|v| v.to_str().ok() == Some(FILE_TRANSFER_CAPACITY_VERSION))
        && values.next().is_none()
}
pub(super) fn shared_negotiated(h: &HeaderMap) -> bool {
    if !shared_runtime::enabled() {
        return false;
    }
    let mut values = h.get_all(SHARED_FILE_TRANSFER_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(SHARED_FILE_TRANSFER_VERSION)
        && values.next().is_none()
}
pub(super) fn advertise_shared(response: &mut Response) {
    response.headers_mut().insert(
        SHARED_FILE_TRANSFER_HEADER,
        HeaderValue::from_static(SHARED_FILE_TRANSFER_VERSION),
    );
}
pub(super) fn observed_public_direct_ip(h: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let mut values = h.get_all(PUBLIC_DIRECT_FILE_TRANSFER_HEADER).iter();
    if !values
        .next()
        .is_some_and(|v| v.to_str().ok() == Some(PUBLIC_DIRECT_FILE_TRANSFER_VERSION))
        || values.next().is_some()
    {
        return None;
    }
    // The peer is the actual TLS socket observation from the acceptor;
    // no forwarded header, DNS name, or device-provided address is used.
    public_direct_ip(&peer?.to_string())
}
pub(super) fn advertise(
    response: &mut Response,
    enabled: bool,
    direct: bool,
    extended: bool,
    public: bool,
) {
    if enabled {
        response.headers_mut().insert(
            FILE_TRANSFER_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_VERSION),
        );
        response.headers_mut().insert(
            FILE_TRANSFER_BINARY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_BINARY_VERSION),
        );
        if extended {
            response.headers_mut().insert(
                FILE_TRANSFER_CAPACITY_HEADER,
                HeaderValue::from_static(FILE_TRANSFER_CAPACITY_VERSION),
            );
        }
        if direct {
            response.headers_mut().insert(
                DIRECT_FILE_TRANSFER_HEADER,
                HeaderValue::from_static(DIRECT_FILE_TRANSFER_VERSION),
            );
            if public {
                response.headers_mut().insert(
                    PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
                    HeaderValue::from_static(PUBLIC_DIRECT_FILE_TRANSFER_VERSION),
                );
            }
        }
    }
}
fn next_native_uuid(counter: &AtomicU64) -> Result<Uuid> {
    let prior = counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
        .map_err(|_| anyhow::anyhow!("native transfer sequence exhausted"))?;
    Ok(Uuid::from_u128((prior + 1) as u128))
}
// Raw delegated HTTPS uses separate Bearer and transfer-capability headers.
// Clustered raw HTTP uses an exact metadata-only coordinator and verified
// private TLS data forwarding. Fixture provider URL tests stay isolated.
fn shared_http_enabled() -> bool {
    shared_runtime::raw_http_enabled()
}

fn context(e: &Entry, ep: &Endpoint) -> Result<FileTransferContext> {
    let transfer_id = *e.native_id.get().context("native transfer not scheduled")?;
    let request_id = if ep.extended {
        next_native_uuid(&e.request_sequence)?
    } else {
        Uuid::new_v4()
    };
    Ok(FileTransferContext {
        device_id: ep.stamp.device_id(),
        access_grant: ep.stamp.access_grant().clone(),
        session_generation: ep.stamp.session_generation(),
        transfer_id,
        request_id,
    })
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
        grant: Some(grant.clone()),
        forward_digest: None,
    };
    if device.revoked || !device.wire_ready() || !device.allows(&access) {
        return None;
    }
    let c = device.conn.as_ref()?;
    let stamp = c.runtime.as_ref()?.clone();
    if c.handoff_pending
        || c.scope != access.scope
        || c.generation != stamp.session_generation()
        || device.binding.as_ref()?.access_grant().as_ref() != Some(stamp.access_grant())
    {
        return None;
    }
    Some((
        Endpoint {
            authority: EndpointAuthority::Owned,
            stamp,
            cluster_route: c.cluster_route,
            direct: c.transfer_direct,
            public_ip: c.transfer_public_ip,
            extended: c.transfer_extended,
            lock: c.transfer_lock.clone(),
        },
        c.transfer_queue.as_ref()?.clone(),
    ))
}
/// Select a delegated endpoint only from an existing local receipt. The
/// caller holds the issuer/auth store and relay locks in that order.
fn shared_endpoint(
    i: &Inner,
    access: &MemberDeviceAccess,
    role: FileTransferRole,
) -> Option<Endpoint> {
    let d = i.devices.get(&access.consent.device_id)?;
    let c = d.conn.as_ref()?;
    let stamp = c.runtime.as_ref()?.clone();
    let (_, shared) = shared_runtime::exact_device(i, access.owner, &stamp)?;
    if c.handoff_pending
        || !c.transfer_shared
        || !c.transfer_extended
        || !access
            .consent
            .matches_device(&FamilyStamp::from_stamp(&stamp))
        || !shared.current(&access.consent)
    {
        return None;
    }
    c.transfer_queue.as_ref()?;
    Some(Endpoint {
        authority: EndpointAuthority::Delegated {
            access: access.clone(),
            role,
            binding_id: Uuid::new_v4(),
        },
        stamp,
        cluster_route: c.cluster_route,
        direct: false,
        public_ip: None,
        extended: true,
        lock: c.transfer_lock.clone(),
    })
}
fn resolve_endpoint(
    i: &Inner,
    store: &SharedSpaces<'_>,
    grant: &TransferGrant,
    device: Uuid,
    space: Option<Uuid>,
    role: FileTransferRole,
) -> Result<Option<Endpoint>> {
    if space.is_none() {
        if let Some((owned, _)) = scoped_endpoint(i, grant, device) {
            return Ok(Some(owned));
        }
    }
    if !shared_runtime::enabled() {
        return Ok(None);
    }
    let rows = store.member_device_access(grant.account, Some(device), space)?;
    // Never pick an arbitrary sibling membership for a transfer. The
    // supplied selector is an exact UUID, not an owner-provided identity.
    if rows.len() != 1 {
        return Ok(None);
    }
    Ok(shared_endpoint(i, &rows[0], role))
}
fn exact_queue(
    i: &Inner,
    store: Option<&SharedSpaces<'_>>,
    grant: &TransferGrant,
    ep: &Endpoint,
    cleanup: bool,
) -> Option<mpsc::Sender<TransferDispatch>> {
    match &ep.authority {
        EndpointAuthority::Owned => {
            let (now, q) = scoped_endpoint(i, grant, ep.stamp.device_id())?;
            (now.stamp == ep.stamp && now.cluster_route == ep.cluster_route).then_some(q)
        }
        EndpointAuthority::Delegated { access, .. } => {
            let (device, shared) = shared_runtime::exact_device(i, access.owner, &ep.stamp)?;
            let c = device.conn.as_ref()?;
            if !c.transfer_shared || !c.transfer_extended || c.cluster_route != ep.cluster_route {
                return None;
            }
            if !cleanup {
                let rows = store?
                    .member_device_access(
                        grant.account,
                        Some(ep.stamp.device_id()),
                        Some(access.space.id),
                    )
                    .ok()?;
                if !rows.iter().any(|row| row == access)
                    || !access
                        .consent
                        .matches_device(&FamilyStamp::from_stamp(&ep.stamp))
                    || !shared.current(&access.consent)
                {
                    return None;
                }
            }
            // Only an internal captured Cancel may use cleanup=true. It has
            // the same native transfer ID, binding and physical generation.
            c.transfer_queue.as_ref().cloned()
        }
    }
}
fn all_current(i: &Inner, store: Option<&SharedSpaces<'_>>, e: &Entry) -> bool {
    e.endpoints
        .iter()
        .all(|ep| exact_queue(i, store, &e.grant, ep, false).is_some())
}
impl Entry {
    fn hold_cluster(&self) -> Result<Option<crate::storage::ClusterGuard>> {
        self.cluster_work
            .lock()
            .map_err(|_| anyhow::anyhow!("cluster transfer guard unavailable"))?
            .hold()
    }

    fn release_cluster(&self) {
        self.cluster_work
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .release();
    }

    fn release_cluster_if_terminal(&self) {
        let terminal = {
            let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            !state.active() && state.phase != "ready"
        };
        if terminal {
            self.release_cluster();
        }
    }

    fn delegated(&self) -> bool {
        self.remote_copy_pair.is_some()
            || self
                .endpoints
                .iter()
                .any(|ep| matches!(ep.authority, EndpointAuthority::Delegated { .. }))
    }
    fn shared_http_binding(
        &self,
    ) -> Result<Option<crate::storage::cluster_runtime::SharedHttpBinding>> {
        if !self.shared_http {
            return Ok(None);
        }
        let [ep] = self.endpoints.as_slice() else {
            anyhow::bail!("invalid HTTP transfer endpoint count")
        };
        let EndpointAuthority::Delegated { access, role, .. } = &ep.authority else {
            anyhow::bail!("invalid HTTP transfer authority")
        };
        let Some(route) = ep.cluster_route else {
            return Ok(None);
        };
        Ok(Some(crate::storage::cluster_runtime::SharedHttpBinding {
            id: self.id,
            selector: ExactCopyEndpoint::delegated(
                access,
                CopyEndpoint {
                    device: ep.stamp.device_id(),
                    route,
                },
            )?,
            download: *role == FileTransferRole::Source,
        }))
    }
    fn binding(&self, ep: &Endpoint) -> Result<Option<SharedTransferBinding>> {
        let EndpointAuthority::Delegated {
            access,
            role,
            binding_id,
        } = &ep.authority
        else {
            return Ok(None);
        };
        let binding = SharedTransferBinding {
            stamp: FamilyStamp::from_stamp(&ep.stamp),
            consent: access.consent.clone(),
            actor: RuntimeFamilyAuthority {
                account_id: self.grant.account.as_uuid(),
                client_id_digest: RuntimeFamilyAuthority::client_digest(&self.grant.client_id),
                oauth_family_id: self.grant.family,
            },
            member_epoch: access.member_epoch,
            transfer_id: *self
                .native_id
                .get()
                .context("native transfer not scheduled")?,
            role: *role,
            binding_id: *binding_id,
        };
        ensure!(binding.valid(), "invalid delegated transfer binding");
        Ok(Some(binding))
    }
    /// One issuer fence validates both captured endpoints. No registry
    /// mutex or await may be entered by f, and the caller may not reacquire
    /// issuer/relay locks. Owned-only transfers use the existing grant gate.
    fn with_authority<R>(
        &self,
        relay: &Relay,
        new: bool,
        f: impl FnOnce(&Inner) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_authority_bearer(relay, new, None, f)
    }

    fn with_authority_bearer<R>(
        &self,
        relay: &Relay,
        new: bool,
        bearer_hash: Option<&[u8; 32]>,
        f: impl FnOnce(&Inner) -> Result<R>,
    ) -> Result<Option<R>> {
        let issuer = relay
            .pairing_issuer
            .as_ref()
            .context("authorization unavailable")?;
        let check = |store: Option<&SharedSpaces<'_>>| -> Result<Option<R>> {
            let i = relay
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
            if let Some(pair) = self.remote_copy_pair {
                let Some(store) = store else {
                    return Ok(None);
                };
                if !pair.valid_for(&self.grant) || self.endpoints.len() != 1 {
                    return Ok(None);
                }
                let (selector, role) = if self.id == pair.parent {
                    (pair.source, FileTransferRole::Source)
                } else if self.id == pair.child {
                    (pair.destination, FileTransferRole::Destination)
                } else {
                    return Ok(None);
                };
                let local = &self.endpoints[0];
                if local.stamp.device_id() != selector.endpoint.device
                    || local.cluster_route != Some(selector.endpoint.route)
                {
                    return Ok(None);
                }
                match &local.authority {
                    EndpointAuthority::Owned => {
                        if selector.shared.is_some()
                            || selector.owner != self.grant.account.as_uuid()
                        {
                            return Ok(None);
                        }
                    }
                    EndpointAuthority::Delegated {
                        access,
                        role: local_role,
                        ..
                    } => {
                        if *local_role != role || !selector.matches_member_access(access)? {
                            return Ok(None);
                        }
                    }
                }

                let mut endpoints = [pair.source, pair.destination];
                endpoints.sort_by_key(|ep| ep.endpoint.device);
                for selector in endpoints {
                    if !cluster_selector_current(store, &self.grant, selector)? {
                        return Ok(None);
                    }
                }
            }
            if self.remote_copy_pair.is_none() && self.delegated() && relay.cluster.is_some() {
                let Some(store) = store else {
                    return Ok(None);
                };
                let mut endpoints: Vec<_> = self.endpoints.iter().collect();
                endpoints.sort_by_key(|ep| ep.stamp.device_id());
                for ep in endpoints {
                    let Some(route) = ep.cluster_route else {
                        return Ok(None);
                    };
                    match &ep.authority {
                        EndpointAuthority::Owned => {
                            if !store.cluster_owned_authority_current(
                                self.grant.account,
                                ep.stamp.device_id(),
                                route,
                            )? {
                                return Ok(None);
                            }
                        }
                        EndpointAuthority::Delegated { access, .. } => {
                            if !store.cluster_authority_current(access, route)? {
                                return Ok(None);
                            }
                        }
                    }
                }
            }
            // Raw HTTP cannot release bytes after explicit coordinator closure.
            // Status/cancel still use the original family authority and may
            // report terminal status without reopening the raw capability.
            if bearer_hash.is_some() && relay.cluster.is_some() {
                let (Some(store), Some(binding)) = (store, self.shared_http_binding()?) else {
                    return Ok(None);
                };
                if !store.cluster_http_registry_current(&self.grant, binding)? {
                    return Ok(None);
                }
            }
            if !all_current(&i, store, self)
                || (new
                    && !self.endpoints.iter().all(|ep| {
                        i.devices
                            .get(&ep.stamp.device_id())
                            .and_then(|d| d.conn.as_ref())
                            .is_some_and(|c| {
                                !c.update
                                    .as_ref()
                                    .is_some_and(web_update::ConnectionUpdates::in_flight)
                            })
                    }))
            {
                return Ok(None);
            }
            f(&i).map(Some)
        };
        if self.delegated() {
            return Ok(match bearer_hash {
                Some(hash) => issuer
                    .with_shared_runtime_bearer(&self.grant, hash, |store| check(Some(store)))?,
                None => {
                    issuer.with_shared_runtime_grant(&self.grant, |store| check(Some(store)))?
                }
            }
            .flatten());
        }
        if bearer_hash.is_some() {
            return Ok(None);
        }
        Ok(issuer
            .with_transfer_grant(&self.grant, || check(None))?
            .transpose()?
            .flatten())
    }
    fn not_cancelled(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && self.deadline() > Instant::now()
    }
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if self.delegated() {
            self.cancel_notify.notify_waiters();
        }
        self.cancel_notify.notify_one();
    }
    fn deadline(&self) -> Instant {
        self.lease.lock().unwrap().deadline()
    }
    fn advance(&self) -> bool {
        self.lease.lock().unwrap().advance(Instant::now())
    }
    fn assign_native_id(&self, store: &TransferStore) -> Result<()> {
        let id = if self.endpoints.iter().any(|e| e.extended) {
            next_native_uuid(&store.transfer_sequence)?
        } else {
            self.id
        };
        self.native_id
            .set(id)
            .map_err(|_| anyhow::anyhow!("native transfer already scheduled"))
    }
    fn start_native(&self) -> bool {
        if self.native_started.swap(true, Ordering::AcqRel) {
            return self.deadline() > Instant::now();
        }
        self.lease
            .lock()
            .unwrap()
            .start_native(Instant::now(), self.endpoints.iter().any(|e| !e.extended))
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
        if self.endpoints.iter().all(|e| e.extended) {
            FILE_TRANSFER_MAX_NATIVE_BYTES
        } else {
            STREAM_MAX
        }
    }
    fn live(&self, relay: &Relay) -> bool {
        self.current(relay, false)
    }
    fn admissible(&self, relay: &Relay) -> bool {
        self.current(relay, true)
    }
    fn current(&self, relay: &Relay, new: bool) -> bool {
        self.not_cancelled()
            && self
                .with_authority(relay, new, |_| Ok(self.not_cancelled()))
                .ok()
                .flatten()
                == Some(true)
    }
    fn status(&self) -> Value {
        let mut value = self.state.lock().unwrap().status(self.id);
        value["max_bytes"] = json!(self.max_bytes());
        value["capacity"] = json!(if self.endpoints.iter().all(|e| e.extended) {
            "native_v2"
        } else {
            "legacy_v1"
        });
        value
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
        if cleanup {
            let inner = relay.inner.lock().ok()?;
            return exact_queue(&inner, None, &self.grant, ep, true);
        }
        if !self.not_cancelled() {
            return None;
        }
        self.with_authority(relay, false, |i| {
            // Both endpoint membership rows and local receipts were already
            // checked in this same fence. The queue is for this generation.
            Ok(self
                .not_cancelled()
                .then(|| exact_queue(i, None, &self.grant, ep, true))
                .flatten())
        })
        .ok()
        .flatten()
        .flatten()
    }
}
pub(super) fn cluster_selector_current(
    store: &SharedSpaces<'_>,
    grant: &TransferGrant,
    selector: ExactCopyEndpoint,
) -> Result<bool> {
    if let Some(shared) = selector.shared {
        let rows = store.member_device_access(
            grant.account,
            Some(selector.endpoint.device),
            Some(shared.space_id),
        )?;
        for row in rows {
            if selector.matches_member_access(&row)? {
                return store.cluster_authority_current(&row, selector.endpoint.route);
            }
        }
        Ok(false)
    } else {
        Ok(selector.owner == grant.account.as_uuid()
            && store.cluster_owned_authority_current(
                grant.account,
                selector.endpoint.device,
                selector.endpoint.route,
            )?)
    }
}

pub(super) async fn cluster_copy_selector(
    relay: &Relay,
    grant: &TransferGrant,
    device: Uuid,
    space: Option<Uuid>,
) -> Option<(ExactCopyEndpoint, Option<SharedRouteProof>)> {
    let cluster = relay.cluster.as_ref()?;
    if space.is_none() {
        if let Some(route) = cluster.lookup(grant.account, device).await.ok().flatten() {
            return Some((
                ExactCopyEndpoint::owned(grant.account, CopyEndpoint { device, route }),
                None,
            ));
        }
    }
    if !shared_runtime::cluster::enabled(relay) {
        return None;
    }
    let issuer = relay.pairing_issuer.as_ref()?;
    let mut rows = issuer
        .with_shared_runtime_grant(grant, |store| {
            store.member_device_access(grant.account, Some(device), space)
        })
        .ok()
        .flatten()?;
    if rows.len() != 1 {
        return None;
    }
    let row = rows.remove(0);
    let route = cluster.lookup(row.owner, device).await.ok().flatten()?;
    let selector = ExactCopyEndpoint::delegated(&row, CopyEndpoint { device, route }).ok()?;
    if issuer
        .with_shared_runtime_grant(grant, |store| {
            cluster_selector_current(store, grant, selector)
        })
        .ok()
        .flatten()
        != Some(true)
    {
        return None;
    }
    Some((selector, Some(SharedRouteProof::from_access(&row))))
}

pub(super) fn copy_source_space(args: &Value) -> Option<Option<Uuid>> {
    match args.get("sourceSpaceId") {
        None => Some(None),
        Some(_) => exact_id(args, "sourceSpaceId").map(Some),
    }
}

impl Relay {
    fn transfer_endpoint_exact(
        &self,
        grant: &TransferGrant,
        selector: ExactCopyEndpoint,
        role: FileTransferRole,
    ) -> Option<Endpoint> {
        if selector.shared.is_none() {
            let ep = self.transfer_endpoint(grant, selector.endpoint.device)?;
            return (selector.owner == grant.account.as_uuid()
                && ep.cluster_route == Some(selector.endpoint.route))
            .then_some(ep);
        }
        let shared = selector.shared?;
        self.pairing_issuer
            .as_ref()?
            .with_shared_runtime_grant(grant, |store| {
                if !cluster_selector_current(store, grant, selector)? {
                    return Ok(None);
                }
                let rows = store.member_device_access(
                    grant.account,
                    Some(selector.endpoint.device),
                    Some(shared.space_id),
                )?;
                let i = self
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
                for row in rows {
                    if selector.matches_member_access(&row)? {
                        return Ok(shared_endpoint(&i, &row, role)
                            .filter(|ep| ep.cluster_route == Some(selector.endpoint.route)));
                    }
                }
                Ok(None)
            })
            .ok()
            .flatten()
            .flatten()
    }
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
    /// The one-endpoint shared HTTP path uses the same exact native role,
    /// receipt, member epoch and physical device generation as relay copy.
    fn http_transfer_endpoint(
        &self,
        grant: &TransferGrant,
        device: Uuid,
        space: Option<Uuid>,
        role: FileTransferRole,
    ) -> Option<Endpoint> {
        if space.is_none() {
            if let Some(ep) = self.transfer_endpoint(grant, device) {
                return Some(ep);
            }
        }
        if !shared_http_enabled() || !shared_runtime::relay_enabled(self) || self.cluster.is_some()
        {
            return None;
        }
        self.pairing_issuer
            .as_ref()?
            .with_shared_runtime_grant(grant, |store| {
                let i = self
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
                resolve_endpoint(&i, store, grant, device, space, role)
            })
            .ok()
            .flatten()
            .flatten()
    }
    fn copy_endpoints(
        &self,
        grant: &TransferGrant,
        source_id: Uuid,
        source_space: Option<Uuid>,
        destination_id: Uuid,
        destination_space: Option<Uuid>,
    ) -> Option<(Endpoint, Endpoint)> {
        if source_id == destination_id {
            return None;
        }
        let issuer = self.pairing_issuer.as_ref()?;
        if source_space.is_none() && destination_space.is_none() {
            // Keep the original path for own-to-own, including agents without
            // delegated-transfer capability or the shared feature disabled.
            let owned = issuer
                .with_transfer_grant(grant, || {
                    let i = self.inner.lock().ok()?;
                    Some((
                        scoped_endpoint(&i, grant, source_id)?.0,
                        scoped_endpoint(&i, grant, destination_id)?.0,
                    ))
                })
                .ok()
                .flatten()
                .flatten();
            if owned.is_some() || !shared_runtime::relay_enabled(self) {
                return owned;
            }
        }
        if !shared_runtime::relay_enabled(self) {
            return None;
        }
        issuer
            .with_shared_runtime_grant(grant, |store| {
                let i = self
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
                let source = resolve_endpoint(
                    &i,
                    store,
                    grant,
                    source_id,
                    source_space,
                    FileTransferRole::Source,
                )?;
                let dest = resolve_endpoint(
                    &i,
                    store,
                    grant,
                    destination_id,
                    destination_space,
                    FileTransferRole::Destination,
                )?;
                Ok(source.zip(dest))
            })
            .ok()
            .flatten()
            .flatten()
    }
    async fn reserve_transfer(
        &self,
        grant: TransferGrant,
        endpoints: Vec<Endpoint>,
        phase: &'static str,
        filename: String,
        forwarded: Option<(Uuid, crate::storage::ClusterRoute)>,
        remote_copy_pair: Option<CopyPairAuthority>,
    ) -> Result<(Arc<Entry>, String)> {
        let id = remote_copy_pair
            .map(|pair| pair.parent)
            .or_else(|| forwarded.map(|(id, _)| id))
            .unwrap_or_else(Uuid::new_v4);
        let cluster_work = if let Some(cluster) = self.cluster.as_ref() {
            let guard = cluster
                .admit(crate::storage::ClusterWork::Transfer)
                .or_else(|| {
                    let inner = self.inner.lock().ok()?;
                    let mut parent = None;
                    for ep in &endpoints {
                        let conn = inner.devices.get(&ep.stamp.device_id())?.conn.as_ref()?;
                        if !conn.standby_handoff
                            || conn.handoff_pending
                            || conn.runtime.as_ref() != Some(&ep.stamp)
                            || conn.cluster_route != ep.cluster_route
                        {
                            return None;
                        }
                        parent = Some(conn.cluster_parent.as_ref()?);
                    }
                    cluster.continue_connected(parent?, crate::storage::ClusterWork::Transfer)
                })
                .context("cluster draining; new transfer not admitted")?;
            let primary = endpoints.first().context("missing transfer endpoint")?;
            let route = primary
                .cluster_route
                .context("missing cluster device route")?;
            ensure!(
                forwarded.is_none_or(|(_, expected)| expected == route),
                "forwarded transfer route changed"
            );
            if let Some(pair) = remote_copy_pair {
                ensure!(
                    forwarded.is_none_or(|(id, expected)| id == pair.parent && expected == route)
                        && pair.valid_for(&grant)
                        && endpoints.len() == 1
                        && pair.source.endpoint.device == primary.stamp.device_id()
                        && pair.source.endpoint.route == route,
                    "shared copy identity changed"
                );
                ensure!(
                    cluster
                        .register_shared_copy_parent(pair, grant.clone())
                        .await?,
                    "shared copy route unavailable or duplicate"
                );
            } else {
                for endpoint in &endpoints {
                    ensure!(
                        endpoint
                            .cluster_route
                            .is_some_and(|r| r.node == cluster.node())
                            && cluster
                                .lookup(
                                    match &endpoint.authority {
                                        EndpointAuthority::Owned => grant.account,
                                        EndpointAuthority::Delegated { access, .. } => access.owner,
                                    },
                                    endpoint.stamp.device_id()
                                )
                                .await?
                                == endpoint.cluster_route,
                        "transfer device route changed or belongs to a different coordinator"
                    );
                }
                let owner = match &primary.authority {
                    EndpointAuthority::Owned => grant.account,
                    EndpointAuthority::Delegated { access, .. } => access.owner,
                };
                if endpoints.len() == 1
                    && matches!(phase, "waiting_upload" | "preparing")
                    && let EndpointAuthority::Delegated { access, role, .. } = &primary.authority
                {
                    let binding = crate::storage::cluster_runtime::SharedHttpBinding {
                        id,
                        selector: ExactCopyEndpoint::delegated(
                            access,
                            CopyEndpoint {
                                device: primary.stamp.device_id(),
                                route,
                            },
                        )?,
                        download: *role == FileTransferRole::Source,
                    };
                    ensure!(
                        cluster.register_shared_http(binding, grant.clone()).await?,
                        "shared HTTP transfer route unavailable or duplicate"
                    );
                } else {
                    ensure!(
                        cluster
                            .register_transfer_for_owner(
                                id,
                                grant.clone(),
                                owner,
                                primary.stamp.device_id(),
                                route
                            )
                            .await?,
                        "transfer route unavailable or duplicate"
                    );
                }
            }
            ClusterTransferWork::Active(guard)
        } else {
            ensure!(forwarded.is_none(), "forwarded transfer requires cluster");
            ClusterTransferWork::Standalone
        };
        let result = self.reserve_transfer_local(
            id,
            grant,
            endpoints,
            phase,
            filename,
            cluster_work,
            remote_copy_pair,
        );
        if result.is_err() {
            if let Some(cluster) = self.cluster.as_ref() {
                let _ = cluster.retire_transfer(id).await;
            }
        }
        result
    }

    fn reserve_transfer_local(
        &self,
        id: Uuid,
        grant: TransferGrant,
        endpoints: Vec<Endpoint>,
        phase: &'static str,
        filename: String,
        cluster_work: ClusterTransferWork,
        remote_copy_pair: Option<CopyPairAuthority>,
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
        ensure!(!entries.contains_key(&id), "duplicate transfer identity");
        // Reserve bounded metadata, not an arbitrary file/account count.
        // Working buffers are separately reserved when a queued job runs.
        let metadata = self.file_transfers.memory.reserve(METADATA_BYTES)?;
        let key = secret();
        let shared_http = remote_copy_pair.is_none()
            && endpoints.len() == 1
            && matches!(phase, "waiting_upload" | "preparing")
            && matches!(endpoints[0].authority, EndpointAuthority::Delegated { .. });
        let entry = Arc::new(Entry {
            id,
            grant,
            endpoints,
            remote_copy_pair,
            shared_http,
            cluster_work: Mutex::new(cluster_work),
            lease: Mutex::new(Lease::new(Instant::now())),
            capability: Mutex::new(Capability::new(&key)),
            native_started: AtomicBool::new(false),
            usage_started: AtomicBool::new(false),
            native_id: OnceLock::new(),
            request_sequence: self.file_transfers.request_sequence.clone(),
            _metadata: metadata,
            cancelled: AtomicBool::new(false),
            cancel_notify: tokio::sync::Notify::new(),
            state: Mutex::new(TransferState {
                phase,
                failure: None,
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
        ensure!(
            entry.admissible(self),
            "device transfer authority unavailable or update pending"
        );
        let period = self.usage_period(entry.grant.account)?;
        let accepted = entry
            .with_authority(self, true, |i| {
                i.tenant_db()?
                    .reserve_usage(entry.grant.account, period, entry.id)
            })?
            .context("transfer grant unavailable")?;
        if !accepted {
            return Err(crate::usage::Exhausted(period.end).into());
        }
        entries.insert(entry.id, entry.clone());
        drop(entries);
        let store = self.file_transfers.clone();
        let expiring = entry.clone();
        let meter = self.clone();
        tokio::spawn(async move {
            loop {
                // Shared HTTP bodies and anonymous spools must be cancelled even
                // when the caller is stalled, no next chunk arrives, or DNS/GET
                // is pending. Owned transfers retain their original timer.
                let shared_http = expiring.delegated()
                    && expiring.remote_copy_pair.is_none()
                    && expiring.endpoints.len() == 1
                    && expiring
                        .state
                        .lock()
                        .is_ok_and(|state| state.active() || state.phase == "ready");
                let wake = if shared_http {
                    expiring
                        .deadline()
                        .min(Instant::now() + Duration::from_millis(250))
                } else {
                    expiring.deadline()
                };
                tokio::time::sleep_until(tokio::time::Instant::from_std(wake)).await;
                if expiring.deadline() <= Instant::now() || (shared_http && !expiring.live(&meter))
                {
                    break;
                }
            }
            expire_entry(&store, &expiring);
            if let Some(cluster) = meter.cluster.as_ref() {
                let _ = cluster.retire_transfer(expiring.id).await;
            }
            if !expiring.usage_started.load(Ordering::Acquire) {
                settle_transfer_usage(&meter, &expiring, false);
            }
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
    let extended_hash = ep.extended
        && matches!(&command, TransferCommand::Control(r) if matches!(r.operation, Op::OpenRead { .. } | Op::Finish));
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
    let reply = if extended_hash {
        // The authenticated socket has its own progress-idle deadline.
        // Permit real ongoing hash progress, but an expired/revoked entry
        // cannot hold scheduler resources indefinitely while still queued.
        let mut rx = rx;
        loop {
            tokio::select! {
                value = &mut rx => break value.ok().flatten(),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if !e.live(relay) { break None; }
                }
            }
        }
    } else {
        tokio::time::timeout(timeout, rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
    }
    .context("transfer interrupted")?;
    if !cleanup {
        ensure!(e.live(relay), "transfer authority changed")
    }
    Ok(reply)
}
async fn step(relay: &Relay, e: &Arc<Entry>, ep: &Endpoint, op: Op) -> Result<Res> {
    let stage = match &op {
        Op::OpenRead { .. } => NativeTransferStage::SourceOpen,
        Op::OpenWrite { .. } => NativeTransferStage::DestinationOpen,
        Op::Finish if e.state.lock().unwrap().phase != "finishing" => {
            NativeTransferStage::SourceFinish
        }
        _ => NativeTransferStage::Control,
    };
    let TransferReply::Control(reply) = exchange_step(
        relay,
        e,
        ep,
        TransferCommand::Control(FileTransferRequest::new(context(e, ep)?, op)),
    )
    .await?
    else {
        anyhow::bail!("unexpected binary response")
    };
    match reply.result {
        Res::Error { code } => Err(native_failure(stage, code)),
        result => Ok(result),
    }
}
fn advancing_hash_progress(
    frame: &FileTransferProgress,
    request: &FileTransferRequest,
    prior: Option<(u64, u64)>,
    max_bytes: u64,
    expected_finish_size: Option<u64>,
) -> bool {
    frame.matches(request)
        && frame.total_bytes <= max_bytes
        && prior.is_none_or(|(processed, total)| {
            frame.processed_bytes > processed && frame.total_bytes == total
        })
        && (!matches!(request.operation, Op::Finish)
            || expected_finish_size == Some(frame.total_bytes))
}
/// For a delegated copy (including its owned peer), atomically admit the
/// frame while both exact endpoint authorizations remain current. Queue
/// capacity was checked before the await; no guard crosses poll_ready/flush.
async fn send_step_frame(
    relay: &Relay,
    socket: &mut WebSocket,
    e: &Entry,
    ep: &Endpoint,
    cleanup: bool,
    deadline: tokio::time::Instant,
    frame: Message,
) -> Result<bool> {
    if !e.delegated() {
        tokio::time::timeout_at(deadline, socket.send(frame))
            .await
            .context("transfer frame deadline")??;
        return Ok(true);
    }
    tokio::time::timeout_at(
        deadline,
        std::future::poll_fn(|cx| Pin::new(&mut *socket).poll_ready(cx)),
    )
    .await
    .context("transfer poll ready deadline")??;
    let admitted = if cleanup {
        let i = relay
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("relay unavailable"))?;
        if exact_queue(&i, None, &e.grant, ep, true).is_none() {
            false
        } else {
            Pin::new(&mut *socket).start_send(frame)?;
            true
        }
    } else {
        e.with_authority(relay, false, |_| {
            if !e.not_cancelled() {
                return Ok(false);
            }
            Pin::new(&mut *socket).start_send(frame)?;
            Ok(true)
        })
        .context("transfer authority transaction")?
        .unwrap_or(false)
    };
    if admitted {
        tokio::time::timeout_at(deadline, socket.flush())
            .await
            .context("transfer flush deadline")??;
    }
    Ok(admitted)
}
fn control_message(
    binding: Option<&SharedTransferBinding>,
    request: &FileTransferRequest,
) -> Result<Message> {
    let raw = if let Some(binding) = binding {
        let frame = SharedTransferFrame::Request {
            binding: binding.clone(),
            request: request.clone(),
        };
        ensure!(frame.valid(), "invalid shared transfer request");
        let raw = serde_json::to_string(&frame)?;
        ensure!(
            raw.len() <= SHARED_TRANSFER_CONTROL_MAX_FRAME,
            "shared transfer frame bound"
        );
        raw
    } else {
        let raw = serde_json::to_string(request)?;
        ensure!(raw.len() <= 256 * 1024, "transfer control frame bound");
        raw
    };
    Ok(Message::Text(raw.into()))
}
enum TransferControl {
    Progress(FileTransferProgress),
    Response(FileTransferResponse),
}
fn decode_control(binding: Option<&SharedTransferBinding>, raw: &[u8]) -> Result<TransferControl> {
    if let Some(binding) = binding {
        let frame = parse_shared_transfer_frame(raw).map_err(anyhow::Error::msg)?;
        return match frame {
            SharedTransferFrame::Progress {
                binding: echoed,
                progress,
            } if &echoed == binding => Ok(TransferControl::Progress(progress)),
            SharedTransferFrame::Response {
                binding: echoed,
                response,
            } if &echoed == binding => Ok(TransferControl::Response(response)),
            _ => anyhow::bail!("shared transfer response binding mismatch"),
        };
    }
    // A negotiated delegated envelope never falls back to bare owner wire.
    if let Ok(progress) = serde_json::from_slice::<FileTransferProgress>(raw) {
        return Ok(TransferControl::Progress(progress));
    }
    Ok(TransferControl::Response(serde_json::from_slice(raw)?))
}
// A maintenance tick and an already-buffered exact acknowledgement can
// become ready together. Service the bounded ready control window first;
// the hard transfer/authority deadlines are selected by the outer loop.
const READY_CONTROL_BURST: usize = 64;
enum TransferInput<T> {
    Frame(T),
    Heartbeat,
}
async fn transfer_input<T>(
    socket: impl std::future::Future<Output = T>,
    heartbeat: impl std::future::Future,
    prefer_ready_control: bool,
) -> TransferInput<T> {
    if prefer_ready_control {
        tokio::select! { biased;
            v = socket => TransferInput::Frame(v),
            _ = heartbeat => TransferInput::Heartbeat,
        }
    } else {
        tokio::select! { biased;
            _ = heartbeat => TransferInput::Heartbeat,
            v = socket => TransferInput::Frame(v),
        }
    }
}
pub(super) async fn execute_step(
    relay: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    d: TransferDispatch,
    stop: &mut watch::Receiver<ConnectionStop>,
    mut families: Option<&mut runtime_family::Session>,
    mut shared_families: Option<&mut shared_runtime::Session>,
    recoverable: &mut bool,
) -> Option<bool> {
    #[derive(Debug)]
    struct OriginEnded;
    impl std::fmt::Display for OriginEnded {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("transfer origin ended")
        }
    }
    impl std::error::Error for OriginEnded {}
    #[derive(Debug)]
    struct OriginCancelled;
    impl std::fmt::Display for OriginCancelled {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("exact transfer cancelled or admission refused")
        }
    }
    impl std::error::Error for OriginCancelled {}
    let family_negotiated = families.is_some();
    let cleanup = d.command.cleanup();
    let timeout = d.command.timeout();
    let ctx = d.command.context();
    let endpoint = d.entry.endpoints.iter().find(|ep| ep.stamp == *stamp);
    let Some(endpoint) = endpoint else {
        let _ = d.reply.send(None);
        return Some(false);
    };
    let extended = endpoint.extended;
    let delegated_copy = d.entry.delegated();
    let binding = match d.entry.binding(endpoint) {
        Ok(binding) => binding,
        Err(_) => {
            let _ = d.reply.send(None);
            return Some(false);
        }
    };
    if !ctx.matches_stamp(stamp)
        || Some(&ctx.transfer_id) != d.entry.native_id.get()
        || (!cleanup && !d.entry.live(relay))
    {
        let _ = d.reply.send(None);
        return Some(false);
    }
    let exchange = async {
        let mut deadline = tokio::time::Instant::now() + timeout;
        let (frame, expected_read) = match &d.command {
            TransferCommand::Control(request) => {
                ensure!(
                    request.valid_for_with_capacity(stamp, extended)
                        && public_operation_authorized(&d.entry, stamp, &request.operation)
                        && (!delegated_copy || !request.operation.is_direct()),
                    "invalid transfer request"
                );
                let read = if let Op::Read { offset, limit } = &request.operation {
                    Some((*offset, *limit))
                } else {
                    None
                };
                (control_message(binding.as_ref(), request)?, read)
            }
            TransferCommand::Write {
                context,
                offset,
                data,
            } => {
                let frame = match binding.as_ref() {
                    Some(binding) => SharedTransferBinaryChunk::encode(
                        FileTransferBinaryKind::WriteChunk,
                        binding,
                        context,
                        *offset,
                        data,
                    ),
                    None => FileTransferBinaryChunk::encode_with_capacity(
                        FileTransferBinaryKind::WriteChunk,
                        context,
                        *offset,
                        data,
                        extended,
                    ),
                }
                .map_err(|_| anyhow::anyhow!("invalid binary request"))?;
                (Message::Binary(frame.into()), None)
            }
        };
        if !send_step_frame(relay, socket, &d.entry, endpoint, cleanup, deadline, frame).await? {
            return Err(OriginCancelled.into());
        }
        let mut progress = None::<(u64, u64)>;
        let mut heartbeat = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
        );
        // For a delegated copy, losing either endpoint's authority ends
        // this one transfer, rather than immediately dropping unrelated
        // owner/session state on the device socket. Drain both the original
        // operation's exact terminal reply and this independent Cancel ACK.
        let mut authority_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_millis(250),
            Duration::from_millis(250),
        );
        authority_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut cancel_context: Option<FileTransferContext> = None;
        let mut original_seen = false;
        let mut cancel_seen = false;
        let mut ready_control_burst = 0_usize;
        loop {
            if original_seen && cancel_seen {
                return Err(OriginCancelled.into());
            }
            let pending_control = families.as_ref().is_some_and(|f| f.has_pending_controls())
                || shared_families
                    .as_ref()
                    .is_some_and(|f| f.has_pending_controls());
            let prefer = pending_control && ready_control_burst < READY_CONTROL_BURST;
            let event = tokio::select! { biased;
                _ = tokio::time::sleep_until(deadline) => anyhow::bail!("native transfer progress timed out"),
                _ = authority_tick.tick(), if delegated_copy && !cleanup && cancel_context.is_none() => {
                    if !d.entry.live(relay) {
                        let cancel = context(&d.entry, endpoint)?;
                        let request = FileTransferRequest::new(cancel.clone(), Op::Cancel);
                        deadline = tokio::time::Instant::now() + NATIVE_TIMEOUT;
                        ensure!(send_step_frame(relay,socket,&d.entry,endpoint,true,deadline,
                            control_message(binding.as_ref(), &request)?).await?, "exact cancel unavailable");
                        cancel_context = Some(cancel);
                    }
                    continue;
                }
                event = transfer_input(socket.next(), heartbeat.tick(), prefer) => event,
            };
            let frame = match event {
                TransferInput::Heartbeat => {
                    ready_control_burst = 0;
                    if let Some(session) = families.as_mut() {
                        session.maintain(relay, socket, stamp).await?;
                    }
                    if let Some(session) = shared_families.as_mut() {
                        session.drive(relay, socket, stamp).await?;
                    }
                    if !delegated_copy && !cleanup && !d.entry.live(relay) {
                        return Err(OriginEnded.into());
                    }
                    tokio::time::timeout_at(deadline, socket.send(Message::Ping(vec![1].into())))
                        .await??;
                    continue;
                }
                TransferInput::Frame(frame) => {
                    ready_control_burst = if pending_control {
                        ready_control_burst.saturating_add(1)
                    } else {
                        0
                    };
                    frame
                }
            };
            let Some(frame) = frame else {
                return Err(runtime_family::transport_error());
            };
            match frame.map_err(|_| runtime_family::transport_error())? {
                Message::Binary(bytes) => {
                    let Some((offset, limit)) = expected_read else {
                        anyhow::bail!("unexpected binary response")
                    };
                    let chunk = if let Some(binding) = binding.as_ref() {
                        let envelope = SharedTransferBinaryChunk::decode(&bytes)
                            .map_err(|_| anyhow::anyhow!("invalid shared binary response"))?;
                        ensure!(
                            envelope.matches(binding),
                            "shared binary response binding mismatch"
                        );
                        envelope.chunk
                    } else {
                        FileTransferBinaryChunk::decode_with_capacity(&bytes, extended)
                            .map_err(|_| anyhow::anyhow!("invalid binary response"))?
                    };
                    ensure!(
                        !original_seen
                            && chunk.context == *ctx
                            && chunk.kind == FileTransferBinaryKind::ReadChunk
                            && chunk.offset == offset
                            && chunk.payload.len() == limit as usize,
                        "binary response mismatch"
                    );
                    if cancel_context.is_some() {
                        original_seen = true;
                        continue;
                    }
                    return Ok::<_, anyhow::Error>(TransferReply::Chunk {
                        offset,
                        data: chunk.payload.to_vec(),
                    });
                }
                Message::Text(text) => {
                    ensure!(text.len() <= 256 * 1024, "transfer response bound");
                    if let Some(session) = families.as_mut() {
                        if session.control_text(text.as_bytes())? {
                            continue;
                        }
                    }
                    if let Some(session) = shared_families.as_mut() {
                        if session.control_text(text.as_bytes())? {
                            continue;
                        }
                    }
                    let reply = match decode_control(binding.as_ref(), text.as_bytes())? {
                        TransferControl::Progress(frame) => {
                            let TransferCommand::Control(request) = &d.command else {
                                anyhow::bail!("unexpected transfer progress")
                            };
                            ensure!(
                                !original_seen
                                    && extended
                                    && advancing_hash_progress(
                                        &frame,
                                        request,
                                        progress,
                                        if extended {
                                            FILE_TRANSFER_MAX_NATIVE_BYTES
                                        } else {
                                            STREAM_MAX
                                        },
                                        d.entry.state.lock().unwrap().size,
                                    ),
                                "transfer progress mismatch"
                            );
                            progress = Some((frame.processed_bytes, frame.total_bytes));
                            if cancel_context.is_some() {
                                continue;
                            }
                            if !d.entry.live(relay) || !d.entry.advance() {
                                if !delegated_copy {
                                    return Err(OriginEnded.into());
                                }
                                // Let authority_tick send Cancel without a
                                // lost-authority progress message extending TTL.
                                continue;
                            }
                            deadline = tokio::time::Instant::now() + HASH_OPERATION_TIMEOUT;
                            continue;
                        }
                        TransferControl::Response(response) => response,
                    };
                    if cancel_context.as_ref() == Some(&reply.context) {
                        ensure!(
                            !cancel_seen
                                && reply.result.valid_with_capacity(extended)
                                && matches!(&reply.result, Res::Cancelled | Res::Finished { .. }),
                            "exact cancel acknowledgement unavailable"
                        );
                        cancel_seen = true;
                        continue;
                    }
                    ensure!(
                        !original_seen
                            && reply.context == *ctx
                            && reply.result.valid_with_capacity(extended)
                            && expected_read
                                .is_none_or(|_| matches!(&reply.result, Res::Error { .. })),
                        "transfer response context mismatch"
                    );
                    if let Some((_, total)) = progress {
                        ensure!(
                            match &reply.result {
                                Res::Opened { size, .. } | Res::Finished { size, .. } =>
                                    *size == total,
                                Res::Error { .. } => true,
                                _ => false,
                            },
                            "transfer progress total mismatch"
                        );
                    }
                    if cancel_context.is_some() {
                        // In particular, a Finish may have committed before
                        // its Cancel arrived. Never report success or replay
                        // a now-revoked operation; worker marks commit uncertain.
                        original_seen = true;
                        continue;
                    }
                    return Ok(TransferReply::Control(reply));
                }
                Message::Ping(p) => {
                    tokio::time::timeout_at(deadline, socket.send(Message::Pong(p))).await??
                }
                Message::Pong(_) => {}
                Message::Close(close) if runtime_family::retryable_close(&close) => {
                    return Err(runtime_family::transport_error());
                }
                _ => anyhow::bail!("transfer connection terminated"),
            }
        }
    };
    let outcome = tokio::select! {biased;_=stop.changed()=>None,v=exchange=>Some(v)};
    if family_negotiated
        && outcome.as_ref().is_some_and(|result| {
            result.as_ref().err().is_some_and(|error| {
                runtime_family::transport_lost(error) || error.is::<OriginEnded>()
            })
        })
        && relay.with_current_runtime(stamp, |_| Some(())).is_some()
    {
        *recoverable = true;
    }
    if delegated_copy
        && cfg!(debug_assertions)
        && std::env::var("AIC_NAMED_HTTPS_MODE").ok().as_deref() == Some("fixture")
        && std::env::var("AIC_TEST_SHARED_CLUSTER_TRACE")
            .ok()
            .as_deref()
            == Some("1")
    {
        if let Some(Err(error)) = outcome.as_ref() {
            let text = format!("{error:#}");
            let classes = [
                "native transfer progress timed out",
                "acknowledgement timed out",
                "transfer frame deadline",
                "transfer poll ready deadline",
                "transfer flush deadline",
                "invalid shared transfer frame",
                "shared transfer response binding mismatch",
                "unexpected binary response",
                "binary response mismatch",
                "55P03",
                "40P01",
                "40001",
                "57014",
                "PostgreSQL",
                "transfer authority transaction",
                "unexpected shared",
                "unexpected runtime",
                "deadline has elapsed",
                "invalid shared binary response",
                "shared binary response binding mismatch",
                "transfer response context mismatch",
                "transfer progress mismatch",
                "exact cancel acknowledgement unavailable",
                "transfer connection terminated",
                "exact transfer cancelled",
                "transfer origin ended",
                "invalid transfer request",
            ];
            let class = if runtime_family::transport_lost(error) {
                "transport_closed"
            } else {
                classes
                    .into_iter()
                    .find(|c| text.contains(c))
                    .unwrap_or("other_protocol_or_io")
            };
            eprintln!(
                "AIC_SYNTHETIC_CLUSTER_TRANSFER class={class} transfer={} device={} generation={} delegated_endpoint={}",
                ctx.transfer_id,
                ctx.device_id,
                ctx.session_generation,
                binding.is_some()
            );
        }
    }
    let cancelled_exactly = outcome
        .as_ref()
        .is_some_and(|r| r.as_ref().err().is_some_and(|e| e.is::<OriginCancelled>()));
    let r = outcome.and_then(Result::ok);
    let alive = r.is_some() || cancelled_exactly;
    if delegated_copy && !cleanup {
        // Publication is independently fenced after the socket exchange.
        // No original bytes escape a revoked endpoint. Send within the
        // synchronous callback, before either authorization can change.
        let mut reply = Some(d.reply);
        let published = d.entry.with_authority(relay, false, |_| {
            if d.entry.not_cancelled() {
                if let Some(tx) = reply.take() {
                    let _ = tx.send(r);
                }
            }
            Ok(())
        });
        if published.ok().flatten().is_none() || reply.is_some() {
            if let Some(tx) = reply.take() {
                let _ = tx.send(None);
            }
        }
    } else {
        let r = r.filter(|_| cleanup || d.entry.live(relay));
        let _ = d.reply.send(r);
    }
    alive.then_some(true)
}

fn opened(
    result: Res,
    role: FileTransferRole,
    expected: Option<(u64, &str)>,
    max_bytes: u64,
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
    if size > max_bytes {
        return Err(PeerFileLimit.into());
    }
    ensure!(
        got == role
            && offset == 0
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
        e.max_bytes(),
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
        e.max_bytes(),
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
        context(e, ep)?,
        Op::Read { offset, limit },
    ));
    let (actual, data) = match exchange_step(relay, e, ep, cmd).await? {
        TransferReply::Chunk { offset, data } => (offset, data),
        TransferReply::Control(reply) => match reply.result {
            Res::Error { code } => {
                return Err(native_failure(NativeTransferStage::SourceRead, code));
            }
            _ => anyhow::bail!("source read refused"),
        },
    };
    ensure!(
        offset == actual && data.len() == limit as usize,
        "source chunk mismatch"
    );
    crate::abuse::record_relay_in(data.len() as u64);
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
        context: context(e, ep)?,
        offset,
        data: b,
    };
    let TransferReply::Control(reply) = exchange_step(relay, e, ep, cmd).await? else {
        anyhow::bail!("unexpected destination response")
    };
    let next = match reply.result {
        Res::Ack { offset } => offset,
        Res::Error { code } => {
            return Err(native_failure(NativeTransferStage::DestinationWrite, code));
        }
        _ => anyhow::bail!("destination write refused"),
    };
    ensure!(next == offset + len, "destination offset mismatch");
    crate::abuse::record_relay_out(len);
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
    if e.delegated() {
        if let Some(issuer) = relay.pairing_issuer.as_ref() {
            // Internal audit uses the captured real actor and immutable
            // endpoint grant, even when revocation just ended the transfer.
            let terminal = if outcome == "started" {
                "started"
            } else if outcome == "completed" {
                "completed"
            } else if e.state.lock().is_ok_and(|s| s.phase == "commit_uncertain") {
                "interrupted"
            } else if e
                .with_authority(relay, false, |_| Ok(()))
                .ok()
                .flatten()
                .is_none()
            {
                "revoked"
            } else {
                "failed"
            };
            let recorded = issuer.with_shared_device_runtime(|store| {
                for ep in &e.endpoints {
                    if let EndpointAuthority::Delegated {
                        access,
                        role,
                        binding_id,
                    } = &ep.authority
                    {
                        let tool = match (
                            if e.remote_copy_pair.is_some() {
                                2
                            } else {
                                e.endpoints.len()
                            },
                            role,
                        ) {
                            (1, FileTransferRole::Source) => "file_transfer.http_download",
                            (1, FileTransferRole::Destination) => "file_transfer.http_upload",
                            (_, FileTransferRole::Source) => "copy_device_file.source",
                            (_, FileTransferRole::Destination) => "copy_device_file.destination",
                        };
                        store.record_runtime_audit(
                            access,
                            e.grant.account,
                            *binding_id,
                            e.remote_copy_pair.map(|pair| pair.parent).unwrap_or(e.id),
                            RuntimeFamilyAuthority::client_digest(&e.grant.client_id),
                            e.grant.family,
                            tool,
                            terminal,
                            chrono::Utc::now().timestamp(),
                        )?;
                    }
                }
                Ok(())
            });
            if recorded.is_err() {
                // Same fail-closed relay health policy as metering failures.
                if let Ok(mut i) = relay.inner.lock() {
                    i.healthy = false;
                }
            }
        }
    }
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
fn settle_transfer_usage(relay: &Relay, e: &Entry, consumed: bool) {
    if let Ok(mut i) = relay.inner.lock() {
        if i.tenant_db()
            .and_then(|db| db.settle_usage(e.grant.account, e.id, consumed))
            .is_err()
        {
            i.healthy = false;
        }
    }
}
// No capability, transfer ID or worker was exposed. Immediately release the
// exact local entry and usage reservation instead of delaying rolling drain
// until the unused lease expires. The janitor's later settlement is idempotent.
async fn discard_unpublished_transfer(relay: &Relay, e: &Arc<Entry>) {
    expire_entry(&relay.file_transfers, e);
    settle_transfer_usage(relay, e, false);
    if let Some(cluster) = relay.cluster.as_ref() {
        let _ = cluster.retire_transfer(e.id).await;
    }
}
fn reserve_error(error: anyhow::Error) -> Value {
    if let Some(limit) = error.downcast_ref::<crate::usage::Exhausted>() {
        monthly_limit_error(limit.0)
    } else {
        fail("transfer capacity or authority unavailable")
    }
}
async fn run(relay: Relay, e: Arc<Entry>, work: impl std::future::Future<Output = Result<()>>) {
    let Ok(_cluster_work) = e.hold_cluster() else {
        e.cancel();
        e.phase("cancelled");
        settle_transfer_usage(&relay, &e, false);
        e.release_cluster();
        return;
    };
    e.usage_started.store(true, Ordering::Release);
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
    let result =
        if working.is_some() && e.live(&relay) && e.assign_native_id(&relay.file_transfers).is_ok()
        {
            e.phase(prior);
            work.await
        } else {
            Err(anyhow::anyhow!("queued transfer unavailable"))
        };
    let consumed = match &result {
        Ok(()) => true,
        Err(error) => {
            (error.is::<NativeTransferFailure>() || error.is::<PeerFileLimit>())
                && !e.cancelled.load(Ordering::Acquire)
        }
    };
    settle_transfer_usage(&relay, &e, consumed);
    if let Err(error) = result {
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
        let failure = safe_terminal_failure(&error, terminal, e.live(&relay));
        cleanup(&relay, &e).await;
        {
            let mut state = e.state.lock().unwrap();
            state.failure = failure;
            state.phase = terminal;
        }
        audit_transfer(&relay, &e, "failed_or_cancelled");
    } else {
        audit_transfer(&relay, &e, "completed")
    }
    drop(working);
    drop(guards);
    e.release_cluster_if_terminal();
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
fn public_pair(source: &Endpoint, sink: &Endpoint) -> Option<(IpAddr, IpAddr)> {
    if !source.direct || !sink.direct {
        return None;
    }
    public_direct_addresses(&source.public_ip?.to_string(), &sink.public_ip?.to_string())
}
fn public_operation_authorized(entry: &Entry, stamp: &FullRuntimeStamp, op: &Op) -> bool {
    if !op.is_public_direct() {
        return true;
    }
    let [source, sink] = entry.endpoints.as_slice() else {
        return false;
    };
    let Some((source_ip, sink_ip)) = public_pair(source, sink) else {
        return false;
    };
    match op {
        Op::PublicDirectListen {
            peer_device_id,
            source_address,
            destination_address,
            ..
        } => {
            *stamp == source.stamp
                && *peer_device_id == sink.stamp.device_id()
                && source_address == &source_ip.to_string()
                && destination_address == &sink_ip.to_string()
        }
        Op::PublicDirectConnect {
            peer_device_id,
            source_address,
            destination_address,
            endpoint,
            ..
        } => {
            *stamp == sink.stamp
                && *peer_device_id == source.stamp.device_id()
                && source_address == &source_ip.to_string()
                && destination_address == &sink_ip.to_string()
                && endpoint.valid()
                && endpoint.address == source_ip.to_string()
        }
        _ => false,
    }
}
async fn attempt_direct(
    relay: &Relay,
    e: &Arc<Entry>,
    source: &Endpoint,
    sink: &Endpoint,
    size: u64,
    offset: u64,
    public: Option<(IpAddr, IpAddr)>,
) -> Result<()> {
    let key = secret();
    let op = if let Some((source_ip, sink_ip)) = public {
        let source_address = source_ip.to_string();
        let destination_address = sink_ip.to_string();
        let Res::PublicDirectOffered { endpoint } = step(
            relay,
            e,
            source,
            Op::PublicDirectListen {
                peer_device_id: sink.stamp.device_id(),
                source_address: source_address.clone(),
                destination_address: destination_address.clone(),
                secret: key.clone(),
            },
        )
        .await?
        else {
            anyhow::bail!("public direct route unavailable")
        };
        // Source offer must match the actual authenticated socket peer;
        // no dial to a different claimed IP or arbitrary hostname.
        ensure!(
            endpoint.valid() && endpoint.address == source_address,
            "public direct endpoint mismatch"
        );
        Op::PublicDirectConnect {
            peer_device_id: source.stamp.device_id(),
            source_address,
            destination_address,
            secret: key,
            endpoint,
        }
    } else {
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
        Op::DirectConnect {
            peer_device_id: source.stamp.device_id(),
            secret: key,
            endpoint,
        }
    };
    let _ = direct_state(step(relay, e, sink, op).await?, size)?;
    let mut progressed = Instant::now();
    let mut last = offset;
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
        ensure!(ob >= offset, "direct destination offset regressed");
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
    if !e.delegated() && source_ep.direct && sink_ep.direct && size > 0 {
        e.state.lock().unwrap().transport = "direct";
        if attempt_direct(relay, e, source_ep, sink_ep, size, offset, None)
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
        // LAN is always preferred. A second, independently authorized routed
        // attempt is only available for both exact observed socket peers.
        // The prior attempt has confirmed terminal cleanup on both sides.
        if let Some(pair) = public_pair(source_ep, sink_ep) {
            if offset < size {
                e.state.lock().unwrap().transport = "public_direct";
                if attempt_direct(relay, e, source_ep, sink_ep, size, offset, Some(pair))
                    .await
                    .is_ok()
                {
                    finish(relay, e, source_ep, size, &sha, false).await?;
                    finish(relay, e, sink_ep, size, &sha, true).await?;
                    let _ = e.finish_native();
                    e.phase("completed");
                    return Ok(());
                }
                offset = abort_direct(relay, e, source_ep, sink_ep, size, &sha).await?;
                e.state.lock().unwrap().transport = "relay_fallback";
                e.progress(offset);
            }
        }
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
    if e.delegated() {
        // Publish the anonymous download spool under the same exact
        // membership and presence fence; removal cannot race publication.
        e.with_authority(relay, false, |_| {
            ensure!(e.not_cancelled(), "transfer authority changed");
            let mut s = e.state.lock().unwrap();
            s.spool = Some(Arc::new(Mutex::new(Some(spool))));
            s.phase = "ready";
            e.ready_capability();
            Ok(())
        })?
        .context("transfer authority changed")?;
    } else {
        let mut s = e.state.lock().unwrap();
        s.spool = Some(Arc::new(Mutex::new(Some(spool))));
        s.phase = "ready";
        e.ready_capability();
    }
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
    let mut upload_props = json!({"deviceId":{"type":"string"},"path":props_path(),"overwrite":{"type":"boolean","default":false},"file":{"type":"object","properties":{"download_url":{"type":"string"},"file_id":{"type":"string"},"mime_type":{"type":"string"},"file_name":{"type":"string"}},"required":["download_url","file_id"],"additionalProperties":false}});
    let mut prepare_props = json!({"deviceId":{"type":"string"},"path":props_path(),"overwrite":{"type":"boolean","default":false}});
    let mut download_props =
        json!({"deviceId":{"type":"string"},"path":props_path(),"filename":{"type":"string"}});
    if shared_http_enabled() {
        let selector = json!({"type":"string","description":"Exact UUID from shared_spaces; required when multiple shared spaces grant access"});
        upload_props["spaceId"] = selector.clone();
        prepare_props["spaceId"] = selector.clone();
        download_props["spaceId"] = selector;
    }
    let mut upload = tool(
        "upload_attachment",
        if shared_http_enabled() {
            "Transfer a user-selected attachment from an authorized public HTTPS file reference to your own or explicitly shared device. Supports the ChatGPT file input contract and other clients supplying the same file reference, without forwarding caller credentials. Existing destination is never overwritten."
        } else {
            "Transfer a user-selected attachment from a public HTTPS file reference to your authorized personal device. Supports the ChatGPT file input contract and other clients supplying the same reference. Existing destination is never overwritten."
        },
        upload_props,
        vec!["deviceId", "path", "file"],
    );
    // Ensure OpenAI file input metadata is serialized as the descriptor's
    // _meta field; use exact JSON conversion rather than a private schema.
    let mut encoded = serde_json::to_value(&upload).expect("static transfer descriptor");
    encoded["_meta"] = json!({"openai/fileParams":["file"]});
    upload = serde_json::from_value(encoded).expect("valid transfer descriptor");
    let mut copy_props = json!({"sourceDeviceId":{"type":"string"},"sourcePath":props_path(),"destinationDeviceId":{"type":"string"},"destinationPath":props_path(),"overwrite":{"type":"boolean","default":false}});
    if shared_runtime::enabled() {
        copy_props["sourceSpaceId"] = json!({"type":"string","description":"Exact UUID from shared_spaces for a delegated source; required if several spaces grant access"});
        copy_props["destinationSpaceId"] = json!({"type":"string","description":"Exact UUID from shared_spaces for a delegated destination; required if several spaces grant access"});
    }
    vec![
        upload,
        tool(
            "prepare_file_upload",
            "Prepare a short-lived one-file HTTPS upload grant for a local MCP client; call file_transfer_status afterwards.",
            prepare_props,
            vec!["deviceId", "path"],
        ),
        tool(
            "download_device_file",
            "Prepare a short-lived authenticated HTTPS download. Use file_transfer_status until ready. Shared files require both the exact requester OAuth family and transfer capability; browser login alone is never sufficient.",
            download_props,
            vec!["deviceId", "path"],
        ),
        tool(
            "copy_device_file",
            "Copy one file between two authorized online devices without altering the source; inspect status and integrity when done.",
            copy_props,
            vec![
                "sourceDeviceId",
                "sourcePath",
                "destinationDeviceId",
                "destinationPath",
            ],
        ),
        tool(
            "file_transfer_status",
            "Inspect only a transfer created by this exact OAuth account and grant family. On failure read the safe failure code and recovery hint: check a requested missing parent with authorized get_file_info; ask the user before create_directory or retrying. Never automatically create a directory or overwrite a file.",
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
pub(super) fn target_device(name: &str, args: &Value) -> Option<Uuid> {
    match name {
        "copy_device_file" => exact_id(args, "sourceDeviceId"),
        "upload_attachment" | "prepare_file_upload" | "download_device_file" => {
            exact_id(args, "deviceId")
        }
        _ => None,
    }
}
pub(super) fn transfer_id(name: &str, args: &Value) -> Option<Uuid> {
    if matches!(name, "file_transfer_status" | "cancel_file_transfer")
        && fields(args, &["transferId"])
    {
        exact_id(args, "transferId")
    } else {
        None
    }
}

pub(super) fn is_cluster_copy_open(name: &str) -> bool {
    cluster_copy::is_open(name)
}

pub(super) async fn receive_cluster_copy(
    relay: &Relay,
    request: &crate::storage::cluster_forward::ForwardRequest,
    grant: TransferGrant,
) -> Value {
    cluster_copy::receive_open(relay, request, grant).await
}

pub(super) async fn call(
    relay: &Relay,
    grant: TransferGrant,
    name: &str,
    a: Value,
    forwarded: Option<(Uuid, crate::storage::ClusterRoute)>,
    credential: Option<[u8; 32]>,
) -> Value {
    call_identified(relay, grant, name, a, forwarded, credential, None).await
}

pub(super) async fn call_identified(
    relay: &Relay,
    grant: TransferGrant,
    name: &str,
    a: Value,
    forwarded: Option<(Uuid, crate::storage::ClusterRoute)>,
    credential: Option<[u8; 32]>,
    expected_source: Option<SharedRouteProof>,
) -> Value {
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
        if e.delegated() {
            // A transfer ID or old result is not authority. Revoked member,
            // share, OAuth family or changed generation denies both status
            // and cancel (internal cleanup is independent of this API).
            let status = e
                .with_authority(relay, false, |_| {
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
                            if matches!(state.phase, "waiting_upload" | "receiving") {
                                state.phase = "cancelled";
                            } else if state.phase != "finishing" {
                                state.phase = "cancelling";
                            }
                        }
                    }
                    let mut status = e.status();
                    if status["phase"] == "ready"
                        && e.remote_copy_pair.is_none()
                        && e.endpoints.len() == 1
                        && name == "file_transfer_status"
                        && e.not_cancelled()
                    {
                        status["download_url"] =
                            json!(format!("{origin}/file-transfer/download/{id}"));
                        status["authorization_scheme"] = json!("Bearer");
                        if let Some(key) = e.renew_ready() {
                            status["transfer_capability"] = json!(key);
                            status["transfer_capability_header"] =
                                json!("X-AIC-Transfer-Capability");
                            status["expires_in_seconds"] = json!(IDLE_LEASE.as_secs());
                        }
                    }
                    if status["phase"] == "queued"
                        && name == "file_transfer_status"
                        && e.not_cancelled()
                    {
                        e.advance();
                    }
                    Ok(status)
                })
                .ok()
                .flatten();
            if e.cancelled.load(Ordering::Acquire) {
                if e.shared_http
                    && let Some(cluster) = relay.cluster.as_ref()
                {
                    // No successful cancellation response until the proxy-side
                    // fence can also observe the closure of this exact entry.
                    if cluster.close_shared_http(e.id).await.is_err() {
                        return fail(
                            "transfer cancellation outcome uncertain; do not retry automatically",
                        );
                    }
                }
                if !e.usage_started.load(Ordering::Acquire) {
                    settle_transfer_usage(relay, &e, false);
                }
            }
            return status
                .map(result)
                .unwrap_or_else(|| fail("transfer unavailable"));
        }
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
        e.release_cluster_if_terminal();
        let mut status = e.status();
        if matches!(
            status["phase"].as_str(),
            Some("cancelled" | "authorization_lost" | "failed")
        ) && !e.usage_started.load(Ordering::Acquire)
        {
            settle_transfer_usage(relay, &e, false);
        }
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
                "sourceSpaceId",
                "destinationSpaceId",
            ],
        ) {
            return fail("invalid transfer arguments");
        }
        let (Some(source_id), Some(destination_id)) = (
            exact_id(&a, "sourceDeviceId"),
            exact_id(&a, "destinationDeviceId"),
        ) else {
            return fail("transfer endpoints unavailable");
        };
        let dest_id = destination_id;
        let optional_space = |key| match a.get(key) {
            Some(_) => exact_id(&a, key).map(Some),
            None => Some(None),
        };
        let (Some(source_space), Some(destination_space)) = (
            optional_space("sourceSpaceId"),
            optional_space("destinationSpaceId"),
        ) else {
            return fail("invalid shared space selector");
        };
        if let Some(cluster) = relay.cluster.as_ref() {
            let Some((source_spec, source_proof)) =
                cluster_copy_selector(relay, &grant, source_id, source_space).await
            else {
                return fail("transfer source unavailable or ambiguous");
            };
            let Some((dest_spec, _)) =
                cluster_copy_selector(relay, &grant, destination_id, destination_space).await
            else {
                return fail("transfer destination unavailable or ambiguous");
            };
            if source_spec.endpoint.route.node != cluster.node()
                || forwarded.is_some_and(|(_, route)| route != source_spec.endpoint.route)
                || expected_source
                    .as_ref()
                    .is_some_and(|proof| source_proof.as_ref() != Some(proof))
            {
                return fail("shared source route or authority changed; nothing ran");
            }
            if source_spec.shared.is_some() || dest_spec.shared.is_some() {
                if !shared_runtime::cluster::enabled(relay) {
                    return fail("cluster shared file transfer unavailable");
                }
                if source_spec.endpoint.route.node == dest_spec.endpoint.route.node {
                    let (Some(src), Some(dst)) =
                        (path_arg(&a, "sourcePath"), path_arg(&a, "destinationPath"))
                    else {
                        return fail("invalid native paths");
                    };
                    let Some(source) = relay.transfer_endpoint_exact(
                        &grant,
                        source_spec,
                        FileTransferRole::Source,
                    ) else {
                        return fail("shared source unavailable");
                    };
                    let Some(dest) = relay.transfer_endpoint_exact(
                        &grant,
                        dest_spec,
                        FileTransferRole::Destination,
                    ) else {
                        return fail("shared destination unavailable");
                    };
                    let (e, _) = match relay
                        .reserve_transfer(
                            grant,
                            vec![source, dest],
                            "preparing",
                            "download.bin".into(),
                            forwarded,
                            None,
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(error) => return reserve_error(error),
                    };
                    let Some(status) = e
                        .with_authority(relay, false, |_| Ok(e.status()))
                        .ok()
                        .flatten()
                    else {
                        e.cancel();
                        e.phase("authorization_lost");
                        settle_transfer_usage(relay, &e, false);
                        return fail("transfer unavailable");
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
                    return result(status);
                }
                let Some(digest) = credential else {
                    return fail("cluster shared copy authorization unavailable");
                };
                let (Some(src), Some(dst)) =
                    (path_arg(&a, "sourcePath"), path_arg(&a, "destinationPath"))
                else {
                    return fail("invalid native paths");
                };
                let pair = CopyPairAuthority {
                    parent: forwarded.map_or_else(Uuid::new_v4, |(id, _)| id),
                    child: Uuid::new_v4(),
                    source: source_spec,
                    destination: dest_spec,
                };
                let Some(source) =
                    relay.transfer_endpoint_exact(&grant, source_spec, FileTransferRole::Source)
                else {
                    return fail("shared source unavailable");
                };
                let (e, _) = match relay
                    .reserve_transfer(
                        grant,
                        vec![source],
                        "preparing",
                        "download.bin".into(),
                        forwarded,
                        Some(pair),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(error) => return reserve_error(error),
                };
                let status = e
                    .with_authority(relay, false, |_| Ok(e.status()))
                    .ok()
                    .flatten();
                let Some(status) = status else {
                    e.cancel();
                    e.phase("authorization_lost");
                    settle_transfer_usage(relay, &e, false);
                    return fail("transfer unavailable");
                };
                let (r, entry) = (relay.clone(), e.clone());
                tokio::spawn(async move {
                    run(
                        r.clone(),
                        entry.clone(),
                        cluster_copy::copy_worker_remote_shared(&r, &entry, src, dst, pair, digest),
                    )
                    .await
                });
                return result(status);
            }
        }
        let (source, local_dest) = if relay.cluster.is_some() {
            (relay.transfer_endpoint(&grant, source_id), None)
        } else {
            let Some((source, dest)) = relay.copy_endpoints(
                &grant,
                source_id,
                source_space,
                destination_id,
                destination_space,
            ) else {
                return fail(
                    "transfer endpoints unavailable or ambiguous; use exact shared-space UUIDs",
                );
            };
            (Some(source), Some(dest))
        };
        let Some(source) = source else {
            return fail("transfer source unavailable");
        };
        let (Some(src), Some(dst)) = (path_arg(&a, "sourcePath"), path_arg(&a, "destinationPath"))
        else {
            return fail("invalid native paths");
        };
        if let Some(cluster) = relay.cluster.as_ref() {
            let Ok(Some(route)) = cluster.lookup(grant.account, dest_id).await else {
                return fail("destination device not paired, revoked or offline");
            };
            if route.node != cluster.node() {
                let Some(digest) = credential else {
                    return fail("cluster copy authorization unavailable");
                };
                let dest = crate::storage::cluster_runtime::CopyEndpoint {
                    device: dest_id,
                    route,
                };
                let (e, _) = match relay
                    .reserve_transfer(
                        grant,
                        vec![source],
                        "preparing",
                        "download.bin".into(),
                        forwarded,
                        None,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(error) => return reserve_error(error),
                };
                let (r, entry) = (relay.clone(), e.clone());
                tokio::spawn(async move {
                    run(
                        r.clone(),
                        entry.clone(),
                        cluster_copy::copy_worker_remote(&r, &entry, src, dst, dest, digest),
                    )
                    .await
                });
                return result(e.status());
            }
        }
        let Some(dest) = local_dest.or_else(|| relay.transfer_endpoint(&grant, dest_id)) else {
            return fail("destination device does not support this transfer");
        };
        let (e, _) = match relay
            .reserve_transfer(
                grant,
                vec![source, dest],
                "preparing",
                "download.bin".into(),
                forwarded,
                None,
            )
            .await
        {
            Ok(v) => v,
            Err(error) => return reserve_error(error),
        };
        let status = if e.delegated() {
            match e
                .with_authority(relay, false, |_| Ok(e.status()))
                .ok()
                .flatten()
            {
                Some(status) => status,
                None => {
                    e.cancel();
                    e.phase("authorization_lost");
                    settle_transfer_usage(relay, &e, false);
                    return fail("transfer unavailable");
                }
            }
        } else {
            e.status()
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
        return result(status);
    }
    let space = match a.get("spaceId") {
        Some(_) if shared_http_enabled() => match exact_id(&a, "spaceId") {
            Some(id) => Some(id),
            None => return fail("invalid shared space selector"),
        },
        Some(_) => return fail("shared transfer unavailable"),
        None => None,
    };
    let role = if name == "download_device_file" {
        FileTransferRole::Source
    } else {
        FileTransferRole::Destination
    };
    let Some(device) = exact_id(&a, "deviceId") else {
        return fail("invalid transfer device");
    };
    let ep = if let Some(cluster) = relay.cluster.as_ref() {
        let Some((selector, proof)) = cluster_copy_selector(relay, &grant, device, space).await
        else {
            return fail("transfer device unavailable or ambiguous");
        };
        // A forwarded request is tied to the exact immutable selected receipt,
        // never silently substituted with a new membership or owner grant.
        if selector.endpoint.route.node != cluster.node()
            || forwarded.map(|(_, route)| route) != Some(selector.endpoint.route)
            || proof != expected_source
            || (selector.shared.is_some()
                && (!shared_http_enabled() || !shared_runtime::cluster::enabled(relay)))
        {
            return fail("transfer route or authority changed; nothing ran");
        }
        if selector.shared.is_some() && !matches!(cluster.shared_http_ready().await, Ok(true)) {
            return fail(
                "Shared HTTP unavailable while cluster nodes are updating; retry after upgrade",
            );
        }
        relay.transfer_endpoint_exact(&grant, selector, role)
    } else {
        relay.http_transfer_endpoint(&grant, device, space, role)
    };
    let Some(ep) = ep else {
        return fail("device does not support this transfer");
    };
    let Some(path) = path_arg(&a, "path") else {
        return fail("invalid native path");
    };
    match name {
        "upload_attachment" => {
            if !fields(&a, &["deviceId", "path", "overwrite", "file", "spaceId"]) {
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
            let (e, _) = match relay
                .reserve_transfer(
                    grant,
                    vec![ep],
                    "receiving",
                    "download.bin".into(),
                    forwarded,
                    None,
                )
                .await
            {
                Ok(v) => v,
                Err(error) => return reserve_error(error),
            };
            // The native receipt, member/share epoch, exact actor grant and
            // generation remain the authority. Return admission only under
            // that fence, before scheduling even the provider DNS lookup.
            let status = if e.delegated() {
                match e
                    .with_authority(relay, false, |_| Ok(e.not_cancelled().then(|| e.status())))
                    .ok()
                    .flatten()
                    .flatten()
                {
                    Some(status) => Some(status),
                    None => {
                        // No transfer ID was emitted and no worker exists
                        // to clean up a reservation defeated by this race.
                        discard_unpublished_transfer(relay, &e).await;
                        return fail("transfer unavailable");
                    }
                }
            } else {
                None
            };
            let (r, entry) = (relay.clone(), e.clone());
            tokio::spawn(async move {
                run(r.clone(), entry.clone(), async {
                    let fetch = attachment::fetch(
                        &url,
                        entry.max_bytes(),
                        || entry.live(&r),
                        |n| entry.progress(n),
                    );
                    let spool = if entry.delegated() {
                        tokio::select! {
                            biased;
                            _ = entry.cancel_notify.notified() => anyhow::bail!("upload cancelled"),
                            result = fetch => result?,
                        }
                    } else {
                        fetch.await?
                    };
                    // Never cross from provider scratch to native staging
                    // after the exact originating actor/route was revoked.
                    ensure!(entry.live(&r), "transfer authority expired");
                    install_spool(&r, &entry, spool, path, overwrite).await
                })
                .await
            });
            result(status.unwrap_or_else(|| e.status()))
        }
        "prepare_file_upload" => {
            if !fields(&a, &["deviceId", "path", "overwrite", "spaceId"]) {
                return fail("invalid upload arguments");
            }
            let (e, key) = match relay
                .reserve_transfer(
                    grant,
                    vec![ep],
                    "waiting_upload",
                    "download.bin".into(),
                    forwarded,
                    None,
                )
                .await
            {
                Ok(v) => v,
                Err(error) => return reserve_error(error),
            };
            // Native destination is held only in this exact one-file entry,
            // not accepted back from the HTTP data sender. Do not expose a
            // member's raw capability after its final authorization fence.
            let prepare = || {
                let mut s = e.state.lock().unwrap();
                s.upload_target = Some((path, overwrite));
                drop(s);
                let mut response = json!({"transfer_id":e.id,"phase":"waiting_upload","upload_url":format!("{origin}/file-transfer/upload/{}",e.id),"expires_in_seconds":IDLE_LEASE.as_secs(),"max_bytes":e.max_bytes(),"max_request_bytes":HTTP_REQUEST_MAX,"method":"POST","content_type":"application/octet-stream"});
                describe_http_authority(&e, &mut response, &key);
                response
            };
            let response = if e.delegated() {
                e.with_authority(relay, false, |_| Ok(e.not_cancelled().then(prepare)))
                    .ok()
                    .flatten()
                    .flatten()
            } else {
                Some(prepare())
            };
            let Some(response) = response else {
                discard_unpublished_transfer(relay, &e).await;
                return fail("transfer unavailable");
            };
            result(response)
        }
        "download_device_file" => {
            if !fields(&a, &["deviceId", "path", "filename", "spaceId"]) {
                return fail("invalid download arguments");
            }
            let filename = safe_name(
                a.get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| path.rsplit(['/', '\\']).next().unwrap_or("download.bin")),
            );
            let (e, key) = match relay
                .reserve_transfer(grant, vec![ep], "preparing", filename, forwarded, None)
                .await
            {
                Ok(v) => v,
                Err(error) => return reserve_error(error),
            };
            let response = || {
                let mut response = json!({"transfer_id":e.id,"phase":"preparing","download_url":format!("{origin}/file-transfer/download/{}",e.id),"expires_in_seconds":IDLE_LEASE.as_secs(),"max_bytes":e.max_bytes(),"note":if e.delegated() {"Wait for ready, then provide exact requester OAuth Bearer and separate transfer capability."} else {"Wait for ready, then use authenticated browser or exact HTTP authorization header."}});
                describe_http_authority(&e, &mut response, &key);
                response
            };
            let response = if e.delegated() {
                e.with_authority(relay, false, |_| Ok(e.not_cancelled().then(response)))
                    .ok()
                    .flatten()
                    .flatten()
            } else {
                Some(response())
            };
            let Some(response) = response else {
                discard_unpublished_transfer(relay, &e).await;
                return fail("transfer unavailable");
            };
            let (r, entry) = (relay.clone(), e.clone());
            tokio::spawn(async move {
                run(r.clone(), entry.clone(), download_worker(&r, &entry, path)).await
            });
            result(response)
        }
        _ => fail("file transfer operation unavailable"),
    }
}
fn describe_http_authority(e: &Entry, response: &mut Value, key: &str) {
    if e.delegated() {
        response["authorization_scheme"] = json!("Bearer");
        response["transfer_capability_header"] = json!("X-AIC-Transfer-Capability");
        response["transfer_capability"] = json!(key);
    } else {
        response["authorization_header"] = json!(format!("AICTransfer {key}"));
    }
}
/// The OAuth bearer and per-entry capability are separate. A browser session,
/// a transfer URL alone, an owner token or a sibling grant cannot fetch the
/// member's anonymous bytes. Never serialize the bearer or accept it in a URL.
struct HttpAuthority {
    bearer_hash: Option<[u8; 32]>,
}
impl HttpAuthority {
    async fn capture(relay: &Relay, e: &Entry, h: &HeaderMap, download: bool) -> Option<Self> {
        if !e.delegated() {
            return ((download && relay.admin_get(h) == Some(Scope::Tenant(e.grant.account)))
                || entry_capability(e, h))
            .then_some(Self { bearer_hash: None });
        }
        if !shared_http_enabled()
            || !shared_runtime::relay_enabled(relay)
            || !e.shared_http
            || e.remote_copy_pair.is_some()
            || e.endpoints.len() != 1
        {
            return None;
        }
        let role_matches = match &e.endpoints[0].authority {
            EndpointAuthority::Delegated { role, .. } => match role {
                FileTransferRole::Source => download,
                FileTransferRole::Destination => !download,
            },
            EndpointAuthority::Owned => false,
        };
        if !role_matches {
            return None;
        }
        let mut caps = h.get_all("x-aic-transfer-capability").iter();
        let key = caps.next()?.to_str().ok()?;
        if caps.next().is_some()
            || !crate::wire::canonical_device_secret(key)
            || !e.capability.lock().ok()?.matches(key, Instant::now())
        {
            return None;
        }
        let token = bearer(h)?;
        let principal = relay
            .oauth
            .as_ref()?
            .authorize_tenant(Some(token))
            .await
            .ok()?;
        if principal.account_id() != e.grant.account || principal.client_id() != e.grant.client_id {
            return None;
        }
        let this = Self {
            bearer_hash: Some(digest(token)),
        };
        this.current(relay, e).then_some(this)
    }
    fn current(&self, relay: &Relay, e: &Entry) -> bool {
        if let Some(hash) = &self.bearer_hash {
            // No network introspection per chunk; check the exact live access
            // row inside the family/member/receipt/generation SQL fence.
            e.not_cancelled()
                && e.with_authority_bearer(relay, false, Some(hash), |_| Ok(e.not_cancelled()))
                    .ok()
                    .flatten()
                    == Some(true)
        } else if e.delegated() {
            false
        } else {
            e.live(relay)
        }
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
    let Some(e) = relay.transfer_entry(id) else {
        return http_error(StatusCode::NOT_FOUND);
    };
    let Some(http) = HttpAuthority::capture(&relay, &e, &h, false).await else {
        return http_error(StatusCode::NOT_FOUND);
    };
    if !http.current(&relay, &e) {
        return http_error(StatusCode::NOT_FOUND);
    }
    // The completed delegated operation may have already released its
    // cluster work guard, but its authorized terminal status remains live.
    // A replay/concurrent body is a conflict, not a transient outage. Never
    // reserve or consume raw input merely to recognize a spent upload.
    let upload_waiting = || {
        e.state
            .lock()
            .is_ok_and(|state| state.phase == "waiting_upload" && state.upload_target.is_some())
    };
    let shared_conflict = || {
        http_error(if http.current(&relay, &e) {
            StatusCode::CONFLICT
        } else {
            StatusCode::NOT_FOUND
        })
    };
    if e.shared_http && !upload_waiting() {
        return shared_conflict();
    }
    let Ok(_cluster_work) = e.hold_cluster() else {
        // The final native worker can finish between the first state
        // observation and guard acquisition. Preserve the exact denial.
        if e.shared_http && !upload_waiting() {
            return shared_conflict();
        }
        return http_error(StatusCode::SERVICE_UNAVAILABLE);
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
    // Delegated data uses the same bounded microbatch as the ingress proxy,
    // because private TLS can split those authorized batches again. The gate
    // runs immediately before the batch is yielded to the synchronous spool
    // append (no intervening await); the outer cancellation/deadline still
    // takes priority. Ordinary upload keeps its existing frame semantics.
    let shared = e.shared_http;
    let mut stream: Pin<
        Box<
            dyn futures_util::Stream<Item = std::result::Result<bytes::Bytes, std::io::Error>>
                + Send,
        >,
    > = if shared {
        let (r, entry) = (relay.clone(), e.clone());
        let auth = HttpAuthority {
            bearer_hash: http.bearer_hash,
        };
        let gate: crate::storage::cluster_data::SharedHttpGate =
            Arc::new(move || auth.current(&r, &entry));
        Box::pin(crate::storage::cluster_data::gated_data(
            body.into_data_stream(),
            gate,
            None,
        ))
    } else {
        Box::pin(
            body.into_data_stream()
                .map(|item| item.map_err(std::io::Error::other)),
        )
    };
    let receive = async {
        loop {
            if !shared {
                ensure!(http.current(&relay, &e), "transfer authority changed");
            }
            let next = tokio::select! {
                biased;
                _ = e.cancel_notify.notified() => anyhow::bail!("upload cancelled"),
                item = tokio::time::timeout_at(tokio::time::Instant::from_std(e.deadline()), stream.next()) => item.map_err(|_| anyhow::anyhow!("upload interrupted"))?,
            };
            let Some(chunk) = next else { break };
            let chunk = chunk.map_err(|_| anyhow::anyhow!("upload interrupted"))?;
            if !shared {
                ensure!(http.current(&relay, &e), "transfer authority changed");
            } else {
                ensure!(e.not_cancelled(), "transfer authority changed");
            }
            ensure!(spool.size.checked_add(chunk.len() as u64).is_some_and(|n| n <= limit), "upload exceeds declared range");
            spool.append(&chunk)?;
            crate::abuse::record_relay_in(chunk.len() as u64);
            e.progress(spool.size);
        }
        ensure!(range.is_none() && length.is_none() || spool.size == limit, "truncated upload");
        ensure!(http.current(&relay, &e), "transfer authority changed");
        Ok::<(), anyhow::Error>(())
    }.await;
    if let Err(error) = receive {
        let no_space = error.is::<ScratchSpaceUnavailable>();
        let resumable = spool.rollback(checkpoint).is_ok() && http.current(&relay, &e);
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
            if state.phase == "failed" {
                state.failure = Some(if no_space {
                    "insufficient_free_scratch_space"
                } else {
                    "upload_failed"
                });
            }
        }
        drop(state);
        e.release_cluster_if_terminal();
        return http_error(if no_space {
            StatusCode::INSUFFICIENT_STORAGE
        } else {
            StatusCode::BAD_REQUEST
        });
    }
    let received = spool.size;
    if received > start {
        e.touch_upload();
    }
    let complete = total.is_none_or(|n| n == received);
    if !http.current(&relay, &e) {
        // The locally held spool drops without native dispatch.
        return http_error(StatusCode::NOT_FOUND);
    }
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
    let Some(e) = relay.transfer_entry(id) else {
        return http_error(StatusCode::NOT_FOUND);
    };
    let Some(http) = HttpAuthority::capture(&relay, &e, &h, true).await else {
        return http_error(StatusCode::NOT_FOUND);
    };
    if !http.current(&relay, &e) {
        return http_error(StatusCode::NOT_FOUND);
    }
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
    let Ok(cluster_work) = e.hold_cluster() else {
        return http_error(StatusCode::SERVICE_UNAVAILABLE);
    };
    let stream = futures_util::stream::unfold(
        (relay, e, spool, start, working, cluster_work, http),
        move |(r, e, p, offset, working, cluster_work, http)| async move {
            if offset >= end {
                return None;
            }
            if !http.current(&r, &e) {
                return Some((
                    Err::<bytes::Bytes, _>(std::io::Error::other("authorization changed")),
                    (r, e, p, u64::MAX, working, cluster_work, http),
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
            if !http.current(&r, &e) {
                return Some((
                    Err(std::io::Error::other("authorization changed")),
                    (r, e, p, u64::MAX, working, cluster_work, http),
                ));
            }
            match read {
                Ok(Ok(bytes)) => {
                    crate::abuse::record_relay_out(bytes.len() as u64);
                    e.advance();
                    Some((
                        Ok(bytes),
                        (r, e, p, offset + count as u64, working, cluster_work, http),
                    ))
                }
                _ => Some((
                    Err(std::io::Error::other("download interrupted")),
                    (r, e, p, u64::MAX, working, cluster_work, http),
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
            "/file-transfer/internal-copy/{id}/data",
            post(cluster_copy::http_data),
        )
        .route(
            "/file-transfer/internal-copy/{id}/finish",
            post(cluster_copy::http_finish),
        )
        .route(
            "/file-transfer/internal-copy/{id}/abort",
            post(cluster_copy::http_abort),
        )
        .route(
            "/file-transfer/download/{id}",
            get(http_download).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn buffered_control_precedes_maintenance_when_both_ready() {
        use std::future::ready;
        assert!(matches!(
            transfer_input(ready("exact_ack"), ready(()), true).await,
            TransferInput::Frame("exact_ack")
        ));
        assert!(matches!(
            transfer_input(ready("next_frame"), ready(()), false).await,
            TransferInput::Heartbeat
        ));
        assert!(matches!(
            transfer_input(std::future::pending::<()>(), ready(()), true).await,
            TransferInput::Heartbeat
        ));
    }

    #[test]
    fn transfer_reservation_and_independent_stream_hold_drain() {
        use crate::storage::{ClusterGate, ClusterWork};
        let gate = ClusterGate::new();
        assert!(gate.activate());
        let mut reservation =
            ClusterTransferWork::Active(gate.admit(ClusterWork::Transfer).unwrap());
        let worker = reservation.hold().unwrap().unwrap();
        assert!(gate.begin_drain());
        assert!(gate.admit(ClusterWork::Transfer).is_none());
        let stream = reservation.hold().unwrap().unwrap();
        reservation.release();
        assert!(reservation.hold().is_err());
        assert!(!gate.try_seal());
        drop(worker);
        assert!(!gate.try_seal());
        drop(stream);
        assert!(gate.try_seal());
        assert!(ClusterTransferWork::Standalone.hold().unwrap().is_none());
    }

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
    fn public_negotiation_only_uses_actual_socket_global_ip() {
        let mut h = HeaderMap::new();
        h.insert(
            PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
            HeaderValue::from_static(PUBLIC_DIRECT_FILE_TRANSFER_VERSION),
        );
        h.insert("cf-connecting-ip", HeaderValue::from_static("8.8.8.8"));
        h.insert("x-forwarded-for", HeaderValue::from_static("8.8.8.8"));
        assert!(observed_public_direct_ip(&h, None).is_none());
        for denied in [
            "127.0.0.1",
            "172.19.0.2",
            "10.0.0.1",
            "169.254.1.2",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "192.0.2.1",
        ] {
            assert!(observed_public_direct_ip(&h, Some(denied.parse().unwrap())).is_none());
        }
        let observed: IpAddr = "11.42.0.2".parse().unwrap();
        assert_eq!(
            observed_public_direct_ip(&h, Some(observed)),
            Some(observed)
        );
        h.append(
            PUBLIC_DIRECT_FILE_TRANSFER_HEADER,
            HeaderValue::from_static(PUBLIC_DIRECT_FILE_TRANSFER_VERSION),
        );
        assert!(observed_public_direct_ip(&h, Some(observed)).is_none());
    }
    #[test]
    fn terminal_diagnostics_use_only_typed_codes_and_never_guess_commit() {
        use FileTransferErrorCode as Code;
        use NativeTransferStage as Stage;
        for (stage, code, expected) in [
            (Stage::SourceOpen, Code::NotFound, "source_path_not_found"),
            (
                Stage::DestinationOpen,
                Code::NotFound,
                "destination_path_not_found",
            ),
            (
                Stage::DestinationOpen,
                Code::IoFailure,
                "destination_unavailable",
            ),
            (Stage::SourceOpen, Code::IoFailure, "source_unavailable"),
            (
                Stage::SourceRead,
                Code::PermissionDenied,
                "source_permission_denied",
            ),
            (
                Stage::DestinationWrite,
                Code::PermissionDenied,
                "destination_permission_denied",
            ),
            (
                Stage::DestinationOpen,
                Code::PendingConflict,
                "destination_conflict_or_exists",
            ),
            (
                Stage::SourceFinish,
                Code::HashMismatch,
                "integrity_mismatch",
            ),
            (Stage::Control, Code::LimitExceeded, "peer_capacity_limit"),
        ] {
            let error = native_failure(stage, code);
            assert_eq!(
                safe_terminal_failure(&error, "failed", true),
                Some(expected)
            );
            assert_eq!(
                safe_terminal_failure(&error, "commit_uncertain", true),
                Some("commit_uncertain")
            );
            assert_eq!(safe_terminal_failure(&error, "cancelled", true), None);
        }
        let untrusted = anyhow::anyhow!("private path /tmp/secret?token=123");
        assert_eq!(
            safe_terminal_failure(&untrusted, "failed", true),
            Some("transfer_failed")
        );
        assert_eq!(
            safe_terminal_failure(&untrusted, "failed", false),
            Some("transfer_authority_or_peer_unavailable")
        );
    }
    #[test]
    fn cancel_closes_download_even_with_stalled_http_handle() {
        let mut spool = Spool::create(STREAM_MAX).unwrap();
        spool.append(b"synthetic").unwrap();
        let shared = Arc::new(Mutex::new(Some(spool)));
        let stalled = shared.clone();
        let mut state = TransferState {
            phase: "ready",
            failure: None,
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
            remote_copy_pair: None,
            shared_http: false,
            cluster_work: Mutex::new(ClusterTransferWork::Standalone),
            lease: Mutex::new(Lease::new(Instant::now())),
            capability: Mutex::new(Capability::new(&secret())),
            native_started: AtomicBool::new(false),
            usage_started: AtomicBool::new(false),
            native_id: OnceLock::new(),
            request_sequence: Arc::new(AtomicU64::new(0)),
            _metadata: Arc::new(MemoryBudget::default())
                .reserve(METADATA_BYTES)
                .unwrap(),
            cancelled: AtomicBool::new(false),
            cancel_notify: tokio::sync::Notify::new(),
            state: Mutex::new(TransferState {
                phase: "ready",
                failure: None,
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
    fn v2_sequences_and_hash_progress_are_exact_and_monotonic() {
        let counter = AtomicU64::new(0);
        assert_eq!(next_native_uuid(&counter).unwrap(), Uuid::from_u128(1));
        assert_eq!(next_native_uuid(&counter).unwrap(), Uuid::from_u128(2));
        counter.store(u64::MAX, Ordering::Release);
        assert!(next_native_uuid(&counter).is_err());
        let ctx = FileTransferContext {
            device_id: Uuid::new_v4(),
            session_generation: Uuid::new_v4(),
            transfer_id: Uuid::from_u128(1),
            request_id: Uuid::from_u128(2),
            access_grant: AccessGrant::new(
                crate::wire::AccessMode::FullLinuxRootV1,
                Uuid::new_v4(),
                1,
                "a".repeat(64),
            )
            .unwrap(),
        };
        let request = FileTransferRequest::new(
            ctx.clone(),
            Op::OpenRead {
                path: "/synthetic".into(),
            },
        );
        let first = FileTransferProgress::new(ctx.clone(), 20, STREAM_MAX + 1);
        let second = FileTransferProgress::new(ctx.clone(), 30, STREAM_MAX + 1);
        assert!(!advancing_hash_progress(
            &first, &request, None, STREAM_MAX, None
        ));
        assert!(advancing_hash_progress(
            &first,
            &request,
            None,
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            None
        ));
        assert!(advancing_hash_progress(
            &second,
            &request,
            Some((20, STREAM_MAX + 1)),
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            None
        ));
        assert!(!advancing_hash_progress(
            &first,
            &request,
            Some((20, STREAM_MAX + 1)),
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            None
        ));
        let wrong_total = FileTransferProgress::new(ctx.clone(), 30, STREAM_MAX + 2);
        assert!(!advancing_hash_progress(
            &wrong_total,
            &request,
            Some((20, STREAM_MAX + 1)),
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            None
        ));
        let mut foreign = ctx.clone();
        foreign.request_id = Uuid::from_u128(3);
        assert!(!advancing_hash_progress(
            &FileTransferProgress::new(foreign, 20, STREAM_MAX + 1),
            &request,
            None,
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            None
        ));
        let finish = FileTransferRequest::new(ctx, Op::Finish);
        assert!(!advancing_hash_progress(
            &second,
            &finish,
            None,
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            Some(50)
        ));
        assert!(advancing_hash_progress(
            &second,
            &finish,
            None,
            FILE_TRANSFER_MAX_NATIVE_BYTES,
            Some(STREAM_MAX + 1)
        ));
    }
    #[test]
    fn exact_capacity_capability_and_short_lived_download_key() {
        let mut h = HeaderMap::new();
        h.insert(
            FILE_TRANSFER_CAPACITY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_CAPACITY_VERSION),
        );
        assert!(capacity_negotiated(&h));
        h.append(
            FILE_TRANSFER_CAPACITY_HEADER,
            HeaderValue::from_static(FILE_TRANSFER_CAPACITY_VERSION),
        );
        assert!(!capacity_negotiated(&h));
        let now = Instant::now();
        let key = secret();
        let mut cap = Capability::new(&key);
        assert!(cap.matches(&key, now));
        cap.expires = now;
        assert!(!cap.matches(&key, now));
        let new_key = secret();
        cap = Capability::new(&new_key);
        assert!(!cap.matches(&key, now) && cap.matches(&new_key, now));
        h.clear();
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_static("bytes 1073741824-1073741824/1073741825"),
        );
        assert_eq!(upload_range(&h, STREAM_MAX), None);
        assert_eq!(
            upload_range(&h, FILE_TRANSFER_MAX_NATIVE_BYTES),
            Some(Some((1073741824, 1073741825, 1073741825)))
        );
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
