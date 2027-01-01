//! An offer lives for exactly one authenticated connection. No caller
//! supplies a path, command, package URL, version, or signing key.
use super::*;
use crate::storage::{
    ClusterRoute,
    cluster_web_update::{self as db_update, Observation, OfferMetadata},
    cluster_web_update_wire::{Outcome, WebUpdateRequest},
};
use ai_commander_protocol::official_update::{
    ReleasePlatform, StableVersion, UPDATE_BUSY_HEADER, UPDATE_BUSY_VERSION, UPDATE_HEADER,
    UPDATE_VERSION, UpdateFrame, UpdateIntent, UpdateOutcome, VerifiedRelease, parse_update_frame,
    verify_release,
};
use sha2::{Digest, Sha256};

// The public key is pinned at build time in the shared protocol crate.
pub(super) const PUBLISHER_PUBLIC_KEY: [u8; 32] =
    ai_commander_protocol::official_update::PUBLISHER_PUBLIC_KEY;

// A release build pins the independently reviewed public key and exact
// signed envelope together. Enable once official-release.json is signed via
// .github/workflows/sign-release.yml.
const RELEASE: Option<(&[u8; 32], &[u8])> = None;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn negotiated(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(UPDATE_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(UPDATE_VERSION) && values.next().is_none()
}
pub(super) fn busy_negotiated(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(UPDATE_BUSY_HEADER).iter();
    negotiated(headers)
        && values.next().and_then(|v| v.to_str().ok()) == Some(UPDATE_BUSY_VERSION)
        && values.next().is_none()
}

#[derive(Clone)]
pub(super) struct Offer {
    id: Uuid,
    release: VerifiedRelease,
    platform: ReleasePlatform,
    busy: bool,
    tx: mpsc::Sender<RequestUpdate>,
}
// One attempt lives with the device, not the HTTP request or Vue instance.
#[derive(Clone)]
pub(super) struct Attempt {
    id: Uuid,
    version: String,
    state: Arc<Mutex<(Phase, Instant)>>,
    started: Instant,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Working,
    Handoff,
    Busy,
    Rejected,
    Unknown,
    Success,
}
impl Attempt {
    fn new(offer: &Offer) -> Self {
        Self {
            id: offer.id,
            version: offer.release.version().canonical(),
            state: Arc::new(Mutex::new((Phase::Working, Instant::now()))),
            started: Instant::now(),
        }
    }
    fn set(&self, phase: Phase) {
        let mut state = self.state.lock().unwrap();
        *state = (phase, Instant::now());
    }
    pub(super) fn summary(&self, running: Option<&str>) -> Option<Value> {
        let mut state = self.state.lock().unwrap();
        if matches!(state.0, Phase::Working | Phase::Handoff | Phase::Unknown)
            && running == Some(self.version.as_str())
        {
            *state = (Phase::Success, Instant::now());
        } else if matches!(state.0, Phase::Working | Phase::Handoff)
            && self.started.elapsed() >= Duration::from_secs(120)
        {
            *state = (Phase::Unknown, Instant::now());
        }
        let (phase, changed) = *state;
        let label = match phase {
            Phase::Working | Phase::Handoff => "updating",
            Phase::Busy => "busy",
            Phase::Rejected => "rejected",
            Phase::Unknown => "unknown",
            Phase::Success => "success",
        };
        let retention = if phase == Phase::Success { 10 } else { 300 };
        (changed.elapsed() < Duration::from_secs(retention))
            .then(|| json!({"id":self.id,"version":self.version,"phase":label}))
    }
}
struct AttemptGuard(Attempt);
impl Drop for AttemptGuard {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        if state.0 == Phase::Working {
            *state = (Phase::Unknown, Instant::now());
        }
    }
}

#[derive(Clone, Copy)]
enum RequestDisposition {
    Requested,
    Rejected,
    Busy,
}

pub(super) struct RequestUpdate {
    offer: Offer,
    headers: HeaderMap,
    done: oneshot::Sender<RequestDisposition>,
    attempt: AttemptGuard,
    cluster_guard: Option<crate::storage::ClusterGuard>,
}

fn eligible(
    release: &VerifiedRelease,
    current: StableVersion,
    platform: ReleasePlatform,
) -> Option<VerifiedRelease> {
    let time = now();
    (release.version() > current
        && time < release.expires_at()
        && release.artifact(platform).is_some())
    .then(|| release.clone())
}

fn live_release(
    platform: ReleasePlatform,
    component: bool,
    current: StableVersion,
) -> Option<VerifiedRelease> {
    // RELEASE remains the isolated fixture source substitution only. Product
    // uses the already signature/hash-verified immutable channel snapshot.
    if let Some((key, envelope)) = RELEASE {
        let release = verify_release(envelope, key, now(), current, 0).ok()?;
        release.artifact(platform)?;
        return Some(release);
    }
    let channel = if component {
        release_channel::component_for_offers(platform)
            .ok()?
            .or(release_channel::active().ok()?)
    } else {
        release_channel::active().ok()?
    }?;
    eligible(channel.verified(), current, platform)
}

pub(super) fn legacy_windows_manual_version(
    current: Option<&str>,
    platform: Option<DevicePlatform>,
) -> Option<String> {
    let platform = match platform? {
        DevicePlatform::Linux => ReleasePlatform::Linux,
        DevicePlatform::Windows => ReleasePlatform::Windows,
        DevicePlatform::Android => return None,
    };
    let version = StableVersion::parse(current?).ok()?;
    if version <= StableVersion::parse(release_channel::LEGACY_UNIFIED).ok()? {
        if let Some(channel) = release_channel::component_for_offers(platform).ok()? {
            return Some(
                eligible(channel.verified(), version, platform)?
                    .version()
                    .canonical(),
            );
        }
    }
    if platform != ReleasePlatform::Windows || version >= StableVersion::parse("v0.3.3").ok()? {
        return None;
    }
    Some(
        live_release(platform, false, version)?
            .version()
            .canonical(),
    )
}

/// The permanently negotiated capability and update sender belong to the
/// authenticated connection, not to a particular release offer. Refreshing
/// the channel does not require a device reconnect. A consumed manifest is
/// never reoffered to this connection, even if its pointer is republished.
#[derive(Clone)]
pub(super) struct ConnectionUpdates {
    current: StableVersion,
    platform: ReleasePlatform,
    tx: mpsc::Sender<RequestUpdate>,
    last_candidate: Option<String>,
    consumed: Option<String>,
    inflight: Option<Uuid>,
    busy: bool,
    offer: Option<Offer>,
}

pub(super) fn offer(
    enabled: bool,
    busy: bool,
    current: Option<&str>,
    platform: Option<DevicePlatform>,
    tx: mpsc::Sender<RequestUpdate>,
) -> Option<ConnectionUpdates> {
    if !enabled {
        return None;
    }
    let platform = match platform? {
        DevicePlatform::Linux => ReleasePlatform::Linux,
        DevicePlatform::Windows => ReleasePlatform::Windows,
        DevicePlatform::Android => return None,
    };
    let version = StableVersion::parse(current?).ok()?;
    // Preserve the old Windows one-time local upgrade prerequisite.
    if platform == ReleasePlatform::Windows && version < StableVersion::parse("v0.3.3").ok()? {
        return None;
    }
    Some(ConnectionUpdates {
        current: version,
        platform,
        tx,
        last_candidate: None,
        consumed: None,
        inflight: None,
        busy,
        offer: None,
    })
}

impl ConnectionUpdates {
    fn candidate(&self) -> Option<VerifiedRelease> {
        if self.tx.is_closed() {
            return None;
        }
        let component =
            self.current > StableVersion::parse(release_channel::LEGACY_UNIFIED).ok()?;
        // Legacy clients never receive component URLs through the fixed
        // unified manifest. An invalid pointer is not fallback authority.
        if !component
            && RELEASE.is_none()
            && release_channel::component_for_offers(self.platform)
                .ok()?
                .is_some()
        {
            return None;
        }
        live_release(self.platform, component, self.current)
    }
    pub(super) fn in_flight(&self) -> bool {
        self.inflight.is_some()
    }
    fn refresh(&mut self) {
        if self.in_flight() {
            return;
        }
        let Some(release) = self.candidate() else {
            self.offer = None;
            self.last_candidate = None;
            return;
        };
        let identity = release.manifest_sha256();
        if self.last_candidate.as_deref() == Some(identity) {
            return;
        }
        self.last_candidate = Some(identity.to_owned());
        self.offer = if self.consumed.as_deref() == Some(identity) {
            None
        } else {
            Some(Offer {
                id: Uuid::new_v4(),
                release,
                platform: self.platform,
                busy: self.busy,
                tx: self.tx.clone(),
            })
        };
    }
    pub(super) fn summary(&mut self) -> Option<Value> {
        self.refresh();
        self.offer.as_ref().and_then(Offer::summary)
    }
    fn metadata(&mut self) -> Option<OfferMetadata> {
        self.refresh();
        let offer = self.offer.as_ref()?;
        offer.summary()?;
        Some(offer.metadata())
    }
    fn take_current(&mut self, id: Uuid) -> Option<Offer> {
        if self.in_flight() {
            return None;
        }
        self.refresh();
        let target = self.offer.as_ref()?;
        if target.id != id || target.summary().is_none() {
            return None;
        }
        let offer = self.offer.take()?;
        self.consumed = Some(offer.release.manifest_sha256().to_owned());
        self.inflight = Some(offer.id);
        Some(offer)
    }
    // Only the exact current attempt may clear inflight. A confirmed busy
    // refusal is not a commit and permits a fresh *manual* offer ID.
    fn finish_current(&mut self, offer: &Offer, busy: bool) -> Option<()> {
        if self.inflight != Some(offer.id)
            || self.consumed.as_deref() != Some(offer.release.manifest_sha256())
        {
            return None;
        }
        self.inflight = None;
        self.last_candidate = None;
        if busy {
            self.consumed = None;
        }
        self.refresh();
        Some(())
    }
}

impl Offer {
    fn metadata(&self) -> OfferMetadata {
        OfferMetadata {
            id: self.id,
            version: self.release.version().canonical(),
            manifest_hash: self.release.manifest_sha256().to_owned(),
        }
    }
    fn summary(&self) -> Option<Value> {
        (!self.tx.is_closed() && now() < self.release.expires_at())
            .then(|| json!({"id": self.id, "version": self.release.version().canonical()}))
    }
}

fn binding_hash(d: &Device) -> Option<[u8; 32]> {
    hash_binding(d.binding.as_ref()?)
}
pub(super) fn hash_binding(b: &crate::device_binding::DeviceBinding) -> Option<[u8; 32]> {
    Some(Sha256::digest(serde_json::to_vec(&b.stamp()).ok()?).into())
}
fn observation(
    s: &Relay,
    stamp: &FullRuntimeStamp,
) -> Option<(AccountId, ClusterRoute, Observation)> {
    s.with_current_runtime(stamp, |i| {
        if !i.durable_cluster_device_matches(stamp.device_id(), i.devices.get(&stamp.device_id())?)
        {
            return None;
        }
        let d = i.devices.get_mut(&stamp.device_id())?;
        let Scope::Tenant(account) = d.scope else {
            return None;
        };
        let binding_hash = binding_hash(d)?;
        let conn = d.conn.as_mut()?;
        let route = conn.cluster_route?;
        let offer = conn.update.as_mut().and_then(ConnectionUpdates::metadata);
        let manual_version = if offer.is_none() {
            legacy_windows_manual_version(conn.release_version.as_deref(), d.platform)
        } else {
            None
        };
        Some((
            account,
            route,
            Observation {
                binding_hash,
                offer,
                manual_version,
            },
        ))
    })
}
pub(super) struct ObservationTask(tokio::task::JoinHandle<()>);
impl Drop for ObservationTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}
pub(super) fn observe_cluster(s: &Relay, stamp: &FullRuntimeStamp) -> Option<ObservationTask> {
    s.cluster_runtime()?;
    let relay = s.clone();
    let stamp = stamp.clone();
    Some(ObservationTask(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if relay.with_current_runtime(&stamp, |_| Some(())).is_none() {
                break;
            }
            publish_cluster(&relay, &stamp).await;
        }
    })))
}
pub(super) async fn publish_cluster(s: &Relay, stamp: &FullRuntimeStamp) {
    let Some(cluster) = s.cluster_runtime() else {
        return;
    };
    if let Some((account, route, observed)) = observation(s, stamp) {
        // Display metadata failure never disrupts the native connection.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            cluster.publish_web_update(account, stamp.device_id(), route, observed),
        )
        .await;
    }
}
pub(super) async fn sync_cluster_attempt(s: &Relay, stamp: &FullRuntimeStamp, scope: Scope) {
    let Some(cluster) = s.cluster_runtime() else {
        return;
    };
    let Scope::Tenant(account) = scope else {
        return;
    };
    let state = {
        let i = s.inner.lock().unwrap();
        i.devices
            .get(&stamp.device_id())
            .filter(|d| d.scope == scope)
            .and_then(|d| {
                let route = d
                    .conn
                    .as_ref()
                    .filter(|c| c.runtime.as_ref() == Some(stamp))?
                    .cluster_route?;
                let attempt = d.update_attempt.as_ref()?;
                let phase = attempt.state.lock().ok()?.0;
                let phase = match phase {
                    Phase::Working | Phase::Handoff => db_update::Phase::Updating,
                    Phase::Busy => db_update::Phase::Busy,
                    Phase::Rejected => db_update::Phase::Rejected,
                    Phase::Unknown => db_update::Phase::Unknown,
                    Phase::Success => return None,
                };
                Some((route, attempt.id, phase))
            })
    };
    if let Some((route, offer, phase)) = state {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            cluster.set_web_update_phase(account, stamp.device_id(), route, offer, phase),
        )
        .await;
    }
}
fn response_for(outcome: Outcome) -> Response {
    match outcome {
        Outcome::Requested { version, accepted } => {
            let mut response = private_json(json!({"status":"requested","version":version}));
            if accepted {
                *response.status_mut() = StatusCode::ACCEPTED;
            }
            response
        }
        Outcome::Unauthorized => status(StatusCode::UNAUTHORIZED, "owner session required"),
        Outcome::Unavailable => status(StatusCode::NOT_FOUND, "update unavailable"),
        Outcome::Stale => status(StatusCode::CONFLICT, "update unavailable"),
        Outcome::Busy => status(StatusCode::CONFLICT, "update_busy"),
        Outcome::Declined => status(StatusCode::CONFLICT, "update declined"),
        Outcome::Unknown => status(StatusCode::BAD_GATEWAY, "update not confirmed"),
    }
}
fn duplicate(version: String, phase: db_update::Phase) -> Outcome {
    match phase {
        db_update::Phase::Updating | db_update::Phase::Success => Outcome::Requested {
            version,
            accepted: true,
        },
        db_update::Phase::Busy => Outcome::Busy,
        db_update::Phase::Rejected => Outcome::Declined,
        db_update::Phase::Admitting | db_update::Phase::Unknown => Outcome::Unknown,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    device_id: Uuid,
    offer_id: Uuid,
    #[serde(default)]
    background: bool,
}

pub(super) async fn request(
    State(s): State<Relay>,
    headers: HeaderMap,
    Json(selection): Json<Selection>,
) -> Response {
    let Some(scope) = s
        .admin_post(&headers)
        .filter(|_| s.admin_session.is_some() || s.tenant)
    else {
        return response_for(Outcome::Unauthorized);
    };
    if let Some(cluster) = s.cluster_runtime() {
        let Scope::Tenant(account) = scope else {
            return response_for(Outcome::Unauthorized);
        };
        // Preserve the established explicit Busy response for a newly
        // arriving browser request on a draining/pinned ingress. Acquire
        // the real counted admission before any route/capability lookup.
        let Some(ingress) = cluster.admit(crate::storage::ClusterWork::Session) else {
            return response_for(Outcome::Busy);
        };
        let route = match cluster.lookup(account, selection.device_id).await {
            Ok(Some(route)) => route,
            Ok(None) => return response_for(Outcome::Unavailable),
            Err(_) => return response_for(Outcome::Unknown),
        };
        if !matches!(
            cluster
                .web_update_supported(account, selection.device_id, route)
                .await,
            Ok(true)
        ) {
            return response_for(Outcome::Unavailable);
        }
        if route.node != cluster.node() {
            let Ok(request) = WebUpdateRequest::new(
                cluster.node(),
                route,
                account,
                selection.device_id,
                selection.offer_id,
                selection.background,
                &headers,
            ) else {
                return response_for(Outcome::Unauthorized);
            };
            // No automatic retry after NATS uncertainty. Poll the exact offer's
            // durable attempt instead of issuing a second cloud update.
            return response_for(
                cluster
                    .forward_web_update(&request, &ingress)
                    .await
                    .unwrap_or(Outcome::Unknown),
            );
        }
        return response_for(request_local(&s, headers, selection, scope, Some(route)).await);
    }
    response_for(request_local(&s, headers, selection, scope, None).await)
}

pub(super) async fn receive_cluster(s: &Relay, request: &WebUpdateRequest) -> Outcome {
    let Some(cluster) = s.cluster_runtime() else {
        return Outcome::Unavailable;
    };
    let Ok((account, headers)) = request.validate(cluster.node()) else {
        return Outcome::Unauthorized;
    };
    if !matches!(cluster.peer_live(request.from).await, Ok(true)) {
        return Outcome::Unavailable;
    }
    let scope = Scope::Tenant(account);
    if s.admin_post(&headers) != Some(scope) {
        return Outcome::Unauthorized;
    }
    if !matches!(cluster.lookup(account,request.device).await,Ok(Some(route)) if route==request.route)
    {
        return Outcome::Stale;
    }
    request_local(
        s,
        headers,
        Selection {
            device_id: request.device,
            offer_id: request.offer,
            background: request.background,
        },
        scope,
        Some(request.route),
    )
    .await
}

async fn request_local(
    s: &Relay,
    headers: HeaderMap,
    selection: Selection,
    scope: Scope,
    expected_route: Option<ClusterRoute>,
) -> Outcome {
    // Hold this admission through the queued native exchange, even after
    // an asynchronous browser request returns. A draining node cannot
    // accept a new update while preparing an idle device handoff.
    let cluster_guard = match s.cluster_runtime() {
        Some(cluster) => match cluster.admit(crate::storage::ClusterWork::Session) {
            Some(guard) => Some(guard),
            None => return Outcome::Busy,
        },
        None => None,
    };
    let stamp = {
        let inner = s.inner.lock().unwrap();
        inner
            .devices
            .get(&selection.device_id)
            .filter(|d| d.scope == scope && !d.revoked)
            .and_then(|d| d.conn.as_ref()?.runtime.clone())
    };
    let Some(stamp) = stamp else {
        return Outcome::Unavailable;
    };
    let reservation = if let Some(cluster) = s.cluster_runtime() {
        let Some((account, route, observed)) = observation(s, &stamp) else {
            return Outcome::Unavailable;
        };
        if scope != Scope::Tenant(account) || expected_route != Some(route) {
            return Outcome::Stale;
        }
        let binding = observed.binding_hash;
        if !matches!(
            cluster
                .publish_web_update(account, selection.device_id, route, observed)
                .await,
            Ok(true)
        ) {
            return Outcome::Stale;
        }
        // SQL reservation is one exact offer on one ready socket. Replays
        // observe its prior status without enqueueing a second native job.
        match cluster
            .reserve_web_update(
                account,
                selection.device_id,
                route,
                selection.offer_id,
                binding,
            )
            .await
        {
            Ok(db_update::Admission::Reserved(version)) => Some((cluster, account, route, version)),
            Ok(db_update::Admission::Existing(version, phase)) => return duplicate(version, phase),
            Ok(db_update::Admission::Busy) => return Outcome::Busy,
            Ok(db_update::Admission::Unavailable) => return Outcome::Stale,
            Err(_) => return Outcome::Unknown,
        }
    } else {
        None
    };
    // Original owner/browser credentials must still be live after all
    // asynchronous routing and reservation work; never assume ingress auth.
    if s.admin_post(&headers) != Some(scope) {
        if let Some((cluster, account, route, _)) = &reservation {
            let _ = cluster
                .set_web_update_phase(
                    *account,
                    selection.device_id,
                    *route,
                    selection.offer_id,
                    db_update::Phase::Rejected,
                )
                .await;
        }
        return Outcome::Unauthorized;
    }
    let (done, rx) = oneshot::channel();
    // The transfer registry already acquires issuer->relay while
    // admitting new work. Keep the same order; no network await and no
    // inner->registry acquisition. Existing queued calls are also busy.
    let result = s
        .file_transfers
        .with_device_activity(selection.device_id, |transfer_busy| {
            s.with_current_runtime(&stamp, |i| {
                let id = selection.device_id;
                if !i.durable_cluster_device_matches(id, i.devices.get(&id)?) {
                    return None;
                }
                let call_busy = i
                    .calls
                    .values()
                    .any(|call| call.scope == scope && call.device == id && !call.terminal());
                let conn = i.devices.get_mut(&id)?.conn.as_mut()?;
                if expected_route.is_some() && conn.cluster_route != expected_route {
                    return None;
                }
                if conn.handoff_pending {
                    return None;
                }
                // Re-evaluate the current signed candidate at the confirmation
                // boundary. A superseded offer ID cannot authorize a new release.
                // An already accepted Offer is independent of future pointer changes.
                let offer = conn.update.as_mut()?.take_current(selection.offer_id)?;
                let version = offer.release.version().canonical();
                if reservation
                    .as_ref()
                    .is_some_and(|(_, _, _, v)| v != &version)
                {
                    return None;
                }
                if transfer_busy || call_busy {
                    conn.update.as_mut()?.finish_current(&offer, true)?;
                    audit_for(i, scope, Some(id), "device_update", None, "busy");
                    return Some((version, false));
                }
                let tx = offer.tx.clone();
                let attempt = Attempt::new(&offer);
                let guard = AttemptGuard(attempt.clone());
                audit_for(i, scope, Some(id), "device_update", None, "requested");
                if !i.healthy {
                    return None;
                }
                let device = i.devices.get_mut(&id)?;
                device.update_attempt = Some(attempt.clone());
                if let Err(error) = tx.try_send(RequestUpdate {
                    offer,
                    headers,
                    done,
                    attempt: guard,
                    cluster_guard,
                }) {
                    let request = error.into_inner();
                    device
                        .conn
                        .as_mut()?
                        .update
                        .as_mut()?
                        .finish_current(&request.offer, true)?;
                    attempt.set(Phase::Rejected);
                    return None;
                }
                Some((version, true))
            })
        })
        .flatten();
    let phase = match &result {
        Some((_, true)) => db_update::Phase::Updating,
        Some((_, false)) => db_update::Phase::Busy,
        None => db_update::Phase::Rejected,
    };
    if let Some((cluster, account, route, _)) = &reservation {
        if cluster
            .set_web_update_phase(
                *account,
                selection.device_id,
                *route,
                selection.offer_id,
                phase,
            )
            .await
            .is_err()
        {
            publish_cluster(s, &stamp).await;
            return Outcome::Unknown;
        }
        publish_cluster(s, &stamp).await;
    }
    let Some((version, started)) = result else {
        return Outcome::Stale;
    };
    if !started {
        return Outcome::Busy;
    }
    if selection.background {
        // Enqueued after exact owner/device/offer checks. The native socket
        // worker now owns the attempt; dropping the HTTP response is harmless.
        return Outcome::Requested {
            version,
            accepted: true,
        };
    }
    // A sent commit is not an installation success. Only a subsequent
    // authenticated connection can report the new running version.
    match tokio::time::timeout(Duration::from_secs(85), rx).await {
        Ok(Ok(RequestDisposition::Busy)) => Outcome::Busy,
        Ok(Ok(RequestDisposition::Rejected)) => Outcome::Declined,
        Ok(Ok(RequestDisposition::Requested)) => Outcome::Requested {
            version,
            accepted: false,
        },
        _ => Outcome::Unknown,
    }
}

async fn send(socket: &mut WebSocket, frame: UpdateFrame) -> Option<()> {
    let text = serde_json::to_string(&frame).ok()?;
    socket.send(Message::Text(text.into())).await.ok()
}

async fn response(socket: &mut WebSocket) -> Option<UpdateFrame> {
    loop {
        match socket.next().await?.ok()? {
            Message::Text(data) => return parse_update_frame(data.as_bytes()).ok(),
            Message::Pong(_) => (),
            Message::Ping(p) => socket.send(Message::Pong(p)).await.ok()?,
            _ => return None,
        }
    }
}

fn settle(
    s: &Relay,
    stamp: &FullRuntimeStamp,
    scope: Scope,
    offer: &Offer,
    busy: bool,
    audit_outcome: Option<&str>,
) -> Option<()> {
    s.with_current_runtime(stamp, |i| {
        i.devices
            .get_mut(&stamp.device_id())?
            .conn
            .as_mut()?
            .update
            .as_mut()?
            .finish_current(offer, busy)?;
        if let Some(outcome) = audit_outcome {
            audit_for(
                i,
                scope,
                Some(stamp.device_id()),
                "device_update",
                None,
                outcome,
            );
        }
        i.healthy.then_some(())
    })
}
enum CommitResponse {
    Closed,
    Frame(UpdateFrame),
    Invalid,
}
async fn response_after_commit(socket: &mut WebSocket) -> CommitResponse {
    loop {
        match socket.next().await {
            None | Some(Ok(Message::Close(_))) | Some(Err(_)) => return CommitResponse::Closed,
            Some(Ok(Message::Text(text))) => {
                return match parse_update_frame(text.as_bytes()) {
                    Ok(frame) => CommitResponse::Frame(frame),
                    Err(_) => CommitResponse::Invalid,
                };
            }
            Some(Ok(Message::Pong(_))) => (),
            Some(Ok(Message::Ping(p))) => {
                if socket.send(Message::Pong(p)).await.is_err() {
                    return CommitResponse::Invalid;
                }
            }
            _ => return CommitResponse::Invalid,
        }
    }
}
// An interrupted exchange terminates the connection. No stale control
// message can subsequently be interpreted as a tool response.
pub(super) async fn exchange(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    scope: Scope,
    request: RequestUpdate,
) -> Option<()> {
    let RequestUpdate {
        offer,
        headers,
        done,
        attempt,
        cluster_guard: _cluster_guard,
    } = request;
    let release = &offer.release;
    let authorized = || {
        now() < release.expires_at()
            && s.admin_post(&headers) == Some(scope)
            && s.with_current_runtime(stamp, |i| {
                i.durable_cluster_device_matches(
                    stamp.device_id(),
                    i.devices.get(&stamp.device_id())?,
                )
                .then_some(())
            })
            .is_some()
    };
    let current_cluster = async || {
        let Some(cluster) = s.cluster_runtime() else {
            return true;
        };
        let Scope::Tenant(account) = scope else {
            return false;
        };
        let Some((_, route, _)) = observation(s, stamp) else {
            return false;
        };
        matches!(
            cluster
                .web_update_current(account, stamp.device_id(), route, offer.metadata())
                .await,
            Ok(true)
        )
    };
    if !current_cluster().await || !authorized() {
        return None;
    }
    let intent = UpdateIntent {
        device_id: stamp.device_id(),
        access_grant: stamp.access_grant().clone(),
        session_generation: stamp.session_generation(),
        request_id: offer.id,
        version: release.version(),
        sequence: release.sequence(),
        manifest_sha256: release.manifest_sha256().to_owned(),
        platform: offer.platform,
        deadline_unix: (now() + 80).min(release.expires_at()),
    };
    send(
        socket,
        UpdateFrame::Prepare {
            intent: intent.clone(),
        },
    )
    .await?;
    let archive_sha256 = match response(socket).await? {
        UpdateFrame::Prepared {
            intent: echoed,
            archive_sha256,
        } if echoed == intent => archive_sha256,
        UpdateFrame::Final {
            intent: echoed,
            outcome: UpdateOutcome::Busy,
        } if offer.busy && echoed == intent && authorized() => {
            settle(s, stamp, scope, &offer, true, Some("busy"))?;
            attempt.0.set(Phase::Busy);
            let _ = done.send(RequestDisposition::Busy);
            return Some(());
        }
        UpdateFrame::Final {
            intent: echoed,
            outcome: UpdateOutcome::Rejected,
        } if echoed == intent => {
            settle(s, stamp, scope, &offer, false, Some("rejected"))?;
            attempt.0.set(Phase::Rejected);
            let _ = done.send(RequestDisposition::Rejected);
            return Some(());
        }
        _ => return None,
    };
    if archive_sha256 != release.artifact(offer.platform)?.archive().sha256()
        || now() >= intent.deadline_unix
        || !current_cluster().await
        || !authorized()
    {
        return None;
    }
    send(
        socket,
        UpdateFrame::Commit {
            intent: intent.clone(),
            archive_sha256,
        },
    )
    .await?;
    if !offer.busy {
        // Exact backwards-compatible legacy handoff behavior.
        settle(s, stamp, scope, &offer, false, None)?;
        attempt.0.set(Phase::Handoff);
        let _ = done.send(RequestDisposition::Requested);
        return Some(());
    }
    // Busy-capable peers can refuse even after Prepare. Own the socket
    // until the exact Final or handoff close, never expose a late control
    // frame as a tool result. The outer bounded timeout closes the old
    // generation and leaves the update outcome uncertain.
    match response_after_commit(socket).await {
        CommitResponse::Frame(UpdateFrame::Final {
            intent: echoed,
            outcome: UpdateOutcome::Busy,
        }) if echoed == intent && authorized() => {
            settle(s, stamp, scope, &offer, true, Some("busy"))?;
            attempt.0.set(Phase::Busy);
            let _ = done.send(RequestDisposition::Busy);
            Some(())
        }
        CommitResponse::Frame(UpdateFrame::Final {
            intent: echoed,
            outcome: UpdateOutcome::Rejected,
        }) if echoed == intent => {
            settle(s, stamp, scope, &offer, false, Some("rejected"))?;
            attempt.0.set(Phase::Rejected);
            let _ = done.send(RequestDisposition::Rejected);
            Some(())
        }
        CommitResponse::Closed => {
            // A closed verified handoff is only a requested update, not
            // installation success. The subsequent version is authoritative.
            attempt.0.set(Phase::Handoff);
            let _ = done.send(RequestDisposition::Requested);
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn attempt_progress_is_independent_of_browser_and_requires_exact_running_version() {
        let attempt = Attempt {
            id: Uuid::new_v4(),
            version: "v0.4.5".into(),
            state: Arc::new(Mutex::new((Phase::Working, Instant::now()))),
            started: Instant::now(),
        };
        let observer = attempt.clone();
        let guard = AttemptGuard(attempt);
        assert_eq!(observer.summary(None).unwrap()["phase"], "updating");
        assert_eq!(
            observer.summary(Some("v0.4.4")).unwrap()["phase"],
            "updating"
        );
        guard.0.set(Phase::Handoff);
        drop(guard);
        assert_eq!(observer.summary(None).unwrap()["phase"], "updating");
        assert_eq!(
            observer.summary(Some("v0.4.5")).unwrap()["phase"],
            "success"
        );
        observer.set(Phase::Working);
        drop(AttemptGuard(observer.clone()));
        assert_eq!(observer.summary(None).unwrap()["phase"], "unknown");
    }

    #[test]
    fn windows_capability_never_fakes_an_automatic_offer_for_legacy_agent() {
        let (tx, _rx) = mpsc::channel(1);
        for old in [None, Some("v0.3.0"), Some("v0.3.2")] {
            assert!(offer(true, true, old, Some(DevicePlatform::Windows), tx.clone()).is_none());
        }
        assert!(
            offer(
                false,
                true,
                Some("v0.5.1"),
                Some(DevicePlatform::Windows),
                tx.clone()
            )
            .is_none()
        );
        for current in ["v0.3.3", "v0.5.1"] {
            let update = offer(
                true,
                true,
                Some(current),
                Some(DevicePlatform::Windows),
                tx.clone(),
            )
            .unwrap();
            assert_eq!(update.platform, ReleasePlatform::Windows);
            assert_eq!(update.current.canonical(), current);
            assert!(update.offer.is_none()); // only an actual eligible verified channel can fill it
        }
    }

    #[test]
    fn busy_requires_exact_singleton_legacy_and_new_capabilities() {
        let mut headers = HeaderMap::new();
        headers.insert(
            UPDATE_BUSY_HEADER,
            HeaderValue::from_static(UPDATE_BUSY_VERSION),
        );
        assert!(!busy_negotiated(&headers));
        headers.insert(UPDATE_HEADER, HeaderValue::from_static(UPDATE_VERSION));
        assert!(busy_negotiated(&headers));
        headers.append(
            UPDATE_BUSY_HEADER,
            HeaderValue::from_static(UPDATE_BUSY_VERSION),
        );
        assert!(!busy_negotiated(&headers));
        headers.insert(UPDATE_BUSY_HEADER, HeaderValue::from_static("unknown"));
        assert!(!busy_negotiated(&headers));
        headers.insert(
            UPDATE_BUSY_HEADER,
            HeaderValue::from_static(UPDATE_BUSY_VERSION),
        );
        headers.append(UPDATE_HEADER, HeaderValue::from_static(UPDATE_VERSION));
        assert!(!busy_negotiated(&headers));
    }
}
