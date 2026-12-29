//! An offer lives for exactly one authenticated connection. No caller
//! supplies a path, command, package URL, version, or signing key.
use super::*;
use ai_commander_protocol::official_update::{
    ReleasePlatform, StableVersion, UPDATE_HEADER, UPDATE_VERSION, UpdateFrame, UpdateIntent,
    VerifiedRelease, parse_update_frame, verify_release,
};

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

#[derive(Clone)]
pub(super) struct Offer {
    id: Uuid,
    release: VerifiedRelease,
    platform: ReleasePlatform,
    tx: mpsc::Sender<RequestUpdate>,
}

pub(super) struct RequestUpdate {
    offer: Offer,
    headers: HeaderMap,
    done: oneshot::Sender<bool>,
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
    offer: Option<Offer>,
}

pub(super) fn offer(
    enabled: bool,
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
    fn refresh(&mut self) {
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
                tx: self.tx.clone(),
            })
        };
    }
    pub(super) fn summary(&mut self) -> Option<Value> {
        self.refresh();
        self.offer.as_ref().and_then(Offer::summary)
    }
    fn take_current(&mut self, id: Uuid) -> Option<Offer> {
        self.refresh();
        let target = self.offer.as_ref()?;
        if target.id != id || target.summary().is_none() {
            return None;
        }
        let offer = self.offer.take()?;
        self.consumed = Some(offer.release.manifest_sha256().to_owned());
        Some(offer)
    }
}

impl Offer {
    fn summary(&self) -> Option<Value> {
        (!self.tx.is_closed() && now() < self.release.expires_at())
            .then(|| json!({"id": self.id, "version": self.release.version().canonical()}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    device_id: Uuid,
    offer_id: Uuid,
}

pub(super) async fn request(
    State(s): State<Relay>,
    headers: HeaderMap,
    Json(selection): Json<Selection>,
) -> Response {
    // Browser owner only. In particular a local fixture owner token or an
    // MCP bearer with access to this device cannot authorize an update.
    let Some(scope) = s
        .admin_post(&headers)
        .filter(|_| s.admin_session.is_some() || s.tenant)
    else {
        return status(StatusCode::UNAUTHORIZED, "owner session required");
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
        return status(StatusCode::NOT_FOUND, "update unavailable");
    };
    let (done, rx) = oneshot::channel();
    let result = s.with_current_runtime(&stamp, |i| {
        let id = selection.device_id;
        let conn = i.devices.get_mut(&id)?.conn.as_mut()?;
        // Re-evaluate the current signed candidate at the confirmation
        // boundary. A superseded offer ID cannot authorize a new release.
        // An already accepted Offer is independent of future pointer changes.
        let offer = conn.update.as_mut()?.take_current(selection.offer_id)?;
        let version = offer.release.version().canonical();
        let tx = offer.tx.clone();
        audit_for(i, scope, Some(id), "device_update", None, "requested");
        if !i.healthy {
            return None;
        }
        tx.try_send(RequestUpdate {
            offer,
            headers,
            done,
        })
        .ok()?;
        Some(version)
    });
    let Some(version) = result else {
        return status(StatusCode::CONFLICT, "update unavailable");
    };
    // A sent commit is not an installation success. Only a subsequent
    // authenticated connection can report the new running version.
    match tokio::time::timeout(Duration::from_secs(85), rx).await {
        Ok(Ok(false)) => status(StatusCode::CONFLICT, "update declined"),
        Ok(Ok(true)) => private_json(json!({"status":"requested","version":version})),
        _ => status(StatusCode::BAD_GATEWAY, "update not confirmed"),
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
    } = request;
    let release = &offer.release;
    let authorized = || {
        !done.is_closed()
            && now() < release.expires_at()
            && s.admin_post(&headers) == Some(scope)
            && s.with_current_runtime(stamp, |_| Some(())).is_some()
    };
    if !authorized() {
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
            outcome: ai_commander_protocol::official_update::UpdateOutcome::Rejected,
        } if echoed == intent => {
            // An explicit negative reply does not damage the tool session.
            s.with_current_runtime(stamp, |i| {
                audit_for(
                    i,
                    scope,
                    Some(stamp.device_id()),
                    "device_update",
                    None,
                    "rejected",
                );
                Some(())
            })?;
            let _ = done.send(false);
            return Some(());
        }
        _ => return None,
    };
    if archive_sha256 != release.artifact(offer.platform)?.archive().sha256()
        || now() >= intent.deadline_unix
        || !authorized()
    {
        return None;
    }
    send(
        socket,
        UpdateFrame::Commit {
            intent,
            archive_sha256,
        },
    )
    .await?;
    let _ = done.send(true);
    Some(())
}
