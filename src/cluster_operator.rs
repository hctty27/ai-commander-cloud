//! Local-only planned drain control for a clustered HTTPS service.
//! A successful finish permits a separate operator stop; it never exits a
//! process, kills a device, drops a socket, or migrates a live native handle.
use crate::{
    ingress::IngressDrain,
    relay::Relay,
    storage::{ClusterPhase, cluster_runtime::Runtime},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinHandle,
};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status,
    Begin { peer: Uuid },
    Handoff { peer: Uuid },
    Cancel { peer: Uuid },
    Finish { peer: Uuid },
}

struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn bind(path: &Path) -> Result<(UnixListener, SocketFile)> {
    let owner = unsafe { libc::geteuid() };
    let parent = path.parent().context("missing cluster control parent")?;
    let m = std::fs::symlink_metadata(parent)?;
    ensure!(
        path.is_absolute()
            && path.file_name().is_some()
            && parent.canonicalize()? == parent
            && m.is_dir()
            && m.uid() == owner
            && m.permissions().mode() & 0o077 == 0,
        "cluster control requires a canonical owner-private directory"
    );
    // Never unlink or replace an existing path, even a socket file.
    let listener =
        UnixListener::bind(path).context("cluster control socket already exists or cannot bind")?;
    let m = std::fs::symlink_metadata(path)?;
    ensure!(
        m.file_type().is_socket() && m.uid() == owner,
        "invalid cluster control socket"
    );
    let file = SocketFile {
        path: path.into(),
        dev: m.dev(),
        ino: m.ino(),
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, file))
}

async fn status(
    runtime: &Runtime,
    relay: &Relay,
    ingress: &IngressDrain,
    peer: Option<Uuid>,
    ok: bool,
    role: crate::connection_plane::ServiceRole,
) -> Value {
    let state = runtime.snapshot();
    let phase = match state.phase {
        ClusterPhase::Starting => "starting",
        ClusterPhase::Ready => "ready",
        ClusterPhase::Draining => "draining",
        ClusterPhase::Sealed => "sealed",
        ClusterPhase::Faulted => "faulted",
    };
    let (results, transfer_statuses) = relay.cluster_retained_payloads();
    let pending_handoffs = runtime.pending_handoffs().await.ok();
    // Distinguish active guards (including handshake) from published routes.
    let routable_connections = runtime.routable_connections().await.ok();
    let (handoff_pending, handoff_busy) = relay.cluster_handoff_activity();
    let (standby_prepared, standby_promoted) = relay.standby_handoff_activity();
    let (relay_bytes_in, relay_bytes_out) = crate::abuse::relay_flow();
    json!({"ok":ok,"node":runtime.node(),"peer":peer,"ready":runtime.ready(),"phase":phase,"service_role":role.as_str(),
        "ingress_connections":ingress.active(),"ingress_retiring":ingress.retiring(),"ingress_quiescent":ingress.quiescent(),"connections":state.active[0],"routable_connections":routable_connections,"calls":state.active[1],"sessions":state.active[2],
        "transfers":state.active[3],"flows":state.active[4],"relay_payload_bytes_in":relay_bytes_in,"relay_payload_bytes_out":relay_bytes_out,"ingress_throttled":crate::abuse::ingress_denied(),"retained_families":relay.cluster_retained_families(),"retained_results":results,"retained_transfer_statuses":transfer_statuses,"pending_handoffs":pending_handoffs,"handoff_pending":handoff_pending,"handoff_busy":handoff_busy,"standby_prepared":standby_prepared,"standby_promoted":standby_promoted})
}

async fn request(
    socket: &mut UnixStream,
    runtime: &Runtime,
    relay: &Relay,
    ingress: &IngressDrain,
    peer: &mut Option<Uuid>,
    finished: &mut bool,
    role: crate::connection_plane::ServiceRole,
) -> Result<()> {
    ensure!(
        socket.peer_cred()?.uid() == unsafe { libc::geteuid() },
        "foreign cluster control peer"
    );
    let mut line = Vec::new();
    let mut reader = BufReader::new((&mut *socket).take(513));
    tokio::time::timeout(Duration::from_secs(2), reader.read_until(b'\n', &mut line)).await??;
    drop(reader);
    ensure!(
        line.len() <= 512 && line.last() == Some(&b'\n'),
        "invalid cluster control request"
    );
    let command: Command = serde_json::from_slice(&line)?;
    let require_ingress_quiescence = matches!(&command, Command::Finish { .. });
    let ok = match command {
        Command::Status => true,
        Command::Begin { peer: target } => {
            if *peer == Some(target) {
                runtime.snapshot().phase == ClusterPhase::Draining
            } else if peer.is_some() || target.is_nil() || target == runtime.node() {
                false
            } else if let Some(_gate) = relay.standby_drain_gate() {
                if runtime.begin_drain(target).await.unwrap_or(false) {
                    ingress.begin();
                    *peer = Some(target);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
        Command::Handoff { peer: target } => {
            role != crate::connection_plane::ServiceRole::Business
                && *peer == Some(target)
                && runtime.enable_idle_handoff(target).await.unwrap_or(false)
        }
        Command::Cancel { peer: target } => {
            if *peer != Some(target)
                || *finished
                || runtime.snapshot().phase != ClusterPhase::Draining
            {
                false
            } else {
                runtime.disable_idle_handoff().await;
                if relay.cluster_handoff_activity().0 == 0
                    && runtime.cancel_drain().await.unwrap_or(false)
                {
                    ingress.cancel();
                    *peer = None;
                    true
                } else {
                    // Do not reopen admission while an exact native idle
                    // request is unresolved. A later retry may safely abort.
                    false
                }
            }
        }
        Command::Finish { peer: target } => {
            // After draining begins, an empty gate cannot gain another
            // unrelated guard. DeviceLease is held until retained session
            // registration and exact durable route release complete.
            if *peer != Some(target) {
                false
            } else if *finished {
                runtime.verify_seal_peer(target).await
            } else {
                if runtime.snapshot().phase == ClusterPhase::Draining {
                    relay.cluster_migrate_results(target).await;
                }
                let state = runtime.snapshot();
                let complete = matches!(state.phase, ClusterPhase::Draining | ClusterPhase::Sealed)
                    && state.active == [0; 5]
                    && relay.cluster_retained_families() == 0
                    && relay.cluster_retained_payloads() == (Some(0), Some(0))
                    && runtime.finish_drain(target).await.unwrap_or(false);
                *finished = complete;
                complete
            }
        }
    };
    // Keep accepting private peer TLS until all runtime and retained payload
    // gates are sealed. An accepted response may still be draining in Hyper.
    let ok = if *finished {
        ingress.seal();
        ok && (!require_ingress_quiescence || ingress.quiescent())
    } else {
        ok
    };
    let mut reply = serde_json::to_vec(&status(runtime, relay, ingress, *peer, ok, role).await)?;
    reply.push(b'\n');
    tokio::time::timeout(Duration::from_secs(2), socket.write_all(&reply)).await??;
    Ok(())
}

pub(crate) fn start(
    path: &Path,
    relay: Relay,
    runtime: Arc<Runtime>,
    ingress: Arc<IngressDrain>,
    role: crate::connection_plane::ServiceRole,
) -> Result<JoinHandle<()>> {
    ensure!(
        relay.cluster_operator_authority_ready(),
        "cluster control requires the configured tenant issuer"
    );
    let (listener, file) = bind(path)?;
    Ok(tokio::spawn(async move {
        let _file = file;
        let mut peer = None;
        let mut finished = false;
        // Only the exact service UID can connect, and only one transition is
        // acted on at a time. Invalid requests never receive private details.
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = request(
                &mut socket,
                &runtime,
                &relay,
                &ingress,
                &mut peer,
                &mut finished,
                role,
            )
            .await;
        }
    }))
}

/// Local operator CLI, intended to run under the same dedicated service UID.
/// It sends exactly one request and never retries an uncertain operation.
pub async fn cli(args: &[String]) -> Result<()> {
    let command = match args {
        [action] if action == "status" => Command::Status,
        [action, raw] => {
            let peer = Uuid::parse_str(raw).context("invalid cluster peer UUID")?;
            ensure!(!peer.is_nil(), "invalid cluster peer UUID");
            match action.as_str() {
                "begin" => Command::Begin { peer },
                "handoff" => Command::Handoff { peer },
                "cancel" => Command::Cancel { peer },
                "finish" => Command::Finish { peer },
                _ => anyhow::bail!("invalid cluster-control operation"),
            }
        }
        _ => anyhow::bail!(
            "usage: server cluster-control status | begin|handoff|cancel|finish PEER_UUID"
        ),
    };
    let path = PathBuf::from(
        std::env::var_os("AIC_CLUSTER_CONTROL_SOCKET")
            .context("missing AIC_CLUSTER_CONTROL_SOCKET")?,
    );
    let reply = client_request(&path, &command).await?;
    println!("{}", serde_json::to_string_pretty(&reply)?);
    ensure!(
        reply.get("ok").and_then(Value::as_bool) == Some(true),
        "cluster-control operation refused; inspect status before continuing"
    );
    Ok(())
}

async fn client_request(path: &Path, command: &Command) -> Result<Value> {
    let owner = unsafe { libc::geteuid() };
    let parent = path.parent().context("missing cluster control parent")?;
    let dir = std::fs::symlink_metadata(parent)?;
    let file = std::fs::symlink_metadata(path)?;
    ensure!(
        path.is_absolute()
            && parent.canonicalize()? == parent
            && dir.is_dir()
            && dir.uid() == owner
            && dir.permissions().mode() & 0o077 == 0
            && file.file_type().is_socket()
            && file.uid() == owner
            && file.permissions().mode() & 0o777 == 0o600,
        "cluster control socket is not owned privately by this service account"
    );
    let mut stream = tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(path))
        .await
        .context("cluster control connect timeout")??;
    ensure!(
        stream.peer_cred()?.uid() == owner,
        "cluster control peer UID mismatch"
    );
    let mut wire = serde_json::to_vec(command)?;
    wire.push(b'\n');
    tokio::time::timeout(Duration::from_secs(3), stream.write_all(&wire))
        .await
        .context("cluster control request outcome uncertain; inspect status")??;
    let mut reader = BufReader::new(stream.take(8193));
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        reader.read_until(b'\n', &mut response),
    )
    .await
    .context("cluster control response outcome uncertain; inspect status")??;
    ensure!(
        response.len() <= 8192 && response.last() == Some(&b'\n'),
        "cluster control response unavailable; inspect status"
    );
    let reply: Value = serde_json::from_slice(&response)?;
    ensure!(
        reply.get("ok").and_then(Value::as_bool).is_some()
            && reply
                .get("node")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some_and(|id| !id.is_nil()),
        "invalid cluster control response"
    );
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn actual_operator_client_sends_only_exact_command_to_owner_socket() {
        let root = std::env::temp_dir().join(format!("aic-control-cli-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("control.sock");
        let (listener, file) = bind(&path).unwrap();
        let peer = Uuid::new_v4();
        let node = Uuid::new_v4();
        let responder = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut line = Vec::new();
            BufReader::new(&mut socket)
                .read_until(b'\n', &mut line)
                .await
                .unwrap();
            let actual: Command = serde_json::from_slice(&line).unwrap();
            assert!(matches!(actual, Command::Handoff { peer: p } if p == peer));
            let mut reply =
                serde_json::to_vec(&json!({"ok":true,"node":node,"phase":"draining"})).unwrap();
            reply.push(b'\n');
            socket.write_all(&reply).await.unwrap();
        });
        let reply = client_request(&path, &Command::Handoff { peer })
            .await
            .unwrap();
        assert_eq!(reply["node"], node.to_string());
        responder.await.unwrap();
        drop(file);
        std::fs::remove_dir(root).unwrap();
    }
    #[tokio::test]
    async fn refuses_existing_path_and_never_unlinks_replacement() {
        let root = std::env::temp_dir().join(format!("aic-control-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("control.sock");
        std::fs::write(&path, b"keep").unwrap();
        assert!(bind(&path).is_err());
        assert!(client_request(&path, &Command::Status).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(&path).unwrap();
        let (_listener, file) = bind(&path).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        std::fs::remove_dir_all(root).unwrap();
    }
}
