//! Local-only planned drain control for the clustered HTTPS fixture.
//! A successful finish permits a separate operator stop; it never exits a
//! process, kills a device, drops a socket, or migrates a live native handle.
use crate::{
    relay::Relay,
    storage::{ClusterPhase, cluster_runtime::Runtime},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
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

#[derive(Deserialize)]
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

async fn status(runtime: &Runtime, relay: &Relay, peer: Option<Uuid>, ok: bool) -> Value {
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
    let (handoff_pending, handoff_busy) = relay.cluster_handoff_activity();
    json!({"ok":ok,"node":runtime.node(),"peer":peer,"ready":runtime.ready(),"phase":phase,
        "connections":state.active[0],"calls":state.active[1],"sessions":state.active[2],
        "transfers":state.active[3],"flows":state.active[4],"retained_families":relay.cluster_retained_families(),"retained_results":results,"retained_transfer_statuses":transfer_statuses,"pending_handoffs":pending_handoffs,"handoff_pending":handoff_pending,"handoff_busy":handoff_busy})
}

async fn request(
    socket: &mut UnixStream,
    runtime: &Runtime,
    relay: &Relay,
    peer: &mut Option<Uuid>,
    finished: &mut bool,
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
    let ok = match command {
        Command::Status => true,
        Command::Begin { peer: target } => {
            if *peer == Some(target) {
                runtime.snapshot().phase == ClusterPhase::Draining
            } else if peer.is_some() || target.is_nil() || target == runtime.node() {
                false
            } else if runtime.begin_drain(target).await.unwrap_or(false) {
                *peer = Some(target);
                true
            } else {
                false
            }
        }
        Command::Handoff { peer: target } => {
            *peer == Some(target) && runtime.enable_idle_handoff(target).await.unwrap_or(false)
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
                true
            } else {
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
    let mut reply = serde_json::to_vec(&status(runtime, relay, *peer, ok).await)?;
    reply.push(b'\n');
    tokio::time::timeout(Duration::from_secs(2), socket.write_all(&reply)).await??;
    Ok(())
}

pub(crate) fn start(path: &Path, relay: Relay, runtime: Arc<Runtime>) -> Result<JoinHandle<()>> {
    let (listener, file) = bind(path)?;
    Ok(tokio::spawn(async move {
        let _file = file;
        let mut peer = None;
        let mut finished = false;
        // Only the exact service UID can connect, and only one transition is
        // acted on at a time. Invalid requests never receive private details.
        while let Ok((mut socket, _)) = listener.accept().await {
            let _ = request(&mut socket, &runtime, &relay, &mut peer, &mut finished).await;
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refuses_existing_path_and_never_unlinks_replacement() {
        let root = std::env::temp_dir().join(format!("aic-control-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("control.sock");
        std::fs::write(&path, b"keep").unwrap();
        assert!(bind(&path).is_err());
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
