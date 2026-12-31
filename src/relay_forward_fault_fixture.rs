//! Debug named-HTTPS integration fixture only. Never enabled in production,
//! never accepts a path or trigger from MCP arguments or remote clients.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    DropBefore,
    DropAfter,
    DuplicateAfter,
    HoldBefore,
}

pub(super) struct Fixture {
    pub(super) kind: Fault,
    dir: std::path::PathBuf,
}
impl Fixture {
    pub(super) fn take(request: &crate::storage::cluster_forward::ForwardRequest) -> Option<Self> {
        if !cfg!(debug_assertions)
            || std::env::var("AIC_NAMED_HTTPS_MODE").ok().as_deref() != Some("fixture")
        {
            return None;
        }
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::path::PathBuf::from(std::env::var_os("AIC_TEST_FORWARD_FAULT_DIR")?);
        let meta = std::fs::symlink_metadata(&dir).ok()?;
        if !dir.is_absolute()
            || !meta.is_dir()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.permissions().mode() & 0o077 != 0
        {
            return None;
        }
        let next = dir.join("next");
        let meta = std::fs::symlink_metadata(&next).ok()?;
        if !meta.is_file() || meta.len() > 128 || meta.uid() != unsafe { libc::geteuid() } {
            return None;
        }
        let instruction = std::fs::read_to_string(&next).ok()?;
        let (tool, fault) = instruction.trim().split_once(':')?;
        if tool != request.tool {
            return None;
        }
        let kind = match fault {
            "drop_before" => Fault::DropBefore,
            "drop_after" => Fault::DropAfter,
            "duplicate_after" => Fault::DuplicateAfter,
            "hold_before" => Fault::HoldBefore,
            _ => return None,
        };
        std::fs::remove_file(next).ok()?;
        std::fs::write(dir.join("arrived"), request.id.to_string()).ok()?;
        Some(Self { kind, dir })
    }
    pub(super) async fn hold(&self) {
        if self.kind != Fault::HoldBefore {
            return;
        }
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            if std::fs::remove_file(self.dir.join("release")).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    pub(super) fn finish(&self) {
        let _ = std::fs::write(self.dir.join("finished"), "1");
    }
}
