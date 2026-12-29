//! Hot component channels. A verified snapshot is immutable and remains
//! available through invalid, missing or downgraded pointer observations.
//! Slow package reads/signature checks never hold the snapshot lock.
use super::{Channel, LEGACY_UNIFIED, MAX_TOTAL, bounded_read, now, platform_name};
use ai_commander_protocol::official_update::{ReleasePlatform, StableVersion};
use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64, i64, i64),
}
impl Stamp {
    fn from(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            identity: (
                meta.dev(),
                meta.ino(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Pointer {
    Missing,
    Invalid,
    Active { version: String, stamp: Stamp },
}

fn ordinary_directory(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|meta| meta.is_dir())
}
fn observe(base: &Path) -> Pointer {
    // A symlink platform directory or pointer is never selection authority.
    match base.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Pointer::Missing,
        Ok(meta) if meta.is_dir() => (),
        _ => return Pointer::Invalid,
    }
    let file = base.join("active");
    let before = match file.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Pointer::Missing,
        Ok(meta) if meta.is_file() && meta.len() <= 40 => Stamp::from(&meta),
        _ => return Pointer::Invalid,
    };
    let Ok(raw) = bounded_read(&file, 40) else {
        return Pointer::Invalid;
    };
    let Ok(after) = file.symlink_metadata() else {
        return Pointer::Invalid;
    };
    if !after.is_file() || Stamp::from(&after) != before {
        return Pointer::Invalid;
    }
    let Some(version) = std::str::from_utf8(&raw)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
    else {
        return Pointer::Invalid;
    };
    if StableVersion::parse(version).is_err() {
        return Pointer::Invalid;
    }
    Pointer::Active {
        version: version.to_owned(),
        stamp: before,
    }
}

#[derive(Default)]
struct Snapshot {
    seen: Option<Pointer>,
    current: Option<Arc<Channel>>,
    // A small bounded cache keeps last verified in-flight/historical bytes,
    // not every release or a second unbounded component archive store.
    history: VecDeque<Arc<Channel>>,
    initial_invalid: bool,
    offers_allowed: bool,
}
impl Snapshot {
    fn retain_history(&mut self, channel: Arc<Channel>) {
        self.history.retain(|old| old.version != channel.version);
        self.history.push_front(channel);
        while self.history.len() > 2
            || self.history.iter().map(|c| c.total_bytes()).sum::<usize>() > MAX_TOTAL
        {
            self.history.pop_back();
        }
    }
}

pub(super) struct ComponentCache {
    base: PathBuf,
    platform: ReleasePlatform,
    key: [u8; 32],
    snapshot: Mutex<Snapshot>,
    reload: Mutex<()>,
    history_load: Mutex<()>,
}

impl ComponentCache {
    pub(super) fn new(root: &Path, platform: ReleasePlatform, key: [u8; 32]) -> Self {
        Self {
            base: root.join(platform_name(platform)),
            platform,
            key,
            snapshot: Mutex::new(Snapshot::default()),
            reload: Mutex::new(()),
            history_load: Mutex::new(()),
        }
    }

    pub(super) fn current(&self) -> Result<Option<Arc<Channel>>, ()> {
        let state = self.snapshot.lock().map_err(|_| ())?;
        if let Some(current) = state.current.as_ref() {
            Ok(Some(Arc::clone(current)))
        } else if state.initial_invalid {
            Err(())
        } else {
            Ok(None)
        }
    }

    pub(super) fn for_offers(&self) -> Result<Option<Arc<Channel>>, ()> {
        let state = self.snapshot.lock().map_err(|_| ())?;
        if let Some(current) = state.current.as_ref() {
            if state.offers_allowed {
                Ok(Some(Arc::clone(current)))
            } else {
                Err(())
            }
        } else if state.initial_invalid {
            Err(())
        } else {
            Ok(None)
        }
    }
    pub(super) fn refresh(&self) {
        self.refresh_with(|| {});
    }

    // The hook is empty in production; tests change the pointer precisely
    // between verification and the final stable observation.
    pub(super) fn refresh_with(&self, after_load: impl FnOnce()) {
        let Ok(_loader) = self.reload.lock() else {
            return;
        };
        let observed = observe(&self.base);
        let previous = {
            let Ok(state) = self.snapshot.lock() else {
                return;
            };
            if state.seen.as_ref() == Some(&observed) {
                return;
            }
            state.current.clone()
        };

        let candidate = match &observed {
            Pointer::Active { version, .. } => {
                let requested = StableVersion::parse(version).expect("validated pointer");
                // No rollback even if a correctly signed older directory is
                // selected by an erroneous or manually replaced pointer.
                if previous.as_ref().is_some_and(|old| {
                    StableVersion::parse(&old.version).is_ok_and(|v| requested < v)
                }) {
                    Err(())
                } else {
                    let root = self.base.join(version);
                    if !ordinary_directory(&root) {
                        Err(())
                    } else {
                        Channel::load_for(&root, &self.key, now(), version, Some(self.platform))
                            .map(Arc::new)
                            .map_err(|_| ())
                            .and_then(|new| {
                                if previous.as_ref().is_some_and(|old| {
                                    new.verified.sequence() < old.verified.sequence()
                                        || (new.version == old.version
                                            && new.index_sha256 != old.index_sha256)
                                        || (new.version != old.version
                                            && new.verified.sequence() <= old.verified.sequence())
                                }) {
                                    Err(())
                                } else {
                                    Ok(Some(new))
                                }
                            })
                    }
                }
            }
            Pointer::Missing => Ok(None),
            Pointer::Invalid => Err(()),
        };

        after_load();
        // Discard stale observations; an operator is allowed to atomically
        // activate twice while the slow verification is in progress.
        if observe(&self.base) != observed {
            return;
        }
        let Ok(mut state) = self.snapshot.lock() else {
            return;
        };
        let observed_before = state.seen.is_some();
        state.seen = Some(observed.clone());
        match candidate {
            Ok(Some(new)) => {
                let resumed = !state.offers_allowed;
                state.offers_allowed = true;
                state.initial_invalid = false;
                if let Some(old) = state.current.as_ref() {
                    if old.version == new.version && old.index_sha256 == new.index_sha256 {
                        if resumed {
                            eprintln!(
                                "Verified {} Agent channel pointer restored; update offers resumed",
                                platform_name(self.platform)
                            );
                        }
                        return;
                    }
                }
                if observed_before {
                    eprintln!(
                        "Verified {} Agent channel activated: {}",
                        platform_name(self.platform),
                        new.version
                    );
                }
                if let Some(old) = state.current.replace(new) {
                    state.retain_history(old);
                }
                state.initial_invalid = false;
            }
            Ok(None) if state.current.is_none() => {
                state.initial_invalid = false;
                state.offers_allowed = false;
            }
            _ => {
                // Never expose an invalid candidate or downgrade and never
                // disrupt a previously verified device/update connection.
                state.offers_allowed = false;
                if state.current.is_none() {
                    state.initial_invalid = true;
                }
                eprintln!(
                    "Ignoring unavailable or invalid {} Agent channel pointer; retaining verified snapshot and suspending update offers",
                    platform_name(self.platform)
                );
            }
        }
    }

    fn cached_history(&self, version: &str) -> Result<Option<Arc<Channel>>, ()> {
        let mut state = self.snapshot.lock().map_err(|_| ())?;
        if let Some(current) = state.current.as_ref().filter(|c| c.version == version) {
            return Ok(Some(Arc::clone(current)));
        }
        if let Some(pos) = state.history.iter().position(|c| c.version == version) {
            let channel = state.history.remove(pos).expect("found cached history");
            state.history.push_front(Arc::clone(&channel));
            return Ok(Some(channel));
        }
        Ok(None)
    }

    pub(super) fn versioned(&self, version: &str) -> Result<Option<Arc<Channel>>, ()> {
        let requested = StableVersion::parse(version).map_err(|_| ())?;
        let Some(current) = self.current()? else {
            return Ok(None);
        };
        let latest = StableVersion::parse(&current.version).map_err(|_| ())?;
        if requested > latest || StableVersion::parse(LEGACY_UNIFIED).is_ok_and(|v| requested <= v)
        {
            return Ok(None);
        }
        if let Some(cached) = self.cached_history(version)? {
            return Ok(Some(cached));
        }
        let _loader = self.history_load.lock().map_err(|_| ())?;
        if let Some(cached) = self.cached_history(version)? {
            return Ok(Some(cached));
        }
        if !ordinary_directory(&self.base) {
            return Err(());
        }
        let root = self.base.join(version);
        match root.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(meta) if meta.is_dir() => (),
            _ => return Err(()),
        }
        let older = Arc::new(
            Channel::load_for(&root, &self.key, now(), version, Some(self.platform))
                .map_err(|_| ())?,
        );
        let mut state = self.snapshot.lock().map_err(|_| ())?;
        state.retain_history(Arc::clone(&older));
        Ok(Some(older))
    }
}
