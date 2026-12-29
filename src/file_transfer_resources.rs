//! Transfer admission and scratch-space safety tied to actual host resources.
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    fs::File,
    io::Write,
    mem::MaybeUninit,
    os::fd::AsRawFd,
    os::unix::fs::MetadataExt,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

// Each admitted transfer may hold simultaneous source/sink chunks, framing
// and request buffers. Reserve data buffers only during actual work and
// metadata until the final Entry owner drops; never count an arbitrary number
// of files or impose per-account quota. The remaining host memory is reserved
// for ordinary MCP, database, HTTP and OS work.
pub(super) const WORKING_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const METADATA_BYTES: u64 = 64 * 1024;
#[derive(Default)]
pub(super) struct MemoryBudget {
    reserved: AtomicU64,
}
pub(super) struct MemoryReservation {
    budget: Arc<MemoryBudget>,
    held: u64,
}
pub(crate) fn global_memory_budget() -> Arc<MemoryBudget> {
    static BUDGET: OnceLock<Arc<MemoryBudget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(MemoryBudget::default()))
        .clone()
}
impl MemoryBudget {
    fn reserve_at(self: &Arc<Self>, available: u64, held: u64) -> Result<MemoryReservation> {
        self.reserved
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                old.checked_add(held).filter(|next| *next <= available / 2)
            })
            .map_err(|_| anyhow::anyhow!("host memory is unavailable for another transfer"))?;
        Ok(MemoryReservation {
            budget: self.clone(),
            held,
        })
    }
    pub fn reserve(self: &Arc<Self>, held: u64) -> Result<MemoryReservation> {
        self.reserve_at(memory_available()?, held)
    }
}
impl Drop for MemoryReservation {
    fn drop(&mut self) {
        let old = self.budget.reserved.fetch_sub(self.held, Ordering::AcqRel);
        debug_assert!(old >= self.held);
    }
}
fn read_u64(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}
fn constrain_cgroup(
    mut available: u64,
    root: &std::path::Path,
    scope: &std::path::Path,
    limit: &str,
    current: &str,
) -> Result<u64> {
    // A cgroup namespace may expose the process at /, whereas a systemd
    // service uses a nested scope. All its finite ancestor limits apply.
    let mut path = root.join(scope.strip_prefix("/").unwrap_or(scope));
    ensure!(path.starts_with(root), "container memory path unavailable");
    if scope
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!("container memory path unavailable");
    }
    loop {
        let limit_path = path.join(limit);
        if let Some(n) = read_u64(&limit_path) {
            let used =
                read_u64(&path.join(current)).context("container memory availability unknown")?;
            available = available.min(n.saturating_sub(used));
        }
        if path == root || !path.pop() {
            break;
        }
    }
    Ok(available)
}
fn memory_available() -> Result<u64> {
    let raw =
        std::fs::read_to_string("/proc/meminfo").context("host memory availability unknown")?;
    let mut available = raw
        .lines()
        .find_map(|line| {
            let n = line
                .strip_prefix("MemAvailable:")?
                .split_ascii_whitespace()
                .next()?
                .parse::<u64>()
                .ok()?;
            n.checked_mul(1024)
        })
        .context("host memory availability unknown")?;
    let scopes = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    for (root, limit, current, version2) in [
        ("/sys/fs/cgroup", "memory.max", "memory.current", true),
        (
            "/sys/fs/cgroup/memory",
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            false,
        ),
    ] {
        let scope = scopes
            .lines()
            .find_map(|line| {
                let mut fields = line.splitn(3, ':');
                let hierarchy = fields.next()?;
                let controllers = fields.next()?;
                let path = fields.next()?;
                if (version2 && hierarchy == "0" && controllers.is_empty())
                    || (!version2 && controllers.split(',').any(|c| c == "memory"))
                {
                    Some(path)
                } else {
                    None
                }
            })
            .unwrap_or("/");
        available = constrain_cgroup(
            available,
            std::path::Path::new(root),
            std::path::Path::new(scope),
            limit,
            current,
        )?;
    }
    Ok(available)
}
#[derive(Debug)]
pub(super) struct ScratchSpaceUnavailable;
impl std::fmt::Display for ScratchSpaceUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("insufficient free scratch space")
    }
}
impl std::error::Error for ScratchSpaceUnavailable {}
static DISK_WRITE: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
fn disk_reservations() -> &'static Mutex<HashMap<u64, u64>> {
    DISK_WRITE.get_or_init(|| Mutex::new(HashMap::new()))
}
pub(crate) struct DiskReservation {
    device: u64,
    bytes: u64,
}
impl Drop for DiskReservation {
    fn drop(&mut self) {
        if let Ok(mut rows) = disk_reservations().lock() {
            if let Some(held) = rows.get_mut(&self.device) {
                *held = held.saturating_sub(self.bytes);
                if *held == 0 {
                    rows.remove(&self.device);
                }
            }
        }
    }
}
fn current_disk(file: &File) -> Result<(u64, u64, u64, u64)> {
    let device = file.metadata()?.dev();
    let mut raw = MaybeUninit::<libc::statvfs>::uninit();
    ensure!(
        unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } == 0,
        "disk capacity unavailable"
    );
    let stat = unsafe { raw.assume_init() };
    let block = stat.f_frsize as u64;
    let total = (stat.f_blocks as u64)
        .checked_mul(block)
        .context("disk capacity unavailable")?;
    let free = (stat.f_bavail as u64)
        .checked_mul(block)
        .context("disk capacity unavailable")?;
    Ok((device, free, total, block))
}
pub(crate) fn reserve_disk(file: &File, bytes: u64) -> Result<DiskReservation> {
    let mut rows = disk_reservations()
        .lock()
        .map_err(|_| anyhow::anyhow!("disk reservation unavailable"))?;
    let (device, free, total, block) = current_disk(file)?;
    let held = rows.get(&device).copied().unwrap_or(0);
    let needed = held
        .checked_add(bytes)
        .context("disk capacity unavailable")?;
    if !free_after_reserve(free, total, block, needed) {
        return Err(ScratchSpaceUnavailable.into());
    }
    rows.insert(device, needed);
    Ok(DiskReservation { device, bytes })
}
fn free_after_reserve(free: u64, total: u64, block: u64, additional: u64) -> bool {
    if block == 0 || total == 0 || free > total {
        return false;
    }
    let Some(round_up) = additional.div_ceil(block).checked_mul(block) else {
        return false;
    };
    // Keep five percent for filesystem/OS work; no file or aggregate product
    // quota. Anonymous files held by stalled responses already consume the
    // filesystem's actual free blocks until their last handle closes.
    free.checked_sub(round_up)
        .is_some_and(|n| n >= total.div_ceil(20))
}
pub(super) fn write_scratch(file: &mut File, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    let guard = disk_reservations()
        .lock()
        .map_err(|_| anyhow::anyhow!("scratch resource check unavailable"))?;
    let (device, free, total, block) = current_disk(file)?;
    let held = guard.get(&device).copied().unwrap_or(0);
    if !free_after_reserve(
        free,
        total,
        block,
        held.checked_add(bytes.len() as u64)
            .context("scratch capacity unavailable")?,
    ) {
        return Err(ScratchSpaceUnavailable.into());
    }
    // No network await while holding the resource lock; the write itself
    // may still fail due to other processes, quotas or filesystem limits.
    if let Err(err) = file.write_all(bytes) {
        if matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) {
            return Err(ScratchSpaceUnavailable.into());
        }
        return Err(err.into());
    }
    Ok(())
}

pub(super) const IDLE_LEASE: Duration = Duration::from_secs(600);
pub(super) struct Lease {
    deadline: Instant,
    native_deadline: Option<Instant>,
}
impl Lease {
    pub fn new(now: Instant) -> Self {
        Self {
            deadline: now + IDLE_LEASE,
            native_deadline: None,
        }
    }
    pub fn deadline(&self) -> Instant {
        self.native_deadline
            .map_or(self.deadline, |hard| hard.min(self.deadline))
    }
    pub fn live(&self, now: Instant) -> bool {
        self.deadline() > now
    }
    // Reset only for actual advancing data/progress or an explicit
    // authenticated owner reauthorization, never a heartbeat or raw GET.
    pub fn advance(&mut self, now: Instant) -> bool {
        if !self.live(now) {
            return false;
        }
        self.deadline = now + IDLE_LEASE;
        true
    }
    pub fn start_native(&mut self, now: Instant, legacy_limit: bool) -> bool {
        if !self.advance(now) {
            return false;
        }
        if legacy_limit && self.native_deadline.is_none() {
            self.native_deadline = Some(now + IDLE_LEASE);
        }
        true
    }
    pub fn finish_native(&mut self, now: Instant) -> bool {
        if !self.live(now) {
            return false;
        }
        self.native_deadline = None;
        self.deadline = now + IDLE_LEASE;
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_reservation_tracks_last_owner_and_rejects_actual_pressure() {
        let budget = Arc::new(MemoryBudget::default());
        let a = Arc::new(budget.reserve_at(WORKING_BYTES * 4, WORKING_BYTES).unwrap());
        let stalled = a.clone();
        let b = budget.reserve_at(WORKING_BYTES * 4, WORKING_BYTES).unwrap();
        assert!(budget.reserve_at(WORKING_BYTES * 4, WORKING_BYTES).is_err());
        drop(a);
        assert!(budget.reserve_at(WORKING_BYTES * 4, WORKING_BYTES).is_err());
        drop(stalled);
        assert!(budget.reserve_at(WORKING_BYTES * 4, WORKING_BYTES).is_ok());
        drop(b);
        assert_eq!(budget.reserved.load(Ordering::Acquire), 0);
        assert!(budget.reserve_at(WORKING_BYTES, WORKING_BYTES).is_err());
    }
    #[test]
    fn nested_container_memory_limit_uses_tightest_ancestor() -> Result<()> {
        let root = std::env::temp_dir().join(format!("aic-resource-test-{}", uuid::Uuid::new_v4()));
        let leaf = root.join("parent/child");
        std::fs::create_dir_all(&leaf)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        std::fs::write(root.join("memory.max"), "max")?;
        std::fs::write(root.join("parent/memory.max"), "1000")?;
        std::fs::write(root.join("parent/memory.current"), "900")?;
        std::fs::write(leaf.join("memory.max"), "400")?;
        std::fs::write(leaf.join("memory.current"), "200")?;
        assert_eq!(
            constrain_cgroup(
                10000,
                &root,
                std::path::Path::new("/parent/child"),
                "memory.max",
                "memory.current"
            )?,
            100
        );
        Ok(())
    }
    #[test]
    fn disk_reserve_uses_real_space_and_allocation_rounding() {
        let block = 4096;
        let total = block * 100;
        assert!(free_after_reserve(block * 8, total, block, block * 3));
        assert!(!free_after_reserve(block * 8, total, block, block * 3 + 1));
        assert!(free_after_reserve(block * 80, total, block, block * 75));
        assert!(!free_after_reserve(block * 4, total, block, 1));
        assert!(!free_after_reserve(u64::MAX, u64::MAX, 4096, u64::MAX));
    }
    #[test]
    fn disk_journal_reservation_is_released_only_after_last_owner() -> Result<()> {
        let id = u64::MAX;
        {
            let mut rows = disk_reservations().lock().unwrap();
            assert!(rows.insert(id, 4096).is_none());
        }
        let reservation = Arc::new(DiskReservation {
            device: id,
            bytes: 4096,
        });
        let active = reservation.clone();
        drop(reservation);
        assert_eq!(disk_reservations().lock().unwrap().get(&id), Some(&4096));
        drop(active);
        assert!(!disk_reservations().lock().unwrap().contains_key(&id));
        let p = std::env::temp_dir().join(format!("aic-db-capacity-{}", uuid::Uuid::new_v4()));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)?;
        std::fs::remove_file(&p)?;
        assert!(reserve_disk(&f, u64::MAX).is_err());
        drop(reserve_disk(&f, 4096)?);
        Ok(())
    }
    #[test]
    fn real_progress_renews_idle_not_legacy_hard_deadline() {
        let now = Instant::now();
        let mut legacy = Lease::new(now);
        assert!(legacy.start_native(now, true));
        assert!(legacy.advance(now + IDLE_LEASE / 2));
        assert_eq!(legacy.deadline(), now + IDLE_LEASE);
        assert!(!legacy.advance(now + IDLE_LEASE));
        let mut newer = Lease::new(now);
        assert!(newer.start_native(now, false));
        assert!(newer.advance(now + IDLE_LEASE / 2));
        assert!(newer.live(now + IDLE_LEASE));
        assert!(newer.finish_native(now + IDLE_LEASE));
        assert!(!newer.live(now + IDLE_LEASE * 2));
        assert!(!newer.advance(now + IDLE_LEASE * 2));
    }
}
