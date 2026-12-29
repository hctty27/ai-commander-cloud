//! Trusted provider attachment intake and anonymous bounded scratch storage.
//! No user-provided host, path, name or URL is ever used as a local filename.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::OpenOptionsExt,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
pub(super) const MAX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

// Lifetime accounting is independent of the HTTP request/transfer registry.
// A stalled response cannot evade the aggregate quota by cancelling its ID.
struct SpoolQuota {
    used: AtomicU64,
    limit: u64,
}
impl SpoolQuota {
    const fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }
    fn reservation(&self) -> SpoolReservation<'_> {
        SpoolReservation {
            quota: self,
            held: 0,
        }
    }
}
static SPOOL_QUOTA: SpoolQuota = SpoolQuota::new(MAX_TOTAL_BYTES);
struct SpoolReservation<'a> {
    quota: &'a SpoolQuota,
    held: u64,
}
impl SpoolReservation<'_> {
    fn reserve(&mut self, amount: u64) -> Result<()> {
        let next = self.held.checked_add(amount).context("file too large")?;
        self.quota
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(amount).filter(|n| *n <= self.quota.limit)
            })
            .map_err(|_| anyhow::anyhow!("temporary transfer storage capacity reached"))?;
        self.held = next;
        Ok(())
    }
    fn release_to(&mut self, remaining: u64) {
        assert!(remaining <= self.held);
        let amount = self.held - remaining;
        let old = self.quota.used.fetch_sub(amount, Ordering::AcqRel);
        debug_assert!(old >= amount);
        self.held = remaining;
    }
}
impl Drop for SpoolReservation<'_> {
    fn drop(&mut self) {
        self.release_to(0);
    }
}
pub(super) struct Spool {
    pub file: File,
    pub size: u64,
    hash: Sha256,
    // Struct field drop order closes the anonymous file before releasing
    // its bytes to the global storage budget.
    reservation: SpoolReservation<'static>,
}
impl Spool {
    pub fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("aic-transfer-{}", uuid::Uuid::new_v4()));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        // Unix unlink-on-open: crash, cancellation and last descriptor close
        // remove all temporary data; there is no persistent downloadable path.
        std::fs::remove_file(&path)?;
        Ok(Self {
            file,
            size: 0,
            hash: Sha256::new(),
            reservation: SPOOL_QUOTA.reservation(),
        })
    }
    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        let next = self
            .size
            .checked_add(bytes.len() as u64)
            .context("file too large")?;
        ensure!(next <= MAX_BYTES, "file too large");
        ensure!(
            self.reservation.held == self.size,
            "temporary upload rollback required"
        );
        // Hold the budget even on a partial write error. Rollback or Drop
        // releases it only after truncating/closing the real file.
        self.reservation.reserve(bytes.len() as u64)?;
        self.file.write_all(bytes)?;
        self.hash.update(bytes);
        self.size = next;
        Ok(())
    }
    pub fn checkpoint(&self) -> (u64, Sha256) {
        (self.size, self.hash.clone())
    }
    pub fn rollback(&mut self, checkpoint: (u64, Sha256)) -> Result<()> {
        self.file.set_len(checkpoint.0)?;
        self.file.seek(SeekFrom::Start(checkpoint.0))?;
        self.size = checkpoint.0;
        self.hash = checkpoint.1;
        self.reservation.release_to(self.size);
        Ok(())
    }
    pub fn sha256(&self) -> String {
        format!("{:x}", self.hash.clone().finalize())
    }
    pub fn rewind(&mut self) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        Ok(())
    }
    pub fn chunk(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut b = vec![0; limit];
        let n = self.file.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }
}
fn ipv4_global(v: Ipv4Addr) -> bool {
    let [a, b, c, _] = v.octets();
    // Reject special-use, limited broadcast, documentation, benchmarking,
    // carrier-grade NAT, link-local, multicast and all private address space.
    a != 0
        && a != 10
        && a != 127
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 169 && b == 254)
        && !(a == 172 && (16..=31).contains(&b))
        && !(a == 192 && (b == 168 || b == 0 || (b == 88 && c == 99)))
        && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        && !(a == 203 && b == 0 && c == 113)
}
fn ipv6_global(v: Ipv6Addr) -> bool {
    let s = v.segments();
    // Restrict to native globally allocated unicast 2000::/3, reject
    // transition/special/documentation ranges rather than unwrap mapped IPs.
    (s[0] & 0xe000) == 0x2000
        && s[0] != 0x2002
        && !(s[0] == 0x2001 && s[1] < 0x0200)
        && !(s[0] == 0x2001 && s[1] == 0x0db8)
        && !(s[0] == 0x3fff)
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => ipv4_global(v),
        IpAddr::V6(v) => ipv6_global(v),
    }
}
pub(super) fn trusted_url(raw: &str) -> Option<url::Url> {
    if raw.len() > 8192 || raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    let host = u.domain()?;
    if u.scheme() != "https"
        || u.port_or_known_default() != Some(443)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || !host.ends_with(".oaiusercontent.com")
        || host.ends_with('.')
        || host.split('.').any(|label| label.is_empty())
    {
        return None;
    }
    Some(u)
}
/// Authenticated caller-facing diagnostic only. Never log or return a raw
/// reference, path, query, fragment, credentials, file id or IP literal.
pub(super) fn provider_rejection(raw: Option<&str>) -> String {
    let Some(raw) = raw.filter(|s| s.len() <= 8192 && !s.chars().any(|c| c.is_control())) else {
        return "unsupported attachment provider (missing or malformed URL)".into();
    };
    let Ok(u) = url::Url::parse(raw) else {
        return "unsupported attachment provider (malformed URL)".into();
    };
    // Fixed scheme names only; a caller-controlled custom scheme can contain
    // sensitive data. For non-network references, never report any host.
    let scheme = match u.scheme() {
        "https" => "https",
        "http" => "http",
        "file" => "file",
        "sandbox" => "sandbox",
        "attachment" => "attachment",
        _ => "other",
    };
    if !matches!(scheme, "https" | "http") {
        return format!("unsupported attachment provider (non-HTTPS scheme: {scheme})");
    }
    let host = match u.domain() {
        Some(domain)
            if domain.len() <= 128
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 32
                        && !(label.len() >= 16 && label.bytes().all(|b| b.is_ascii_hexdigit()))
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }) =>
        {
            domain
        }
        Some(_) => "domain-withheld",
        None => "host-unavailable-or-ip-literal",
    };
    let reason = if scheme != "https" {
        "non-HTTPS scheme"
    } else if u.port_or_known_default() != Some(443) {
        "unsupported port"
    } else if !u.username().is_empty() || u.password().is_some() {
        "userinfo not permitted"
    } else if u.fragment().is_some() {
        "fragment not permitted"
    } else {
        "unsupported host"
    };
    format!("unsupported attachment provider ({reason}; scheme={scheme}; host={host})")
}
/// Fetch only documented provider-owned content domains. DNS is resolved once
/// and every answer must be globally routed; the exact approved socket set is
/// pinned while TLS still verifies the provider hostname. No redirect, proxy,
/// cookies, ambient auth or request headers copied from the caller.
pub(super) async fn fetch(raw: &str, mut live: impl FnMut() -> bool) -> Result<Spool> {
    let u = trusted_url(raw).context("unsupported attachment provider")?;
    let host = u
        .domain()
        .context("unsupported attachment provider")?
        .to_owned();
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), 443)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("attachment resolution failed"))?
    .map_err(|_| anyhow::anyhow!("attachment resolution failed"))?
    .collect();
    ensure!(
        !addresses.is_empty()
            && addresses.len() <= 32
            && addresses.iter().all(|a| public_ip(a.ip())),
        "attachment resolution refused"
    );
    ensure!(live(), "transfer authority expired");
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(120))
        .resolve_to_addrs(&host, &addresses)
        .build()
        .map_err(|_| anyhow::anyhow!("attachment transport unavailable"))?;
    let mut response = client
        .get(u)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("attachment download failed"))?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "attachment download refused"
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= MAX_BYTES),
        "file too large"
    );
    ensure!(
        response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_none_or(|h| h.as_bytes() == b"identity"),
        "encoded attachment refused"
    );
    let mut out = Spool::create()?;
    while live() {
        let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("attachment download interrupted"))?
        else {
            return Ok(out);
        };
        ensure!(live(), "transfer authority expired");
        out.append(&chunk)?;
    }
    anyhow::bail!("transfer authority expired")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_origin_and_ip_policy_fail_closed() {
        for bad in [
            "http://files.oaiusercontent.com/x",
            "https://files.oaiusercontent.com.evil.invalid/x",
            "https://evil-oaiusercontent.com/x",
            "https://x@files.oaiusercontent.com/x",
            "https://files.oaiusercontent.com:444/x",
            "https://files.oaiusercontent.com./x",
            "https://127.0.0.1/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://files.oaiusercontent.com/x#y",
        ] {
            assert!(trusted_url(bad).is_none());
        }
        assert!(trusted_url("https://files.oaiusercontent.com/path?secret=opaque").is_some());
        for bad in [
            "127.0.0.1",
            "10.2.3.4",
            "169.254.169.254",
            "100.64.0.1",
            "192.168.1.2",
            "198.18.0.1",
            "203.0.113.1",
            "::1",
            "::ffff:8.8.8.8",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002:c0a8:1::1",
        ] {
            assert!(!public_ip(bad.parse().unwrap()));
        }
        assert!(public_ip("1.1.1.1".parse().unwrap()));
        assert!(public_ip("2606:4700::1111".parse().unwrap()));
    }
    #[test]
    fn provider_diagnostic_does_not_expose_reference_secrets() {
        let cases = [
            (
                Some(
                    "https://different.example.invalid/private-file-id?secret=opaque#private-fragment",
                ),
                "unsupported attachment provider (fragment not permitted; scheme=https; host=different.example.invalid)",
            ),
            (
                Some("https://secret-user:secret-password@files.oaiusercontent.com/private-path"),
                "unsupported attachment provider (userinfo not permitted; scheme=https; host=files.oaiusercontent.com)",
            ),
            (
                Some("https://127.0.0.1/private-path?secret=opaque"),
                "unsupported attachment provider (unsupported host; scheme=https; host=host-unavailable-or-ip-literal)",
            ),
            (
                Some("sandbox:/mnt/data/private-file"),
                "unsupported attachment provider (non-HTTPS scheme: sandbox)",
            ),
            (
                Some("https://abcdefghijklmnopqrstuvwxyz0123456789.example.invalid/private"),
                "unsupported attachment provider (unsupported host; scheme=https; host=domain-withheld)",
            ),
            (
                Some("https://0123456789abcdef.example.invalid/private"),
                "unsupported attachment provider (unsupported host; scheme=https; host=domain-withheld)",
            ),
            (
                Some("https://files.oaiusercontent.com:444/private?secret=opaque"),
                "unsupported attachment provider (unsupported port; scheme=https; host=files.oaiusercontent.com)",
            ),
            (
                None,
                "unsupported attachment provider (missing or malformed URL)",
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(provider_rejection(raw), expected);
            assert!(raw.and_then(trusted_url).is_none());
        }
    }
    #[test]
    fn quota_is_held_until_last_owner_and_rolls_back_exactly() {
        let quota = SpoolQuota::new(64);
        let mut first = quota.reservation();
        let mut second = quota.reservation();
        let mut third = quota.reservation();
        first.reserve(40).unwrap();
        second.reserve(24).unwrap();
        assert!(third.reserve(1).is_err());
        assert_eq!(third.held, 0);
        let shared = std::sync::Arc::new(first);
        let stalled = shared.clone();
        drop(shared);
        assert_eq!(quota.used.load(Ordering::Acquire), 64);
        assert!(third.reserve(1).is_err());
        drop(stalled);
        assert_eq!(quota.used.load(Ordering::Acquire), 24);
        third.reserve(40).unwrap();
        third.release_to(5);
        assert_eq!(quota.used.load(Ordering::Acquire), 29);
        drop(second);
        drop(third);
        assert_eq!(quota.used.load(Ordering::Acquire), 0);
    }
    #[test]
    fn anonymous_spool_hash_and_read() {
        let mut p = Spool::create().unwrap();
        p.append(b"hello").unwrap();
        assert_eq!(p.size, 5);
        assert_eq!(
            p.sha256(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let checkpoint = p.checkpoint();
        p.append(b"discard").unwrap();
        p.rollback(checkpoint).unwrap();
        assert_eq!(p.size, 5);
        p.rewind().unwrap();
        assert_eq!(p.chunk(64).unwrap(), b"hello");
    }
}
