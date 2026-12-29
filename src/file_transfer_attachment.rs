//! Trusted provider attachment intake and anonymous bounded scratch storage.
//! No user-provided host, path, name or URL is ever used as a local filename.
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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
fn safe_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && ![
            "localhost",
            "local",
            "internal",
            "invalid",
            "test",
            "example",
            "onion",
        ]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
        && host != "home.arpa"
        && !host.ends_with(".home.arpa")
}
pub(super) fn trusted_url(raw: &str) -> Option<url::Url> {
    if raw.len() > 8192 || raw.trim() != raw || raw.chars().any(|c| c.is_control()) {
        return None;
    }
    if !raw
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || raw.contains('\\')
        || raw[8..].split(['/', '?', '#']).next()?.contains('@')
    {
        return None;
    }
    let u = url::Url::parse(raw).ok()?;
    let host = u.domain()?;
    if u.scheme() != "https"
        || u.port_or_known_default() != Some(443)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || !safe_domain(host)
    {
        return None;
    }
    Some(u)
}
fn approved_addresses(addresses: &[SocketAddr]) -> bool {
    !addresses.is_empty()
        && addresses.len() <= 32
        && addresses
            .iter()
            .all(|a| a.port() == 443 && public_ip(a.ip()))
}
fn redirect_target(base: &url::Url, location: &str) -> Option<url::Url> {
    if location.len() > 8192
        || location.trim() != location
        || location.contains('\\')
        || location.chars().any(|c| c.is_control())
    {
        return None;
    }
    let authority = location.strip_prefix("//").or_else(|| {
        location
            .get(..8)
            .filter(|p| p.eq_ignore_ascii_case("https://"))
            .map(|_| &location[8..])
    });
    if authority.is_some_and(|a| {
        a.split(['/', '?', '#'])
            .next()
            .is_some_and(|h| h.contains('@'))
    }) {
        return None;
    }
    trusted_url(base.join(location).ok()?.as_str())
}
/// Authenticated caller-facing diagnostic only. Never log or return a raw
/// reference, path, query, fragment, credentials, file id or IP literal.
pub(super) fn provider_rejection(raw: Option<&str>) -> String {
    let Some(raw) =
        raw.filter(|s| s.len() <= 8192 && s.trim() == *s && !s.chars().any(|c| c.is_control()))
    else {
        return "invalid attachment URL (missing or malformed URL)".into();
    };
    let Ok(u) = url::Url::parse(raw) else {
        return "invalid attachment URL (malformed URL)".into();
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
        return format!("invalid attachment URL (non-HTTPS scheme: {scheme})");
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
        "unsupported or invalid host"
    };
    format!("invalid attachment URL ({reason}; scheme={scheme}; host={host})")
}
/// Fetch an explicitly supplied attachment reference from public HTTPS.
/// Every hop is independently resolved once; every address must be public
/// and the exact approved sockets are pinned while TLS verifies the hostname.
/// No cookies, Referer, proxies, ambient authentication or caller headers.
pub(super) async fn fetch(raw: &str, live: impl FnMut() -> bool) -> Result<Spool> {
    tokio::time::timeout(Duration::from_secs(120), fetch_inner(raw, live))
        .await
        .map_err(|_| anyhow::anyhow!("attachment download timed out"))?
}
async fn fetch_inner(raw: &str, mut live: impl FnMut() -> bool) -> Result<Spool> {
    let mut u = trusted_url(raw).context("invalid attachment URL")?;
    let mut response = {
        let mut redirects = 0;
        loop {
            ensure!(live(), "transfer authority expired");
            let host = u.domain().context("invalid attachment URL")?.to_owned();
            let addresses: Vec<_> = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), 443)),
            )
            .await
            .map_err(|_| anyhow::anyhow!("attachment resolution failed"))?
            .map_err(|_| anyhow::anyhow!("attachment resolution failed"))?
            .collect();
            ensure!(
                approved_addresses(&addresses),
                "attachment resolution refused"
            );
            ensure!(live(), "transfer authority expired");
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .referer(false)
                .connect_timeout(Duration::from_secs(8))
                .timeout(Duration::from_secs(120))
                .resolve_to_addrs(&host, &addresses)
                .build()
                .map_err(|_| anyhow::anyhow!("attachment transport unavailable"))?;
            let response = client
                .get(u.clone())
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
                .send()
                .await
                .map_err(|_| anyhow::anyhow!("attachment download failed"))?;
            ensure!(live(), "transfer authority expired");
            if response.status() == reqwest::StatusCode::OK {
                break response;
            }
            ensure!(
                matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308),
                "attachment download refused"
            );
            ensure!(redirects < 3, "attachment redirect limit reached");
            let mut locations = response.headers().get_all(reqwest::header::LOCATION).iter();
            let location = locations
                .next()
                .and_then(|v| v.to_str().ok())
                .context("attachment redirect refused")?;
            ensure!(locations.next().is_none(), "attachment redirect refused");
            u = redirect_target(&u, location).context("attachment redirect refused")?;
            redirects += 1;
            // The next GET uses a new client and fresh validated DNS pin.
            // Never forward the previous URL as a Referer or carry headers.
        }
    };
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
            "https://x@files.oaiusercontent.com/x",
            "https://@files.oaiusercontent.com/x",
            "https:files.oaiusercontent.com/x",
            "https://files.oaiusercontent.com:444/x",
            "https://files.oaiusercontent.com./x",
            "https://127.0.0.1/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://files.oaiusercontent.com/x#y",
            "https://localhost/x",
            "https://foo.local/x",
            "https://foo.internal/x",
            "https://example.invalid/x",
            "https://foo.home.arpa/x",
            "https://bad_label.example.net/x",
            "https://files.oaiusercontent.com/x\n",
        ] {
            assert!(trusted_url(bad).is_none());
        }
        for valid in [
            "https://files.oaiusercontent.com/path?secret=opaque",
            "https://storage.googleapis.com/synthetic/path",
            "https://example.blob.core.windows.net/synthetic/path",
            "https://raw.githubusercontent.com/owner/repo/commit/path",
            "https://downloads.example.net/synthetic/path",
        ] {
            assert!(trusted_url(valid).is_some());
        }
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
    fn redirect_and_every_dns_answer_must_stay_public_https() {
        let base = trusted_url("https://downloads.example.net/a?old=secret").unwrap();
        assert_eq!(
            redirect_target(&base, "/next?new=capability")
                .unwrap()
                .as_str(),
            "https://downloads.example.net/next?new=capability"
        );
        assert_eq!(
            redirect_target(&base, "https://storage.googleapis.com/next")
                .unwrap()
                .as_str(),
            "https://storage.googleapis.com/next"
        );
        for bad in [
            "http://downloads.example.net/next",
            "//127.0.0.1/next",
            "https://[::1]/next",
            "https://169.254.169.254/next",
            "https://user:secret@downloads.example.net/next",
            "//@downloads.example.net/next",
            "https://downloads.example.net:8443/next",
            "https://downloads.example.net/next#fragment",
            "https://internal.home.arpa/next",
            "/next\n",
        ] {
            assert!(redirect_target(&base, bad).is_none());
        }
        let public = "8.8.8.8:443".parse().unwrap();
        let public_v6 = "[2606:4700::1111]:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        assert!(approved_addresses(&[public, public_v6]));
        assert!(!approved_addresses(&[]));
        assert!(!approved_addresses(&[public, private]));
        assert!(!approved_addresses(&[
            public,
            "[::ffff:10.0.0.1]:443".parse().unwrap()
        ]));
        assert!(!approved_addresses(&["8.8.8.8:8443".parse().unwrap()]));
        assert!(!approved_addresses(&vec![public; 33]));
    }
    #[test]
    fn provider_diagnostic_does_not_expose_reference_secrets() {
        let cases = [
            (
                Some(
                    "https://different.example.invalid/private-file-id?secret=opaque#private-fragment",
                ),
                "invalid attachment URL (fragment not permitted; scheme=https; host=different.example.invalid)",
            ),
            (
                Some("https://secret-user:secret-password@files.oaiusercontent.com/private-path"),
                "invalid attachment URL (userinfo not permitted; scheme=https; host=files.oaiusercontent.com)",
            ),
            (
                Some("https://127.0.0.1/private-path?secret=opaque"),
                "invalid attachment URL (unsupported or invalid host; scheme=https; host=host-unavailable-or-ip-literal)",
            ),
            (
                Some("sandbox:/mnt/data/private-file"),
                "invalid attachment URL (non-HTTPS scheme: sandbox)",
            ),
            (
                Some("https://abcdefghijklmnopqrstuvwxyz0123456789.example.invalid/private"),
                "invalid attachment URL (unsupported or invalid host; scheme=https; host=domain-withheld)",
            ),
            (
                Some("https://0123456789abcdef.example.invalid/private"),
                "invalid attachment URL (unsupported or invalid host; scheme=https; host=domain-withheld)",
            ),
            (
                Some("https://files.oaiusercontent.com:444/private?secret=opaque"),
                "invalid attachment URL (unsupported port; scheme=https; host=files.oaiusercontent.com)",
            ),
            (None, "invalid attachment URL (missing or malformed URL)"),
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
