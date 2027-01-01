//! Short-term workload protection, independent of membership/usage.
//! A single atomic row per authenticated account makes admission shared across
//! ingress nodes. Denied bursts are cooled locally before touching storage.
use crate::{
    account_auth::AccountId,
    storage::{Connection, OptionalExtension, params},
};
use anyhow::Result;
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS abuse_accounts(\
 account_id TEXT PRIMARY KEY, suspended BIGINT NOT NULL DEFAULT 0 CHECK(suspended IN (0,1)),\
 next_ms BIGINT NOT NULL DEFAULT 0, admitted BIGINT NOT NULL DEFAULT 0,\
 throttled BIGINT NOT NULL DEFAULT 0, updated_at BIGINT NOT NULL DEFAULT 0,\
 last_admitted BIGINT NOT NULL DEFAULT 0 CHECK(last_admitted IN (0,1)))";

#[derive(Debug, Default, Serialize)]
pub(crate) struct AbuseSummary {
    pub suspended: bool,
    pub admitted: i64,
    pub throttled: i64,
    pub updated_at: i64,
}
pub(crate) fn summary(conn: &Connection, account: AccountId) -> Result<AbuseSummary> {
    Ok(conn.query_row("SELECT suspended,admitted,throttled,updated_at FROM abuse_accounts WHERE account_id=?1",
        [account.db()], |r| Ok(AbuseSummary{ suspended:r.get::<_,i64>(0)? != 0, admitted:r.get(1)?, throttled:r.get(2)?, updated_at:r.get(3)?})).optional()?.unwrap_or_default())
}
// The operator calls this inside its own audit transaction; no nested tx.
// Resuming resets short-term debt, not lifetime usage, membership or audit.
pub(crate) fn set_suspended(conn: &Connection, account: AccountId, suspended: bool) -> Result<()> {
    conn.execute("INSERT INTO abuse_accounts(account_id,suspended,updated_at) VALUES(?1,?2,?3) ON CONFLICT(account_id) DO UPDATE SET suspended=excluded.suspended,next_ms=0,updated_at=excluded.updated_at",
        params![account.db(), if suspended { 1_i64 } else { 0_i64 }, chrono::Utc::now().timestamp()])?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Admit,
    Throttled,
    Suspended,
}
#[derive(Clone, Copy)]
pub(crate) struct Policy {
    step_ms: i64,
    burst: i64,
}
impl Default for Policy {
    fn default() -> Self {
        fn bounded(name: &str, default: i64, max: i64) -> i64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| (1..=max).contains(v))
                .unwrap_or(default)
        }
        Self {
            step_ms: (1000 / bounded("AIC_ABUSE_CALLS_PER_SECOND", 32, 1000)).max(1),
            burst: bounded("AIC_ABUSE_CALL_BURST", 128, 10000),
        }
    }
}
/// GCRA implemented as one statement (no read/update race or unbounded rows).
/// PostgreSQL's ON CONFLICT row lock serializes separate ingress connections;
/// SQLite's single writer supplies the same property.
pub(crate) fn admit(
    conn: &Connection,
    account: AccountId,
    now_ms: i64,
    policy: Policy,
    cached_denials: i64,
) -> Result<Decision> {
    // A backward clock step or config change cannot lock an account forever:
    // a far-future theoretical arrival time is capped to one current burst.
    let latest = now_ms.saturating_add(policy.step_ms.saturating_mul(policy.burst));
    let (suspended, allowed) = conn.query_row(
        "INSERT INTO abuse_accounts(account_id,next_ms,admitted,throttled,updated_at,last_admitted)
         VALUES(?1,CAST(?2 AS BIGINT)+CAST(?3 AS BIGINT),1,?4,?5,1)
         ON CONFLICT(account_id) DO UPDATE SET
           last_admitted=CASE WHEN abuse_accounts.suspended=0 AND abuse_accounts.next_ms <= ?6 THEN 1 ELSE 0 END,
           next_ms=CASE WHEN abuse_accounts.suspended=0 AND abuse_accounts.next_ms <= ?6
               THEN CASE WHEN abuse_accounts.next_ms > ?2 THEN abuse_accounts.next_ms ELSE ?2 END + ?3
               ELSE CASE WHEN abuse_accounts.next_ms > ?7 THEN ?7 ELSE abuse_accounts.next_ms END END,
           admitted=CASE WHEN abuse_accounts.suspended=0 AND abuse_accounts.next_ms <= ?6 AND abuse_accounts.admitted<9223372036854775807 THEN abuse_accounts.admitted+1 ELSE abuse_accounts.admitted END,
           throttled=CASE WHEN abuse_accounts.throttled > 9223372036854775806-?4 THEN 9223372036854775807
               ELSE abuse_accounts.throttled+?4+CASE WHEN abuse_accounts.suspended=0 AND abuse_accounts.next_ms<=?6 THEN 0 ELSE 1 END END,
           updated_at=excluded.updated_at
         RETURNING suspended,last_admitted",
        params![account.db(),now_ms,policy.step_ms,cached_denials,now_ms/1000,latest-policy.step_ms,latest],
        |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))?;
    Ok(if suspended != 0 {
        Decision::Suspended
    } else if allowed != 0 {
        Decision::Admit
    } else {
        Decision::Throttled
    })
}

const MAX_COOLDOWNS: usize = 4096;
struct Cooldown {
    until: Instant,
    decision: Decision,
    cached: i64,
}
#[derive(Default)]
pub(crate) struct Limiter {
    denied: Mutex<HashMap<AccountId, Cooldown>>,
}
impl Limiter {
    /// Return the cached denial or recent count to fold into the next atomic
    /// decision. This structure never grows with arbitrary client IDs.
    pub(crate) fn check(&self, account: AccountId) -> std::result::Result<i64, Decision> {
        let mut denied = self.denied.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(c) = denied.get_mut(&account) {
            if Instant::now() < c.until {
                c.cached = c.cached.saturating_add(1);
                return Err(c.decision);
            }
        }
        Ok(denied.remove(&account).map_or(0, |c| c.cached))
    }
    pub(crate) fn cooldown(&self, account: AccountId, decision: Decision) {
        let mut denied = self.denied.lock().unwrap_or_else(|p| p.into_inner());
        if denied.len() >= MAX_COOLDOWNS {
            denied.retain(|_, c| Instant::now() < c.until);
        }
        if denied.len() < MAX_COOLDOWNS || denied.contains_key(&account) {
            denied.insert(
                account,
                Cooldown {
                    until: Instant::now() + Duration::from_secs(1),
                    decision,
                    cached: 0,
                },
            );
        }
    }
}

// Coarse ingress protection runs before expensive authentication, body
// decoding and DB access. It does not key on X-Forwarded-For (spoofable and
// unsafe behind shared proxies). Separate buckets keep OAuth/pairing floods
// from consuming ordinary MCP and file traffic capacity.
struct Bucket {
    tokens: f64,
    at: Instant,
}
impl Bucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            at: Instant::now(),
        }
    }
    fn take(&mut self, rate: f64, burst: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * rate).min(burst);
        self.at = now;
        if self.tokens < 1.0 {
            false
        } else {
            self.tokens -= 1.0;
            true
        }
    }
}
// Distinct cost and authority classes: do not let a burst of ordinary
// OAuth grants/DCR registrations consume expensive password/KDF capacity, or
// conversely throttle valid bulk client registration behind login traffic.
const INGRESS_RATES: [(f64, f64); 7] = [
    (512.0, 1024.0), // MCP transport
    (64.0, 128.0),   // identity/password/mail/OIDC
    (128.0, 256.0),  // Agent pairing/review
    (256.0, 512.0),  // external file HTTP
    (512.0, 1024.0), // OAuth consent/token/introspection
    (256.0, 512.0),  // authenticated user console
    (128.0, 256.0),  // unauthenticated DCR (separate from tokens)
];
struct Ingress {
    buckets: [Mutex<Bucket>; INGRESS_RATES.len()],
    denied: AtomicU64,
}
impl Ingress {
    fn global() -> &'static Self {
        static LIMITS: std::sync::OnceLock<Ingress> = std::sync::OnceLock::new();
        LIMITS.get_or_init(|| Ingress {
            buckets: std::array::from_fn(|i| Mutex::new(Bucket::new(INGRESS_RATES[i].1))),
            denied: AtomicU64::new(0),
        })
    }
}
fn ingress_class(path: &str) -> Option<usize> {
    if path == "/mcp" {
        Some(0)
    } else if path.starts_with("/signin/")
        || path == "/operator-api/session"
        || matches!(
            path,
            "/account/login"
                | "/account/register"
                | "/account/reset"
                | "/account/reset/request"
                | "/account/verify"
                | "/account/link/google"
        )
    {
        Some(1)
    } else if path == "/agent" || path.starts_with("/device/") || path.starts_with("/review/") {
        Some(2)
    } else if path.starts_with("/file-transfer/")
        && !path.starts_with("/file-transfer/internal-copy/")
    {
        Some(3)
    } else if path.starts_with("/authorize") || matches!(path, "/token" | "/revoke" | "/introspect")
    {
        Some(4)
    } else if path.starts_with("/account/")
        || path.starts_with("/admin/")
        || path.starts_with("/operator-api/")
        || path.starts_with("/shared-spaces/")
        || matches!(path, "/devices" | "/audit")
    {
        Some(5)
    } else if path == "/register" {
        Some(6)
    } else {
        None
    }
}
pub(crate) async fn guard_ingress(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(class) = ingress_class(req.uri().path()) else {
        return next.run(req).await;
    };
    let limits = Ingress::global();
    // Provisional conservative node-wide request thresholds. Keep peer
    // transfer streams and internal cluster forwarding out of this gate.
    let (rate, burst) = INGRESS_RATES[class];
    let ok = limits.buckets[class]
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take(rate, burst);
    if ok {
        next.run(req).await
    } else {
        let _ = limits
            .denied
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1))
            });
        (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            [
                (axum::http::header::RETRY_AFTER, "1"),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            axum::Json(
                serde_json::json!({"error":"temporarily_overloaded","retry_after_seconds":1}),
            ),
        )
            .into_response()
    }
}
pub(crate) fn try_mcp_auth() -> Option<tokio::sync::OwnedSemaphorePermit> {
    static AUTH: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    AUTH.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(64)))
        .clone()
        .try_acquire_owned()
        .ok()
}
pub(crate) fn ingress_denied() -> u64 {
    Ingress::global().denied.load(Ordering::Relaxed)
}

// Aggregate payload bytes actually handled, not a transfer quota: native
// ingress/egress and HTTP ingress/egress are separate network legs. A direct
// peer copy never calls these hooks. Counters reset with each node process.
static RELAY_IN: AtomicU64 = AtomicU64::new(0);
static RELAY_OUT: AtomicU64 = AtomicU64::new(0);
pub(crate) fn record_relay_in(bytes: u64) {
    let _ = RELAY_IN.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(bytes))
    });
}
pub(crate) fn record_relay_out(bytes: u64) {
    let _ = RELAY_OUT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(bytes))
    });
}
pub(crate) fn relay_flow() -> (u64, u64) {
    (
        RELAY_IN.load(Ordering::Relaxed),
        RELAY_OUT.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_burst_refill_and_pause() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let a = AccountId::new();
        let b = AccountId::new();
        let p = Policy {
            step_ms: 100,
            burst: 3,
        };
        for _ in 0..3 {
            assert_eq!(admit(&db, a, 10000, p, 0)?, Decision::Admit);
        }
        assert_eq!(admit(&db, a, 10000, p, 0)?, Decision::Throttled);
        assert_eq!(admit(&db, b, 10000, p, 0)?, Decision::Admit);
        assert_eq!(admit(&db, a, 10100, p, 8)?, Decision::Admit);
        set_suspended(&db, a, true)?;
        assert_eq!(admit(&db, a, 100000, p, 0)?, Decision::Suspended);
        set_suspended(&db, a, false)?;
        assert_eq!(admit(&db, a, 100001, p, 0)?, Decision::Admit);
        let s = summary(&db, a)?;
        assert_eq!(s.admitted, 5);
        assert_eq!(s.throttled, 10);
        assert!(!s.suspended);
        Ok(())
    }
    #[test]
    #[ignore = "requires disposable PostgreSQL"]
    fn postgres_two_connections_exact_account_burst() -> Result<()> {
        use crate::storage::{ClusterStartup, PostgresConfig, Schema};
        let cfg = PostgresConfig::from_env()?;
        let startup = ClusterStartup::open(&cfg)?;
        let a = Connection::postgres(startup.config(), Schema::Relay)?;
        let b = Connection::postgres(startup.config(), Schema::Relay)?;
        a.execute_batch(SCHEMA)?;
        drop(startup);
        let account = AccountId::new();
        let separate = AccountId::new();
        let policy = Policy {
            step_ms: 100,
            burst: 4,
        };
        let start = std::sync::Barrier::new(2);
        let counts = std::thread::scope(|s| -> Result<(usize, usize)> {
            let worker = |db: Connection| -> Result<usize> {
                start.wait();
                let mut admitted = 0;
                for _ in 0..10 {
                    admitted += if admit(&db, account, 100000, policy, 0)? == Decision::Admit {
                        1
                    } else {
                        0
                    };
                }
                Ok(admitted)
            };
            let left = s.spawn(move || worker(a));
            let right = s.spawn(move || worker(b));
            Ok((left.join().unwrap()?, right.join().unwrap()?))
        })?;
        assert_eq!(counts.0 + counts.1, 4);
        let startup = ClusterStartup::open(&cfg)?;
        let a = Connection::postgres(startup.config(), Schema::Relay)?;
        let b = Connection::postgres(startup.config(), Schema::Relay)?;
        drop(startup);
        assert_eq!(admit(&b, separate, 100000, policy, 0)?, Decision::Admit);
        assert_eq!(summary(&a, account)?.admitted, 4);
        assert_eq!(summary(&b, account)?.throttled, 16);
        set_suspended(&a, account, true)?;
        assert_eq!(admit(&b, account, 200000, policy, 0)?, Decision::Suspended);
        set_suspended(&b, account, false)?;
        assert_eq!(admit(&a, account, 200001, policy, 0)?, Decision::Admit);
        a.execute(
            "DELETE FROM abuse_accounts WHERE account_id IN (?1,?2)",
            params![account.db(), separate.db()],
        )?;
        Ok(())
    }
    #[test]
    fn perimeter_classes_keep_health_and_peer_streams_separate() {
        assert_eq!(ingress_class("/mcp"), Some(0));
        assert_eq!(ingress_class("/account/login"), Some(1));
        assert_eq!(ingress_class("/authorize"), Some(4));
        assert_eq!(ingress_class("/token"), Some(4));
        assert_eq!(ingress_class("/introspect"), Some(4));
        assert_eq!(ingress_class("/register"), Some(6));
        assert_eq!(ingress_class("/devices"), Some(5));
        assert_eq!(ingress_class("/shared-spaces/a/devices"), Some(5));
        assert_eq!(ingress_class("/agent"), Some(2));
        assert_eq!(ingress_class("/file-transfer/download/a"), Some(3));
        assert_eq!(ingress_class("/file-transfer/internal-copy/a/data"), None);
        assert_eq!(ingress_class("/health/ready"), None);
        let mut bucket = Bucket::new(2.0);
        assert!(bucket.take(0.0, 2.0));
        assert!(bucket.take(0.0, 2.0));
        assert!(!bucket.take(0.0, 2.0));
    }
    #[test]
    fn denies_are_local_and_bounded() {
        let limiter = Limiter::default();
        let a = AccountId::new();
        assert_eq!(limiter.check(a), Ok(0));
        limiter.cooldown(a, Decision::Throttled);
        assert_eq!(limiter.check(a), Err(Decision::Throttled));
        limiter.denied.lock().unwrap().get_mut(&a).unwrap().until = Instant::now();
        assert_eq!(limiter.check(a), Ok(1));
    }
}
