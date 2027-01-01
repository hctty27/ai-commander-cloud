//! Separate browser-only operator surface. Existing account routes and MCP
//! authorizations cannot authorize this namespace.
use super::{AccountId, Relay};
use crate::{operator_admin_store as store, storage::params, usage};
use anyhow::{Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordVerifier};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::OnceLock;
use zeroize::Zeroizing;

const COOKIE: &str = "__Host-aic_operator";
fn password_hash() -> Option<&'static str> {
    static HASH: OnceLock<Option<String>> = OnceLock::new();
    HASH.get_or_init(|| {
        let hash = std::env::var("AIC_OPERATOR_PASSWORD_HASH").ok()?;
        let phc = PasswordHash::new(&hash).ok()?;
        if phc.algorithm.as_str() != "argon2id"
            || phc.version != Some(19)
            || phc
                .hash
                .as_ref()
                .is_none_or(|h| !(32..=64).contains(&h.len()))
        {
            return None;
        }
        let mut salt_bytes = [0u8; 64];
        if phc.salt?.decode_b64(&mut salt_bytes).ok()?.len() < 16 {
            return None;
        }
        let m = phc.params.get_decimal("m")?;
        let t = phc.params.get_decimal("t")?;
        let p = phc.params.get_decimal("p")?;
        if !(65536..=131072).contains(&m) || !(3..=6).contains(&t) || !(1..=4).contains(&p) {
            return None;
        }
        Some(hash)
    })
    .as_deref()
}
fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error":msg}))).into_response()
}
fn no_access() -> Response {
    error(StatusCode::UNAUTHORIZED, "operator_authentication_required")
}
fn unavailable() -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, "operator_unavailable")
}
fn now() -> i64 {
    Utc::now().timestamp()
}
fn token(h: &HeaderMap) -> Option<&str> {
    let mut found = None;
    for line in h.get_all(header::COOKIE).iter() {
        for part in line.to_str().ok()?.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k == COOKIE
            {
                if found.is_some() {
                    return None;
                }
                found = Some(v)
            }
        }
    }
    found
}
fn origin(s: &Relay, h: &HeaderMap) -> bool {
    let Some(issuer) = s.pairing_issuer.as_ref() else {
        return false;
    };
    let mut v = h.get_all(header::ORIGIN).iter();
    v.next().and_then(|v| v.to_str().ok()) == Some(issuer.origin()) && v.next().is_none()
}
fn with_auth<T>(s: &Relay, f: impl FnOnce(&crate::storage::Connection) -> Result<T>) -> Result<T> {
    ensure!(s.tenant, "tenant operator only");
    let auth = s
        .pairing_issuer
        .as_ref()
        .and_then(|i| i.auth_db())
        .ok_or_else(|| anyhow::anyhow!("operator unavailable"))?;
    let db = auth
        .lock()
        .map_err(|_| anyhow::anyhow!("operator unavailable"))?;
    f(db.operator_connection()?)
}
fn with_relay<T>(s: &Relay, f: impl FnOnce(&crate::storage::Connection) -> Result<T>) -> Result<T> {
    let lock = s
        .inner
        .lock()
        .map_err(|_| anyhow::anyhow!("operator unavailable"))?;
    f(lock.tenant_db()?.operator_connection()?)
}
fn authenticated(
    s: &Relay,
    h: &HeaderMap,
    write: bool,
) -> std::result::Result<store::Session, Response> {
    let hash = password_hash().ok_or_else(unavailable)?;
    let raw = token(h).ok_or_else(no_access)?;
    let session = with_auth(s, |c| store::session(c, raw, &store::digest(hash), now()))
        .map_err(|_| unavailable())?
        .ok_or_else(no_access)?;
    if write {
        let mut values = h.get_all("x-aic-operator-csrf").iter();
        let valid = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| store::csrf_valid(&session, v))
            && values.next().is_none();
        if !origin(s, h) || !valid {
            return Err(error(StatusCode::FORBIDDEN, "invalid_operator_csrf"));
        }
    }
    Ok(session)
}
fn protected_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert("content-security-policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    r
}
async fn headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    protected_headers(next.run(req).await)
}
pub(super) fn routes() -> Router<Relay> {
    Router::new()
        .route("/operator", get(page))
        .route("/operator/style.css", get(css))
        .route("/operator/app.js", get(js))
        .route("/operator-api/session", get(status).post(login))
        .route("/operator-api/logout", post(logout))
        .route("/operator-api/overview", get(overview))
        .route("/operator-api/users", get(users))
        .route("/operator-api/users/{id}", get(user_info).post(user_action))
        .route("/operator-api/plans", get(plans).post(plan_action))
        .route("/operator-api/audit", get(audit_list))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(headers))
}
async fn page() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("../web/operator/index.html"),
    )
        .into_response()
}
async fn css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../web/operator/style.css"),
    )
        .into_response()
}
async fn js() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        include_str!("../web/operator/app.js"),
    )
        .into_response()
}
async fn status(State(s): State<Relay>, h: HeaderMap) -> Response {
    match authenticated(&s, &h, false) {
        Ok(session) => Json(session).into_response(),
        Err(r) => r,
    }
}
#[derive(Deserialize)]
struct Login {
    password: String,
}
async fn login(State(s): State<Relay>, h: HeaderMap, Json(p): Json<Login>) -> Response {
    if !origin(&s, &h) {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    let Some(hash) = password_hash() else {
        return unavailable();
    };
    let password = Zeroizing::new(p.password);
    if password.len() > 512 || password.is_empty() {
        return error(StatusCode::BAD_REQUEST, "invalid_password");
    }
    match with_auth(&s, |c| store::reserve_login(c, now())) {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::TOO_MANY_REQUESTS, "operator_login_rate_limit"),
        Err(_) => return unavailable(),
    }
    static KDF: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    let Ok(permit) = KDF
        .get_or_init(|| tokio::sync::Semaphore::new(1))
        .try_acquire()
    else {
        return error(StatusCode::TOO_MANY_REQUESTS, "operator_login_busy");
    };
    let verified = tokio::task::spawn_blocking(move || {
        PasswordHash::new(hash).is_ok_and(|phc| {
            Argon2::default()
                .verify_password(password.as_bytes(), &phc)
                .is_ok()
        })
    })
    .await
    .unwrap_or(false);
    drop(permit);
    if !verified {
        return no_access();
    }
    match with_auth(&s, |c| {
        store::create_session(c, &store::digest(hash), now())
    }) {
        Ok((token, session)) => (
            [(
                header::SET_COOKIE,
                format!(
                    "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
                    store::SESSION_AGE
                ),
            )],
            Json(session),
        )
            .into_response(),
        Err(_) => unavailable(),
    }
}
async fn logout(State(s): State<Relay>, h: HeaderMap) -> Response {
    if let Err(r) = authenticated(&s, &h, true) {
        return r;
    }
    let Some(raw) = token(&h) else {
        return no_access();
    };
    match with_auth(&s, |c| store::revoke(c, raw)) {
        Ok(()) => (
            [(
                header::SET_COOKIE,
                format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"),
            )],
            StatusCode::NO_CONTENT,
        )
            .into_response(),
        Err(_) => unavailable(),
    }
}
fn result(r: Result<Value>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(_) => unavailable(),
    }
}
async fn overview(State(s): State<Relay>, h: HeaderMap) -> Response {
    if let Err(r) = authenticated(&s, &h, false) {
        return r;
    }
    result((|| {
        let stamp = now();
        let (accounts, new) = with_auth(&s, |c| {
            Ok((
                c.query_row("SELECT count(*) FROM local_accounts", [], |r| {
                    r.get::<_, i64>(0)
                })?,
                c.query_row(
                    "SELECT count(*) FROM local_accounts WHERE created>=?1",
                    [stamp - 7 * 86400],
                    |r| r.get::<_, i64>(0),
                )?,
            ))
        })?;
        let (devices, active, requests, trend, pro, abuse, commercial_active) = with_relay(
            &s,
            |c| {
                let devices =
                    c.query_row("SELECT count(*) FROM devices WHERE revoked=0", [], |r| {
                        r.get::<_, i64>(0)
                    })?;
                let (active, requests) = c.query_row(
                "SELECT count(DISTINCT account_id),count(*) FROM remote_calls WHERE created>=?1",
                [stamp - 86400],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?;
                let trend=c.prepare("SELECT created/86400,count(*) FROM remote_calls WHERE created>=?1 GROUP BY created/86400 ORDER BY created/86400")?.query_map([stamp-7*86400],|r|Ok(json!({"day":r.get::<_,i64>(0)?,"calls":r.get::<_,i64>(1)?})))?.collect::<Result<Vec<_>>>()?;
                let pro = c.query_row(
                    "SELECT count(*) FROM account_membership WHERE plan='pro' AND expires_at>?1",
                    [crate::membership::authority_now(c, stamp)?],
                    |r| r.get::<_, i64>(0),
                )?;
                let abuse=c.query_row("SELECT CAST(COALESCE(sum(admitted),0) AS BIGINT),CAST(COALESCE(sum(throttled),0) AS BIGINT),count(*) FROM abuse_accounts",[],|r|Ok(json!({"admitted":r.get::<_,i64>(0)?,"throttled":r.get::<_,i64>(1)?,"tracked_accounts":r.get::<_,i64>(2)?})))?;
                Ok((
                    devices,
                    active,
                    requests,
                    trend,
                    pro,
                    abuse,
                    crate::membership::config(c)?.active,
                ))
            },
        )?;
        let online = if s.cluster.is_some() {
            with_relay(&s, |c| {
                c.query_row("SELECT count(*) FROM aic_cluster.device_routes d JOIN aic_cluster.nodes n ON n.id=d.node_id WHERE d.ready AND d.expires_at>CURRENT_TIMESTAMP AND n.expires_at>CURRENT_TIMESTAMP AND n.phase IN ('ready','draining')",[],|r|r.get::<_,i64>(0))
            })?
        } else {
            let l = s
                .inner
                .lock()
                .map_err(|_| anyhow::anyhow!("operator unavailable"))?;
            l.devices
                .values()
                .filter(|d| !d.revoked && d.conn.is_some() && d.wire_ready())
                .count() as i64
        };
        let healthy = s
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("operator unavailable"))?
            .healthy
            && s.cluster.as_ref().is_none_or(|c| c.ready());
        // Shared account counters are durable fleet totals. Ingress and
        // relay-byte counters are in-memory, process-relative telemetry: do
        // not silently sum or extrapolate a peer's counters.
        let (relay_in, relay_out) = crate::abuse::relay_flow();
        let (local_node, cluster_nodes) = if let Some(runtime) = &s.cluster {
            let nodes = with_relay(&s, |c| {
                c.prepare("SELECT id,phase FROM aic_cluster.nodes WHERE expires_at>CURRENT_TIMESTAMP AND phase IN ('starting','ready','draining') ORDER BY id")?
                    .query_map([], |r| Ok(json!({"node":r.get::<_,String>(0)?,"phase":r.get::<_,String>(1)?})))?
                    .collect::<Result<Vec<_>>>()
            })?;
            let phase = match runtime.snapshot().phase {
                crate::storage::ClusterPhase::Starting => "starting",
                crate::storage::ClusterPhase::Ready => "ready",
                crate::storage::ClusterPhase::Draining => "draining",
                crate::storage::ClusterPhase::Sealed => "sealed",
                crate::storage::ClusterPhase::Faulted => "faulted",
            };
            (
                json!({"id":runtime.node(),"phase":phase,"ingress_throttled":crate::abuse::ingress_denied(),"relay_payload_bytes_in":relay_in,"relay_payload_bytes_out":relay_out}),
                nodes,
            )
        } else {
            (
                json!({"id":"standalone","phase":if healthy {"ready"} else {"faulted"},"ingress_throttled":crate::abuse::ingress_denied(),"relay_payload_bytes_in":relay_in,"relay_payload_bytes_out":relay_out}),
                Vec::new(),
            )
        };
        Ok(
            json!({"users":accounts,"new_users_7d":new,"active_users_24h":active,"pro_users":pro,"devices":devices,"online_devices":online,"calls_24h":requests,"trend":trend,"healthy":healthy,"abuse":abuse,"commercial_active":commercial_active,"local_node":local_node,"cluster_nodes":cluster_nodes}),
        )
    })())
}

#[derive(Deserialize, Default)]
struct Search {
    q: Option<String>,
    offset: Option<i64>,
}
async fn users(State(s): State<Relay>, h: HeaderMap, Query(q): Query<Search>) -> Response {
    if let Err(r) = authenticated(&s, &h, false) {
        return r;
    }
    result((|| {
        let offset = q.offset.unwrap_or(0).clamp(0, 1_000_000);
        let query = q.q.unwrap_or_default().trim().to_lowercase();
        ensure!(query.len() <= 254, "search too long");
        // SQL wildcard characters interpreted literally; no secret columns.
        let pattern = format!(
            "%{}%",
            query
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        );
        let rows = with_auth(&s, |c| {
            c.prepare("SELECT a.id,a.created,COALESCE(m.email,(SELECT MIN(o.email) FROM shared_space_oidc_mail o WHERE o.account_id=a.id AND o.verified>0)) AS email,CASE WHEN EXISTS(SELECT 1 FROM operator_disabled_accounts d WHERE d.account_id=a.id) THEN 1 ELSE 0 END FROM local_accounts a LEFT JOIN local_account_mail m ON m.account_id=a.id WHERE a.id LIKE ?1 ESCAPE '!' OR LOWER(COALESCE(m.email,(SELECT MIN(o.email) FROM shared_space_oidc_mail o WHERE o.account_id=a.id AND o.verified>0),'')) LIKE ?1 ESCAPE '!' ORDER BY a.created DESC,a.id LIMIT 51 OFFSET ?2")?.query_map(params![pattern,offset],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?!=0)))?.collect::<Result<Vec<_>>>()
        })?;
        let more = rows.len() > 50;
        let mut out = Vec::new();
        for (raw, created, email, disabled) in rows.into_iter().take(50) {
            let account = AccountId::from_db(&raw)?;
            let detail = with_relay(&s, |c| {
                let m = crate::membership::state(c, account, now())?;
                let abuse = crate::abuse::summary(c, account)?;
                let count = c.query_row(
                    "SELECT count(*) FROM devices WHERE account_id=?1 AND revoked=0",
                    [&raw],
                    |r| r.get::<_, i64>(0),
                )?;
                Ok(
                    json!({"id":raw,"created":created,"email":email,"effective_plan":m.effective_plan,"plan":m.plan,"commercial_active":m.active,"expires_at":m.expires_at,"devices":count,"suspended":abuse.suspended,"disabled":disabled}),
                )
            })?;
            out.push(detail);
        }
        Ok(json!({"users":out,"more":more,"offset":offset}))
    })())
}
fn created(s: &Relay, account: AccountId) -> Result<i64> {
    with_auth(s, |c| {
        c.query_row(
            "SELECT created FROM local_accounts WHERE id=?1",
            [account.db()],
            |r| r.get(0),
        )
    })
}
fn details(s: &Relay, account: AccountId) -> Result<Value> {
    let created = created(s, account)?;
    let disabled = with_auth(s, |c| store::account_disabled(c, account))?;
    with_relay(s, |c| {
        let t = now();
        let p = usage::Period::current(created, t)?;
        let state = crate::membership::state(c, account, t)?;
        Ok(
            json!({"disabled":disabled,"membership":state,"usage":usage::read(c,account,p)?,"bonus":crate::membership::bonus(c,account,p)?,"abuse":crate::abuse::summary(c,account)?}),
        )
    })
}
async fn user_info(State(s): State<Relay>, h: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = authenticated(&s, &h, false) {
        return r;
    }
    let Ok(account) = AccountId::from_db(&id) else {
        return error(StatusCode::BAD_REQUEST, "invalid_account");
    };
    result(details(&s, account))
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Change {
    Membership {
        revision: i64,
        expires_at: Option<i64>,
        reason: String,
    },
    Bonus {
        calls: i64,
        reason: String,
    },
    Suspend {
        suspended: bool,
        reason: String,
    },
    Disabled {
        disabled: bool,
        reason: String,
    },
}
async fn user_action(
    State(s): State<Relay>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(change): Json<Change>,
) -> Response {
    if let Err(r) = authenticated(&s, &h, true) {
        return r;
    }
    let Ok(account) = AccountId::from_db(&id) else {
        return error(StatusCode::BAD_REQUEST, "invalid_account");
    };
    let Ok(created) = created(&s, account) else {
        return error(StatusCode::NOT_FOUND, "account_not_found");
    };
    let change = match change {
        Change::Disabled { disabled, reason } => {
            return match with_auth(&s, |c| {
                store::set_account_disabled(c, account, disabled, now(), &reason)
            }) {
                Ok(()) => result(details(&s, account)),
                Err(_) => error(StatusCode::BAD_REQUEST, "operator_change_failed"),
            };
        }
        other => other,
    };
    let r = with_relay(&s, |c| {
        let tx = c.unchecked_immediate_transaction()?;
        let stamp = now();
        let period = usage::Period::current(created, stamp)?;
        // Account created but not yet paired may not have a relay owner row.
        tx.execute(
            "INSERT INTO tenant_owners(account_id) VALUES(?1) ON CONFLICT(account_id) DO NOTHING",
            [account.db()],
        )?;
        let (action, reason, before, after) = match change {
            Change::Membership {
                revision,
                expires_at,
                reason,
            } => {
                let before = json!(crate::membership::state(&tx, account, stamp)?);
                if !crate::membership::set_pro(&tx, account, revision, expires_at, stamp)? {
                    return Ok(false);
                }
                (
                    "membership",
                    reason,
                    before,
                    json!(crate::membership::state(&tx, account, stamp)?),
                )
            }
            Change::Bonus { calls, reason } => {
                ensure!(calls >= 0, "invalid bonus");
                let before = json!({"bonus":crate::membership::bonus(&tx,account,period)?,"period":period.start});
                crate::membership::set_bonus(&tx, account, period, calls)?;
                (
                    "bonus",
                    reason,
                    before,
                    json!({"bonus":calls,"period":period.start}),
                )
            }
            Change::Suspend { suspended, reason } => {
                let before = json!(crate::abuse::summary(&tx, account)?);
                crate::abuse::set_suspended(&tx, account, suspended)?;
                (
                    "suspend",
                    reason,
                    before,
                    json!(crate::abuse::summary(&tx, account)?),
                )
            }
            Change::Disabled { .. } => unreachable!(),
        };
        store::audit(&tx, stamp, action, Some(&id), &reason, &before, &after)?;
        tx.commit()?;
        Ok(true)
    });
    match r {
        Ok(true) => result(details(&s, account)),
        Ok(false) => error(StatusCode::CONFLICT, "stale_revision"),
        Err(_) => error(StatusCode::BAD_REQUEST, "operator_change_failed"),
    }
}
async fn plans(State(s): State<Relay>, h: HeaderMap) -> Response {
    if let Err(r) = authenticated(&s, &h, false) {
        return r;
    }
    result(with_relay(&s, |c| Ok(json!(crate::membership::config(c)?))))
}
#[derive(Deserialize)]
struct PlanChange {
    revision: i64,
    free_monthly_limit: i64,
    pro_price_display: Option<String>,
    reason: String,
}
async fn plan_action(State(s): State<Relay>, h: HeaderMap, Json(p): Json<PlanChange>) -> Response {
    if let Err(r) = authenticated(&s, &h, true) {
        return r;
    }
    let r = with_relay(&s, |c| {
        let tx = c.unchecked_immediate_transaction()?;
        let before = json!(crate::membership::config(&tx)?);
        if !crate::membership::set_config(
            &tx,
            p.revision,
            p.free_monthly_limit,
            p.pro_price_display.as_deref(),
        )? {
            return Ok(None);
        }
        let after = json!(crate::membership::config(&tx)?);
        store::audit(&tx, now(), "plan_config", None, &p.reason, &before, &after)?;
        tx.commit()?;
        Ok(Some(after))
    });
    match r {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => error(StatusCode::CONFLICT, "stale_revision"),
        Err(_) => error(StatusCode::BAD_REQUEST, "operator_change_failed"),
    }
}
async fn audit_list(State(s): State<Relay>, h: HeaderMap, Query(q): Query<Search>) -> Response {
    if let Err(r) = authenticated(&s, &h, false) {
        return r;
    }
    result((|| {
        let offset = q.offset.unwrap_or(0).clamp(0, 9950);
        let read = |c: &crate::storage::Connection| {
            c.prepare("SELECT id,created,action,account_id,reason,before_json,after_json FROM operator_audit ORDER BY created DESC,id DESC LIMIT ?1")?.query_map([offset+51],|r|Ok(json!({"id":r.get::<_,String>(0)?,"created":r.get::<_,i64>(1)?,"action":r.get::<_,String>(2)?,"account_id":r.get::<_,Option<String>>(3)?,"reason":r.get::<_,String>(4)?,"before":serde_json::from_str::<Value>(&r.get::<_,String>(5)?)?,"after":serde_json::from_str::<Value>(&r.get::<_,String>(6)?)?})))?.collect::<Result<Vec<_>>>()
        };
        let mut rows = with_relay(&s, read)?;
        rows.extend(with_auth(&s, read)?);
        rows.sort_by(|a, b| {
            (b["created"].as_i64(), b["id"].as_str())
                .cmp(&(a["created"].as_i64(), a["id"].as_str()))
        });
        let more = rows.len() > offset as usize + 50;
        let entries = rows
            .into_iter()
            .skip(offset as usize)
            .take(50)
            .collect::<Vec<_>>();
        Ok(json!({"entries":entries,"more":more,"offset":offset}))
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;
    #[tokio::test]
    async fn operator_namespace_isolated_from_ordinary_account_credentials() -> anyhow::Result<()> {
        let relay = Relay::new(&store::random_secret())?;
        let app = routes().with_state(relay);
        let page = app
            .clone()
            .oneshot(Request::builder().uri("/operator").body(Body::empty())?)
            .await?;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(page.headers()["x-frame-options"], "DENY");
        // Account session and ordinary MCP Bearer are never operator credentials.
        let status = app
            .oneshot(
                Request::builder()
                    .uri("/operator-api/overview")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", store::random_secret()),
                    )
                    .header(
                        header::COOKIE,
                        format!("__Host-aic_account_session={}", store::random_secret()),
                    )
                    .body(Body::empty())?,
            )
            .await?;
        assert!(
            [StatusCode::UNAUTHORIZED, StatusCode::SERVICE_UNAVAILABLE].contains(&status.status())
        );
        Ok(())
    }
    #[test]
    fn operator_cookie_rejects_duplicate_or_unrelated_cookie() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            "__Host-aic_account_session=token".parse().unwrap(),
        );
        assert!(token(&h).is_none());
        h.append(header::COOKIE, "__Host-aic_operator=one".parse().unwrap());
        assert_eq!(token(&h), Some("one"));
        h.append(header::COOKIE, "__Host-aic_operator=two".parse().unwrap());
        assert!(token(&h).is_none());
    }
}
