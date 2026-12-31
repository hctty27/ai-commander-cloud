//! Isolated single-owner authorization server preview. Oxide Auth implements
//! the OAuth grant state machines and PKCE; storage and explicit consent are
//! bounded; optional private SQLite preserves hashed issued grants. Pending
//! consent and codes are deliberately reset on restart. Never expose publicly.
use crate::{
    account_auth::AccountId,
    cimd::{CimdPolicy, FetchError},
    oauth_db::{AuthDb, RegisteredClient, SavedToken, TenantSavedToken},
    storage::cluster_transient::{FlowKey, FlowKind},
    tenant_scope::BrowserPrincipal,
    wire::{digest, secret},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{FromRequest, RawQuery, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use oxide_auth::{
    endpoint::{AccessTokenFlow, AuthorizationFlow, OwnerConsent, RefreshFlow, Solicitation},
    frontends::simple::{
        endpoint::{FnSolicitor, Generic, Vacant},
        extensions::{AddonList, Extended, Pkce},
    },
    primitives::{
        authorizer::Authorizer,
        grant::Grant,
        issuer::{IssuedToken, Issuer, RefreshedToken, TokenType},
        registrar::{Client, ClientMap, ExactUrl},
    },
};
use oxide_auth_axum::OAuthRequest;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration as StdDuration, Instant},
};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

#[path = "cluster_issuer_http.rs"]
mod cluster_issuer_http;

#[path = "file_transfer_auth.rs"]
mod file_transfer_auth;
pub(crate) use file_transfer_auth::TransferGrant;

const SCOPE: &str = "mcp:access";
const MAX: usize = 2048;
const MAX_CLIENTS: usize = 64;
type Hash = [u8; 32];
const ACCESS_SECONDS: i64 = 300;
const DEFAULT_FAMILY_DAYS: u32 = 30;
const MIN_FAMILY_DAYS: u32 = 1;
const MAX_FAMILY_DAYS: u32 = 90;

fn parse_grant_days(raw: Option<&str>) -> Option<u32> {
    match raw {
        None => Some(DEFAULT_FAMILY_DAYS),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let days: u32 = trimmed.parse().ok()?;
            (MIN_FAMILY_DAYS..=MAX_FAMILY_DAYS)
                .contains(&days)
                .then_some(days)
        }
    }
}

fn checked_client_alias(raw: &str) -> Result<Option<&str>> {
    let alias = raw.trim();
    ensure!(
        alias.chars().count() <= 80 && !alias.chars().any(char::is_control),
        "invalid client alias"
    );
    Ok((!alias.is_empty()).then_some(alias))
}

#[cfg(test)]
#[test]
fn client_alias_is_optional_bounded_and_non_authoritative_text() {
    assert_eq!(checked_client_alias("  ").unwrap(), None);
    assert_eq!(
        checked_client_alias("  工作机 <display>  ").unwrap(),
        Some("工作机 <display>")
    );
    assert!(checked_client_alias(&"字".repeat(80)).is_ok());
    assert!(checked_client_alias(&"字".repeat(81)).is_err());
    assert!(checked_client_alias("a\nb").is_err());
}

#[derive(Default)]
struct CodeStore {
    entries: HashMap<Hash, Grant>,
    days: HashMap<Hash, u32>,
    next_days: Option<u32>,
    next_alias: Option<String>,
    aliases: HashMap<Hash, String>,
    next_created: Option<Hash>,
    tenant: bool,
    resources: HashMap<Hash, crate::resources::MemoryReservation>,
}
impl CodeStore {
    fn prune_metadata(&mut self) {
        self.days.retain(|h, _| self.entries.contains_key(h));
        self.aliases.retain(|h, _| self.entries.contains_key(h));
        self.resources.retain(|h, _| self.entries.contains_key(h));
    }
}
impl Authorizer for CodeStore {
    fn authorize(&mut self, mut grant: Grant) -> Result<String, ()> {
        let now = Utc::now();
        self.entries.retain(|_, g| g.until > now);
        self.prune_metadata();
        if !self.tenant && self.entries.len() >= MAX {
            return Err(());
        }
        grant.until = now + Duration::minutes(5);
        let code = secret();
        let h = digest(&code);
        if self.tenant {
            let metadata = crate::resources::METADATA_BYTES.saturating_add(
                (grant.owner_id.len()
                    + grant.client_id.len()
                    + grant.redirect_uri.as_str().len()
                    + self.next_alias.as_ref().map_or(0, String::len)) as u64
                    * 2,
            );
            let budget = crate::resources::global_memory_budget()
                .reserve(metadata)
                .map_err(|_| ())?;
            self.resources.insert(h, budget);
        }
        let days = self
            .next_days
            .take()
            .unwrap_or(DEFAULT_FAMILY_DAYS)
            .clamp(MIN_FAMILY_DAYS, MAX_FAMILY_DAYS);
        self.entries.insert(h, grant);
        self.next_created = Some(h);
        self.days.insert(h, days);
        if let Some(alias) = self.next_alias.take() {
            self.aliases.insert(h, alias);
        }
        Ok(code)
    }
    fn extract(&mut self, code: &str) -> Result<Option<Grant>, ()> {
        let h = digest(code);
        self.days.remove(&h);
        self.aliases.remove(&h);
        self.resources.remove(&h);
        Ok(self.entries.remove(&h).filter(|g| g.until > Utc::now()))
    }
}
#[derive(Clone)]
struct Stored {
    grant: Grant,
    family: Uuid,
}
struct TokenStore {
    access: HashMap<Hash, Stored>,
    refresh: HashMap<Hash, Stored>,
    spent: HashMap<Hash, Stored>,
    db: Option<Arc<Mutex<AuthDb>>>,
    tenant_template: Option<Grant>,
    healthy: bool,
    next_family_days: Option<u32>,
    next_family_alias: Option<String>,
}
impl Default for TokenStore {
    fn default() -> Self {
        Self {
            access: HashMap::new(),
            refresh: HashMap::new(),
            spent: HashMap::new(),
            db: None,
            tenant_template: None,
            healthy: true,
            next_family_days: None,
            next_family_alias: None,
        }
    }
}
impl TokenStore {
    fn persistent(
        mut db: AuthDb,
        template: Grant,
        clients: &HashMap<String, RegisteredClient>,
        dcr: bool,
        https_redirects: &[String],
        cimd: Option<&CimdPolicy>,
    ) -> Result<Self> {
        let mut s = Self::default();
        if db.tenant_ready().is_some() {
            db.initialize_token_sql()?;
            let mut after = None;
            loop {
                let page = db.tenant_token_page(after)?;
                if page.is_empty() {
                    break;
                }
                after = page.last().map(|r| r.token.hash);
                for row in &page {
                    let t = &row.token;
                    ensure!(
                        chrono::DateTime::from_timestamp(t.expires, 0).is_some(),
                        "invalid OAuth expiry"
                    );
                    let id = t.client_id.as_deref().context("missing token client")?;
                    let client =
                        tenant_client_record(&db, clients, id, dcr, https_redirects, cimd)?
                            .context("missing durable OAuth client")?;
                    ensure!(
                        t.redirect
                            .as_ref()
                            .is_some_and(|u| client.redirects.contains(u)),
                        "stored OAuth grant client mismatch"
                    );
                }
            }
            s.tenant_template = Some(template);
            s.db = Some(Arc::new(Mutex::new(db)));
            return Ok(s);
        }
        let records: Vec<(SavedToken, Option<String>)> =
            db.load(MAX)?.into_iter().map(|row| (row, None)).collect();
        for (record, subject) in records {
            let until = chrono::DateTime::from_timestamp(record.expires, 0)
                .context("invalid OAuth expiry")?;
            let mut grant = template.clone();
            if let Some(subject) = subject {
                // Tenant load validated the durable subject-to-account binding.
                // Never reconstruct a new account using the configured legacy
                // owner's grant template.
                grant.owner_id = subject;
            }
            grant.until = until;
            match (record.client_id, record.redirect) {
                (Some(client), Some(redirect)) => {
                    ensure!(
                        clients
                            .get(&client)
                            .is_some_and(|c| c.redirects.contains(&redirect)),
                        "stored OAuth grant client mismatch"
                    );
                    grant.client_id = client;
                    grant.redirect_uri = redirect.parse()?;
                }
                (None, None) => {}
                _ => anyhow::bail!("incomplete stored OAuth client binding"),
            }
            match record.kind {
                0 => {
                    s.access.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                1 => {
                    s.refresh.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                2 => {
                    s.spent.insert(
                        record.hash,
                        Stored {
                            grant,
                            family: record.family,
                        },
                    );
                }
                _ => anyhow::bail!("invalid OAuth token type"),
            }
        }
        s.db = Some(Arc::new(Mutex::new(db)));
        s.prune();
        Ok(s)
    }
    fn sql_tenant(&self) -> bool {
        self.tenant_template.is_some()
    }
    fn stored_sql(&self, row: &TenantSavedToken) -> Result<Stored> {
        let mut grant = self
            .tenant_template
            .as_ref()
            .context("tenant OAuth store unavailable")?
            .clone();
        grant.owner_id = row.oauth_subject.clone();
        grant.client_id = row
            .token
            .client_id
            .clone()
            .context("missing token client")?;
        grant.redirect_uri = row
            .token
            .redirect
            .as_ref()
            .context("missing token callback")?
            .parse()?;
        grant.until = chrono::DateTime::from_timestamp(row.token.expires, 0)
            .context("invalid token expiry")?;
        Ok(Stored {
            grant,
            family: row.token.family,
        })
    }
    fn sql_row(db: &AuthDb, kind: u8, hash: Hash, stored: &Stored) -> Result<TenantSavedToken> {
        let account_id = db
            .resolve_oauth_subject(&stored.grant.owner_id)?
            .context("unmapped OAuth subject")?;
        Ok(TenantSavedToken {
            token: SavedToken {
                kind,
                hash,
                family: stored.family,
                expires: stored.grant.until.timestamp(),
                client_id: Some(stored.grant.client_id.clone()),
                redirect: Some(stored.grant.redirect_uri.to_string()),
            },
            account_id,
            oauth_subject: stored.grant.owner_id.clone(),
        })
    }
    fn get_stored(&self, hash: &Hash, kind: u8) -> Result<Option<Stored>, ()> {
        if !self.healthy {
            return Err(());
        }
        if self.sql_tenant() {
            let db = self.db.as_ref().ok_or(())?.lock().map_err(|_| ())?;
            let row = db
                .tenant_token(hash, Utc::now().timestamp())
                .map_err(|_| ())?;
            return row
                .filter(|r| r.token.kind == kind)
                .map(|r| self.stored_sql(&r).map_err(|_| ()))
                .transpose();
        }
        Ok(match kind {
            0 => self.access.get(hash),
            1 => self.refresh.get(hash),
            2 => self.spent.get(hash),
            _ => None,
        }
        .filter(|v| v.grant.until > Utc::now())
        .cloned())
    }
    fn sql_mint_pair(
        &self,
        mut grant: Grant,
        family: Uuid,
        expires: chrono::DateTime<Utc>,
        old: Option<TenantSavedToken>,
        alias: Option<&str>,
    ) -> Result<IssuedToken, ()> {
        if expires <= Utc::now() {
            return Err(());
        }
        let access = secret();
        let refresh = secret();
        grant.until = (Utc::now() + Duration::seconds(ACCESS_SECONDS)).min(expires);
        let until = grant.until;
        let access_stored = Stored {
            grant: grant.clone(),
            family,
        };
        grant.until = expires;
        let refresh_stored = Stored { grant, family };
        let mut db = self.db.as_ref().ok_or(())?.lock().map_err(|_| ())?;
        let access_row = Self::sql_row(&db, 0, digest(&access), &access_stored).map_err(|_| ())?;
        let refresh_row =
            Self::sql_row(&db, 1, digest(&refresh), &refresh_stored).map_err(|_| ())?;
        let now = Utc::now().timestamp();
        let committed = match old {
            Some(old) => db.rotate_pair_sql(&old, &access_row, &refresh_row, now, None),
            None => db.issue_pair_sql_with_alias(&access_row, &refresh_row, now, None, alias),
        }
        .map_err(|_| ())?;
        if !committed {
            return Err(());
        }
        Ok(IssuedToken {
            token: access,
            refresh: Some(refresh),
            until,
            token_type: TokenType::Bearer,
        })
    }
    fn persist(&mut self) -> Result<(), ()> {
        if !self.healthy {
            return Err(());
        }
        if self.db.is_none() {
            return Ok(());
        }
        // Tenant mode is SQL authority; never rewrite its durable table from
        // the legacy fixture maps.
        if self.sql_tenant() {
            return Err(());
        }
        let mut rows = Vec::new();
        for (kind, map) in [(0, &self.access), (1, &self.refresh)] {
            for (hash, stored) in map {
                rows.push(SavedToken {
                    kind,
                    hash: *hash,
                    family: stored.family,
                    expires: stored.grant.until.timestamp(),
                    client_id: Some(stored.grant.client_id.clone()),
                    redirect: Some(stored.grant.redirect_uri.to_string()),
                });
            }
        }
        for (hash, stored) in &self.spent {
            rows.push(SavedToken {
                kind: 2,
                hash: *hash,
                family: stored.family,
                expires: stored.grant.until.timestamp(),
                client_id: Some(stored.grant.client_id.clone()),
                redirect: Some(stored.grant.redirect_uri.to_string()),
            });
        }
        let persisted = (|| -> anyhow::Result<()> {
            let mut db = self
                .db
                .as_ref()
                .unwrap()
                .lock()
                .map_err(|_| anyhow::anyhow!("OAuth storage unavailable"))?;
            if db.tenant_ready().is_none() {
                return db.save(&rows);
            }
            let mut scoped = Vec::with_capacity(rows.len());
            for row in rows {
                let stored = match row.kind {
                    0 => self.access.get(&row.hash),
                    1 => self.refresh.get(&row.hash),
                    2 => self.spent.get(&row.hash),
                    _ => None,
                }
                .context("missing live tenant token")?;
                let subject = stored.grant.owner_id.clone();
                let account_id = db
                    .resolve_oauth_subject(&subject)?
                    .context("unmapped live tenant token subject")?;
                scoped.push(TenantSavedToken {
                    token: row,
                    account_id,
                    oauth_subject: subject,
                });
            }
            db.save_tenant(&scoped)
        })();
        if persisted.is_err() {
            self.healthy = false;
            eprintln!(
                "OAuth durable grant state write failed; denying all access tokens until operator checks storage"
            );
            return Err(());
        }
        Ok(())
    }

    fn prune(&mut self) {
        let now = Utc::now();
        self.access.retain(|_, v| v.grant.until > now);
        self.refresh.retain(|_, v| v.grant.until > now);
        self.spent.retain(|_, v| v.grant.until > now);
    }
    fn remove_family(&mut self, family: Uuid, subject: &str) {
        self.access
            .retain(|_, v| v.family != family || v.grant.owner_id != subject);
        self.refresh
            .retain(|_, v| v.family != family || v.grant.owner_id != subject);
        // Retain spent hashes until absolute expiry so replay cannot recreate a family.
    }
    fn replay(&mut self, token: &str, client: &str) -> Result<bool, ()> {
        if !self.healthy {
            return Err(());
        }
        if self.sql_tenant() {
            return self
                .db
                .as_ref()
                .ok_or(())?
                .lock()
                .map_err(|_| ())?
                .revoke_token_sql(&digest(token), client, Utc::now().timestamp(), true)
                .map_err(|_| ());
        }
        self.prune();
        if let Some((family, subject)) = self
            .spent
            .get(&digest(token))
            .filter(|v| v.grant.client_id == client)
            .map(|v| (v.family, v.grant.owner_id.clone()))
        {
            self.remove_family(family, &subject);
            self.persist()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    fn revoke(&mut self, token: &str, client: &str) -> Result<(), ()> {
        if !self.healthy {
            return Err(());
        }
        if self.sql_tenant() {
            return self
                .db
                .as_ref()
                .ok_or(())?
                .lock()
                .map_err(|_| ())?
                .revoke_token_sql(&digest(token), client, Utc::now().timestamp(), false)
                .map(|_| ())
                .map_err(|_| ());
        }
        let h = digest(token);
        let family = self
            .access
            .get(&h)
            .or_else(|| self.refresh.get(&h))
            .or_else(|| self.spent.get(&h))
            .filter(|v| v.grant.client_id == client)
            .map(|v| (v.family, v.grant.owner_id.clone()));
        if let Some((family, subject)) = family {
            self.remove_family(family, &subject);
            self.persist()?;
        }
        Ok(())
    }
    // Caller already authenticated the exact owner, client and family under
    // the issuer mutex. Keep this operation scoped to one live refresh hash.
    fn extend_refresh_family(
        &mut self,
        hash: Hash,
        expected_expiry: i64,
        days: u32,
    ) -> Result<Option<i64>, ()> {
        if !self.healthy {
            return Err(());
        }
        let Some(selected) = self.get_stored(&hash, 1)? else {
            return Ok(None);
        };
        let now = Utc::now();
        if !matches!(days, 7 | 30 | 90)
            || selected.grant.until <= now
            || selected.grant.until.timestamp() != expected_expiry
        {
            return Ok(None);
        }
        let expires = (selected.grant.until + Duration::days(i64::from(days)))
            .min(now + Duration::days(i64::from(MAX_FAMILY_DAYS)));
        let expires = chrono::DateTime::from_timestamp(expires.timestamp(), 0).ok_or(())?;
        if expires.timestamp() <= expected_expiry {
            return Ok(None);
        }
        if self.sql_tenant() {
            let changed = self
                .db
                .as_ref()
                .ok_or(())?
                .lock()
                .map_err(|_| ())?
                .extend_family_sql(&hash, expected_expiry, expires.timestamp(), now.timestamp())
                .map_err(|_| ())?;
            return Ok(changed.then_some(expires.timestamp()));
        }
        // Preserve replay defense for all spent hashes, but never extend the
        // existing short-lived access token.
        self.refresh.get_mut(&hash).ok_or(())?.grant.until = expires;
        for spent in self.spent.values_mut() {
            if spent.family == selected.family
                && spent.grant.owner_id == selected.grant.owner_id
                && spent.grant.client_id == selected.grant.client_id
                && spent.grant.redirect_uri == selected.grant.redirect_uri
            {
                spent.grant.until = expires;
            }
        }
        self.persist()?;
        Ok(Some(expires.timestamp()))
    }
    fn mint(
        &mut self,
        mut grant: Grant,
        family: Uuid,
        expires: chrono::DateTime<Utc>,
    ) -> Result<IssuedToken, ()> {
        if self.access.len() + self.refresh.len() + self.spent.len() + 2 > MAX
            || expires <= Utc::now()
        {
            return Err(());
        }
        let access = secret();
        let refresh = secret();
        grant.until = (Utc::now() + Duration::seconds(ACCESS_SECONDS)).min(expires);
        let until = grant.until;
        self.access.insert(
            digest(&access),
            Stored {
                grant: grant.clone(),
                family,
            },
        );
        grant.until = expires;
        self.refresh
            .insert(digest(&refresh), Stored { grant, family });
        Ok(IssuedToken {
            token: access,
            refresh: Some(refresh),
            until,
            token_type: TokenType::Bearer,
        })
    }
}
impl Issuer for TokenStore {
    fn issue(&mut self, grant: Grant) -> Result<IssuedToken, ()> {
        if !self.healthy {
            return Err(());
        }
        self.prune();
        let days = self
            .next_family_days
            .take()
            .unwrap_or(DEFAULT_FAMILY_DAYS)
            .clamp(MIN_FAMILY_DAYS, MAX_FAMILY_DAYS);
        let expiry = Utc::now() + Duration::days(i64::from(days));
        if self.sql_tenant() {
            let alias = self.next_family_alias.take();
            return self.sql_mint_pair(grant, Uuid::new_v4(), expiry, None, alias.as_deref());
        }
        let result = self.mint(grant, Uuid::new_v4(), expiry);
        self.persist()?;
        result
    }
    fn refresh(&mut self, refresh: &str, grant: Grant) -> Result<RefreshedToken, ()> {
        if !self.healthy {
            return Err(());
        }
        if self.sql_tenant() {
            let row = self
                .db
                .as_ref()
                .ok_or(())?
                .lock()
                .map_err(|_| ())?
                .tenant_token(&digest(refresh), Utc::now().timestamp())
                .map_err(|_| ())?
                .filter(|r| r.token.kind == 1)
                .ok_or(())?;
            let old = self.stored_sql(&row).map_err(|_| ())?;
            if old.grant.client_id != grant.client_id
                || old.grant.owner_id != grant.owner_id
                || old.grant.redirect_uri != grant.redirect_uri
            {
                return Err(());
            }
            let next = self.sql_mint_pair(grant, old.family, old.grant.until, Some(row), None)?;
            return Ok(RefreshedToken {
                token: next.token,
                refresh: next.refresh,
                until: next.until,
                token_type: next.token_type,
            });
        }
        self.prune();
        let h = digest(refresh);
        if self.refresh.get(&h).is_none_or(|v| {
            v.grant.client_id != grant.client_id
                || v.grant.owner_id != grant.owner_id
                || v.grant.redirect_uri != grant.redirect_uri
        }) {
            return Err(());
        }
        let old = self.refresh.remove(&h).ok_or(())?;
        // Rotate both tokens; old refresh reuse later revokes this entire family.
        self.remove_family(old.family, &old.grant.owner_id);
        self.spent.insert(h, old.clone());
        let next = self.mint(grant, old.family, old.grant.until);
        self.persist()?;
        let next = next?;
        Ok(RefreshedToken {
            token: next.token,
            refresh: next.refresh,
            until: next.until,
            token_type: next.token_type,
        })
    }
    fn recover_token<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        if !self.healthy {
            return Err(());
        }
        Ok(self.get_stored(&digest(token), 0)?.map(|v| v.grant))
    }
    fn recover_refresh<'a>(&'a self, token: &'a str) -> Result<Option<Grant>, ()> {
        if !self.healthy {
            return Err(());
        }
        Ok(self.get_stored(&digest(token), 1)?.map(|v| v.grant))
    }
}
#[derive(Clone)]
struct Pending {
    client_id: String,
    client_name: String,
    redirect: String,
    query: String,
    deadline: Instant,
    // Set only by a verified browser session on first authenticated consent
    // rendering. Another account/session cannot take over that consent.
    tenant_consent: Option<TenantConsentBinding>,
    _resources: Option<Arc<crate::resources::MemoryReservation>>,
}
#[derive(Clone, Eq, PartialEq)]
struct TenantConsentBinding {
    account: AccountId,
    session: Hash,
}
struct BrowserAuth {
    principal: BrowserPrincipal,
    binding: TenantConsentBinding,
    raw: String,
}
struct Inner {
    codes: CodeStore,
    tokens: TokenStore,
    pending: HashMap<Hash, Pending>,
    registrar: ClientMap,
    clients: HashMap<String, RegisteredClient>,
}
// Owner pairing UI may display this exact client identity and active
// callback; the self-asserted name is explicitly not verified. No token,
// token digest, OAuth owner subject, or refresh-family identifier leaves here.
#[derive(Clone, serde::Serialize)]
pub(crate) struct PairingClient {
    pub(crate) client_id: String,
    pub(crate) client_name_unverified: String,
    pub(crate) active_redirect_uris: Vec<String>,
}

#[derive(Clone)]
pub struct AuthorizationServer {
    inner: Arc<Mutex<Inner>>,
    issuer: String,
    resource: String,
    dcr: bool,
    https_redirects: Vec<String>,
    cimd: Option<CimdPolicy>,
    owner_subject: String,
    owner_hash: Option<Hash>,
    introspection_auth_hash: Hash,
    oidc: Option<crate::oidc_login::OidcLogin>,
    shared_dashboard: bool,
    tenant_mode: bool,
    account_http: Option<std::sync::Arc<crate::account_http::AccountHttp>>,
    cluster: Option<Arc<crate::storage::cluster_runtime::Runtime>>,
}
fn local_url(raw: &str, path: Option<&str>, scheme: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    ensure!(
        url.scheme() == scheme
            && host.parse::<IpAddr>().is_ok_and(|i| i.is_loopback())
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "authorization preview requires configured scheme and literal loopback URLs"
    );
    if let Some(path) = path {
        ensure!(url.path() == path, "incorrect preview URL path");
    }
    Ok(url)
}
fn literal_local(raw: &str, path: Option<&str>) -> Result<Url> {
    local_url(raw, path, "http")
}
fn required(name: &str) -> Result<String> {
    let s = std::env::var(name).with_context(|| format!("missing {name}"))?;
    ensure!(!s.is_empty() && s.len() < 4096, "invalid {name}");
    Ok(s)
}
fn urlsafe(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}
fn valid_redirect(raw: &str, application_type: &str, https_redirects: &[String]) -> bool {
    if application_type == "native" {
        return Url::parse(raw).is_ok_and(|u| {
            u.scheme() == "http"
                && u.port().is_some()
                && u.as_str() == raw
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.host_str().is_some_and(|h| {
                    h == "localhost"
                        || h.trim_matches(['[', ']'])
                            .parse::<IpAddr>()
                            .is_ok_and(|i| i.is_loopback())
                })
        });
    }
    if application_type != "web" {
        return false;
    }
    Url::parse(raw).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.query().is_none()
            && u.as_str() == raw
            && (https_redirects.iter().any(|v| v == raw) || gemini_callback(&u))
    })
}

// Google's Connected Apps Platform documents these exact redirect hosts and
// /r/ and /a/ paths. Dynamic user-bound identifiers vary per registration.
// This admits only the registration URI, never a wildcard redirect at
// authorization or token exchange; the registrar still stores ExactUrl.
fn gemini_callback(url: &Url) -> bool {
    if url.port().is_some()
        || !matches!(
            url.host_str(),
            Some(
                "oauth-redirect.googleusercontent.com"
                    | "oauth-redirect-sandbox.googleusercontent.com"
                    | "oauth-redirect-test.googleusercontent.com"
            )
        )
    {
        return false;
    }
    let path = url.path();
    let Some(id) = path
        .strip_prefix("/r/")
        .or_else(|| path.strip_prefix("/a/"))
    else {
        return false;
    };
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn registered(
    c: &RegisteredClient,
    https_redirects: &[String],
    cimd: Option<&CimdPolicy>,
) -> Result<Client> {
    ensure!(
        !c.id.is_empty()
            && (urlsafe(&c.id) && c.id.len() <= 128
                || cimd.is_some_and(|policy| policy.allows(&c.id)))
            && !c.name.is_empty()
            && c.name.len() <= 128
            && !c.name.chars().any(char::is_control)
            && !c.redirects.is_empty()
            && c.redirects.len() <= 8
            && c.redirects.iter().all(|r| if urlsafe(&c.id) {
                valid_redirect(r, &c.application_type, https_redirects)
            } else {
                cimd.is_some_and(|p| p.valid_redirect(&c.id, r, &c.application_type))
            }),
        "invalid registered client"
    );
    let exact: Vec<oxide_auth::primitives::registrar::RegisteredUrl> = c
        .redirects
        .iter()
        .map(|r| ExactUrl::new(r.clone()).map(Into::into))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Client::public(&c.id, exact[0].clone(), SCOPE.parse()?)
        .with_additional_redirect_uris(exact.into_iter().skip(1).collect()))
}
fn tenant_client_record(
    db: &AuthDb,
    configured: &HashMap<String, RegisteredClient>,
    id: &str,
    dcr: bool,
    https_redirects: &[String],
    cimd: Option<&CimdPolicy>,
) -> Result<Option<RegisteredClient>> {
    if let Some(client) = configured.get(id) {
        return Ok(Some(client.clone()));
    }
    let Some(client) = db.registered_client(id)? else {
        return Ok(None);
    };
    ensure!(
        if urlsafe(&client.id) {
            dcr
        } else {
            cimd.is_some_and(|p| p.allows(&client.id))
        },
        "registered dynamic client policy changed"
    );
    registered(&client, https_redirects, cimd)?;
    Ok(Some(client))
}
impl AuthorizationServer {
    pub fn from_env() -> Result<Self> {
        Self::from_env_inner(None, None)
    }
    pub(crate) fn from_named_env(config: &crate::named_server::NamedServer) -> Result<Self> {
        Self::from_env_inner(Some(config), None)
    }
    pub(crate) fn from_named_tenant_db(
        config: &crate::named_server::NamedServer,
        db: AuthDb,
    ) -> Result<Self> {
        ensure!(
            db.tenant_ready().is_some(),
            "tenant issuer database not ready"
        );
        Self::from_env_inner(Some(config), Some(db))
    }
    fn from_env_inner(
        named: Option<&crate::named_server::NamedServer>,
        tenant_db: Option<AuthDb>,
    ) -> Result<Self> {
        let requested_tenant = tenant_db.is_some();
        ensure!(
            named.is_some() || std::env::var("AIC_AUTH_SERVER_LOCAL_PREVIEW").as_deref() == Ok("1"),
            "authorization server is local preview only"
        );
        let issuer = required("AIC_AUTH_ISSUER")?;
        let scheme = if crate::tls::configured()? {
            "https"
        } else {
            "http"
        };
        let resource = required("AIC_AUTH_RESOURCE")?;
        if let Some(named) = named {
            ensure!(
                scheme == "https" && issuer == named.origin && resource == format!("{issuer}/mcp"),
                "named issuer resource mismatch"
            );
        } else {
            local_url(&issuer, Some("/"), scheme)?;
            ensure!(!issuer.ends_with('/'), "issuer must omit trailing slash");
            let u = local_url(&resource, Some("/mcp"), scheme)?;
            ensure!(u.as_str() == resource, "resource must be canonical");
        }
        let client_id = required("AIC_AUTH_CLIENT_ID")?;
        ensure!(urlsafe(&client_id), "invalid registered public client");
        let redirect = required("AIC_AUTH_REDIRECT")?;
        ensure!(
            literal_local(&redirect, None)?.as_str() == redirect,
            "registered callback must be canonical"
        );
        let owner_subject = required("AIC_AUTH_OWNER_SUBJECT")?;
        let owner = if named.is_some() {
            None
        } else {
            Some(required("AIC_AUTH_TEST_OWNER_TOKEN")?)
        };
        let id = required("AIC_AUTH_INTROSPECTION_ID")?;
        let key = required("AIC_AUTH_INTROSPECTION_SECRET")?;
        ensure!(
            urlsafe(&id)
                && urlsafe(&key)
                && key.len() >= 32
                && owner.as_ref().is_none_or(|o| o.len() >= 43 && o != &key),
            "use separate high entropy preview credentials"
        );
        let (dcr, https_redirects, cimd) = if let Some(named) = named {
            (named.dcr, named.https_redirects.clone(), named.cimd.clone())
        } else {
            let dcr = match std::env::var("AIC_AUTH_DCR_LOCAL_PREVIEW") {
                Ok(v) => {
                    ensure!(v == "1", "invalid local registration setting");
                    true
                }
                Err(std::env::VarError::NotPresent) => false,
                Err(e) => return Err(e.into()),
            };
            let https_redirects = match std::env::var("AIC_AUTH_DCR_HTTPS_REDIRECTS") {
                Ok(v) => {
                    ensure!(dcr, "HTTPS callbacks require explicit registration preview");
                    serde_json::from_str::<Vec<String>>(&v)?
                }
                Err(std::env::VarError::NotPresent) => vec![],
                Err(e) => return Err(e.into()),
            };
            ensure!(
                https_redirects.len() <= 32
                    && https_redirects
                        .iter()
                        .all(|v| valid_redirect(v, "web", &https_redirects)),
                "invalid allowlisted HTTPS callback"
            );
            let cimd = CimdPolicy::from_env(&issuer, &resource)?;
            (dcr, https_redirects, cimd)
        };
        let mut registrar = ClientMap::new();
        registrar.register_client(Client::public(
            &client_id,
            ExactUrl::new(redirect.clone())?.into(),
            SCOPE.parse()?,
        ));
        let mut clients = HashMap::new();
        clients.insert(
            client_id.clone(),
            RegisteredClient {
                id: client_id.clone(),
                name: client_id.clone(),
                redirects: vec![redirect.clone()],
                application_type: "native".into(),
                issued: Utc::now().timestamp(),
            },
        );
        let tokens = match std::env::var_os("AIC_AUTH_DB")
            .or_else(|| tenant_db.as_ref().map(|_| std::ffi::OsString::new()))
        {
            Some(path) => {
                let mut binding = vec![
                    issuer.clone(),
                    resource.clone(),
                    client_id.clone(),
                    redirect.clone(),
                    owner_subject.clone(),
                ];
                if let Ok(oidc_issuer) = std::env::var("AIC_OIDC_ISSUER") {
                    binding.extend([
                        oidc_issuer,
                        required("AIC_OIDC_CLIENT_ID")?,
                        required("AIC_OIDC_OWNER_SUBJECT")?,
                    ]);
                }
                if let Some(named) = named {
                    binding.push(
                        if named.fixture {
                            "named-fixture"
                        } else {
                            "named-production-candidate"
                        }
                        .into(),
                    );
                }
                let identity = digest(&serde_json::to_string(&binding)?);
                let template = Grant {
                    owner_id: owner_subject.clone(),
                    client_id: client_id.clone(),
                    scope: SCOPE.parse()?,
                    redirect_uri: redirect.parse()?,
                    until: Utc::now(),
                    extensions: Default::default(),
                };
                let db = match tenant_db {
                    Some(db) => db,
                    None => AuthDb::open(std::path::Path::new(&path), &identity)?,
                };
                if requested_tenant {
                    let mut after = None;
                    loop {
                        let page = db.tenant_client_records_page(after.as_deref())?;
                        if page.is_empty() {
                            break;
                        }
                        after = page.last().map(|c| c.id.clone());
                        for record in page {
                            ensure!(
                                if urlsafe(&record.id) {
                                    dcr
                                } else {
                                    cimd.as_ref().is_some_and(|p| p.allows(&record.id))
                                },
                                "registered dynamic clients require explicitly enabled policy"
                            );
                            registered(&record, &https_redirects, cimd.as_ref())?;
                            ensure!(
                                !clients.contains_key(&record.id),
                                "duplicate registered client ID"
                            );
                        }
                    }
                } else {
                    for record in db.load_clients(MAX_CLIENTS - 1)? {
                        ensure!(
                            if urlsafe(&record.id) {
                                dcr
                            } else {
                                cimd.as_ref().is_some_and(|p| p.allows(&record.id))
                            },
                            "registered dynamic clients require explicitly enabled registration policy"
                        );
                        let c = registered(&record, &https_redirects, cimd.as_ref())?;
                        ensure!(
                            !clients.contains_key(&record.id),
                            "duplicate registered client ID"
                        );
                        registrar.register_client(c);
                        clients.insert(record.id.clone(), record);
                    }
                }
                TokenStore::persistent(
                    db,
                    template,
                    &clients,
                    dcr,
                    &https_redirects,
                    cimd.as_ref(),
                )?
            }
            None if named.is_none() => TokenStore::default(),
            None => anyhow::bail!("named HTTPS requires persistent OAuth database"),
        };
        let tenant_mode = tokens
            .db
            .as_ref()
            .is_some_and(|db| db.lock().is_ok_and(|db| db.tenant_ready().is_some()));
        ensure!(
            tenant_mode == requested_tenant,
            "tenant authorization startup mismatch"
        );
        let introspection_auth_hash =
            digest(&format!("Basic {}", STANDARD.encode(format!("{id}:{key}"))));
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                codes: CodeStore {
                    tenant: tenant_mode,
                    ..Default::default()
                },
                tokens,
                pending: Default::default(),
                registrar,
                clients,
            })),
            issuer,
            resource,
            dcr,
            https_redirects,
            cimd,
            owner_subject,
            owner_hash: owner.map(|owner| digest(&format!("Bearer {owner}"))),
            introspection_auth_hash,
            oidc: None,
            shared_dashboard: false,
            tenant_mode,
            account_http: None,
            cluster: None,
        })
    }
    pub(crate) fn tenant_enabled(&self) -> bool {
        self.tenant_mode
    }
    pub(crate) fn auth_db(&self) -> Option<Arc<Mutex<AuthDb>>> {
        self.inner.lock().ok()?.tokens.db.clone()
    }
    pub(crate) fn account_registration_enabled(&self) -> bool {
        self.account_http
            .as_ref()
            .is_some_and(|http| http.registration_enabled())
    }
    pub(crate) fn account_http(&self) -> Option<Arc<crate::account_http::AccountHttp>> {
        self.account_http.clone()
    }
    pub(crate) fn configure_accounts(
        mut self,
        http: crate::account_http::AccountHttp,
    ) -> Result<Self> {
        ensure!(self.tenant_mode, "account HTTP requires ready tenant mode");
        self.account_http = Some(Arc::new(http));
        Ok(self)
    }
    pub(crate) fn account_auth_ready(&self) -> bool {
        if !self.tenant_mode || self.account_http.is_none() {
            return false;
        }
        self.inner.lock().is_ok_and(|i| {
            i.tokens.healthy
                && i.tokens
                    .db
                    .as_ref()
                    .is_some_and(|db| db.lock().is_ok_and(|db| db.tenant_ready().is_some()))
        })
    }
    pub(crate) fn browser_principal(&self, h: &HeaderMap) -> Option<BrowserPrincipal> {
        self.browser_auth(h).map(|auth| auth.principal)
    }
    /// Browser console reads may opt into exact cookie-session binding. Older
    /// clients without the header retain their original read-only semantics.
    pub(crate) fn browser_get_principal(&self, h: &HeaderMap) -> Option<BrowserPrincipal> {
        let auth = self.browser_auth(h)?;
        optional_browser_csrf(h, auth.principal.csrf()).then_some(auth.principal)
    }
    pub(crate) fn shared_spaces_action<R>(
        &self,
        h: &HeaderMap,
        mutation: bool,
        f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>, AccountId) -> Result<R>,
    ) -> Result<Option<R>> {
        // Reauthenticate under the same issuer lock as account mutations.
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        if !mutation && !optional_browser_csrf(h, auth.principal.csrf()) {
            return Ok(None);
        }
        if mutation {
            let mut values = h.get_all("x-aic-csrf").iter();
            let valid = values
                .next()
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
                && values.next().is_none();
            if !same_origin(self, h) || !valid {
                return Ok(None);
            }
        }
        let db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let actor = auth.principal.account_id();
        if mutation {
            db.with_shared_spaces(|s| f(s, actor)).map(Some)
        } else {
            db.with_shared_spaces_read_fenced(actor, |s| f(s, actor))
                .map(Some)
        }
    }

    pub(crate) fn browser_post_principal(&self, h: &HeaderMap) -> Option<BrowserPrincipal> {
        if !same_origin(self, h) {
            return None;
        }
        let mut values = h.get_all("x-aic-csrf").iter();
        let csrf = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        let auth = self.browser_auth(h)?;
        bool::from(digest(csrf).ct_eq(&digest(auth.principal.csrf()))).then_some(auth.principal)
    }
    // Explicit same-origin browser action only. Keep the original credential
    // and CSRF/OAuth consent binding, and never resurrect expired/reset rows.
    pub(crate) fn renew_browser_session(&self, h: &HeaderMap) -> Option<(i64, Option<String>)> {
        if !same_origin(self, h) {
            return None;
        }
        let mut values = h.get_all("x-aic-csrf").iter();
        let csrf = values.next()?.to_str().ok()?;
        if values.next().is_some() {
            return None;
        }
        let i = self.inner.lock().ok()?;
        let auth = self.browser_auth_locked(&i, h)?;
        if !bool::from(digest(csrf).ct_eq(&digest(auth.principal.csrf()))) {
            return None;
        }
        let now = Utc::now().timestamp();
        let db = i.tokens.db.as_ref()?;
        let (expires, changed) = db
            .lock()
            .ok()?
            .renew_browser_session(&auth.raw, &auth.principal, now)
            .ok()??;
        let renew_after = (expires - now - 86400).max(0);
        let cookie = changed.then(|| {
            crate::account_http::renew_browser_cookie(
                auth.principal.is_local(),
                &auth.raw,
                (expires - now) as u32,
            )
        });
        Some((renew_after, cookie))
    }
    fn browser_auth(&self, h: &HeaderMap) -> Option<BrowserAuth> {
        let i = self.inner.lock().ok()?;
        self.browser_auth_locked(&i, h)
    }
    fn browser_auth_locked_for_decision(
        &self,
        i: &Inner,
        h: &HeaderMap,
        expected: &TenantConsentBinding,
    ) -> Option<AccountId> {
        let auth = self.browser_auth_locked(i, h)?;
        (auth.binding == *expected).then_some(auth.principal.account_id())
    }
    fn browser_auth_locked(&self, i: &Inner, h: &HeaderMap) -> Option<BrowserAuth> {
        if !self.tenant_mode || !i.tokens.healthy {
            return None;
        }
        let (google, local) = crate::account_http::session_cookies(h).ok()?;
        let mut db = i.tokens.db.as_ref()?.lock().ok()?;
        let mut slot = None;
        for (raw, expected_local) in [(google, false), (local, true)] {
            let Some(raw) = raw else { continue };
            if let Some(principal) = db.browser_principal(&raw, Utc::now().timestamp()).ok()? {
                if principal.is_local() != expected_local || slot.is_some() {
                    // Never infer a principal when two live browser identities
                    // or mismatched cookie types are present.
                    return None;
                }
                slot = Some(BrowserAuth {
                    binding: TenantConsentBinding {
                        account: principal.account_id(),
                        session: digest(&raw),
                    },
                    principal,
                    raw,
                });
            }
        }
        slot
    }
    pub(crate) fn browser_token_known(&self, raw: &str) -> bool {
        if !self.tenant_mode {
            return self.oidc.as_ref().is_some_and(|o| o.is_browser_token(raw));
        }
        let Some(db) = self.auth_db() else {
            return true;
        };
        db.lock()
            .ok()
            .and_then(|mut db| db.browser_principal(raw, Utc::now().timestamp()).ok())
            .map(|principal| principal.is_some())
            .unwrap_or(true)
    }
    pub(crate) fn origin(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn browser_login_available(&self, h: &HeaderMap) -> bool {
        let Ok((google, local)) = crate::account_http::session_cookies(h) else {
            return false;
        };
        let Ok(i) = self.inner.lock() else {
            return false;
        };
        if !self.tenant_mode || !i.tokens.healthy {
            return false;
        }
        let Some(db) = i.tokens.db.as_ref() else {
            return false;
        };
        let Ok(mut db) = db.lock() else { return false };
        for raw in [google, local].into_iter().flatten() {
            match db.browser_principal(&raw, Utc::now().timestamp()) {
                Ok(None) => {}
                _ => return false,
            }
        }
        true
    }

    pub(crate) async fn start_google_link(
        &self,
        h: &HeaderMap,
        proof: crate::account_auth::LoginProof,
    ) -> Result<(String, String)> {
        let Some(auth) = self.browser_auth(h) else {
            anyhow::bail!("verified local linking session required");
        };
        ensure!(
            auth.principal.is_local() && auth.principal.account_id() == proof.account(),
            "linking account mismatch"
        );
        let (google, _) = crate::account_http::session_cookies(h)?;
        ensure!(google.is_none(), "logout before linking browser account");
        let db = self.auth_db().context("tenant database unavailable")?;
        ensure!(
            db.lock()
                .map_err(|_| anyhow::anyhow!("tenant database unavailable"))?
                .with_accounts(|store| store.verify_login_proof(&proof))?,
            "linking password credential changed"
        );
        let account = proof.account();
        let oidc = self
            .oidc
            .as_ref()
            .context("Google identity provider unavailable")?;
        let (url, cookie, hash) = oidc.start_link(h, &auth.raw, proof)?;
        let key = FlowKey {
            kind: FlowKind::OidcState,
            hash,
        };
        if !self.register_cluster_flow(None, key, Some(account)).await {
            oidc.discard_pending_flow(&hash);
            anyhow::bail!("identity link unavailable");
        }
        Ok((url, cookie))
    }

    // Password reset commits session and durable grant revocation atomically
    // in the account DB. The issuer lock excludes refresh/introspection and
    // consent issue until the same account's live grants/codes are removed.
    pub(crate) fn finish_account_reset(
        &self,
        proof: crate::account_auth::ChallengeProof,
        password: crate::account_auth::PasswordDigest,
    ) -> Result<bool> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let db = i.tokens.db.clone().context("tenant store unavailable")?;
        let reset =
            (|| -> anyhow::Result<Option<(AccountId, std::collections::HashSet<String>)>> {
                let mut db = db
                    .lock()
                    .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
                let Some(account) =
                    db.finish_account_reset(proof, password, Utc::now().timestamp())?
                else {
                    return Ok(None);
                };
                let mut subjects = std::collections::HashSet::new();
                for subject in i
                    .tokens
                    .access
                    .values()
                    .chain(i.tokens.refresh.values())
                    .chain(i.tokens.spent.values())
                    .map(|v| &v.grant.owner_id)
                    .chain(i.codes.entries.values().map(|v| &v.owner_id))
                {
                    let owner = db
                        .resolve_oauth_subject(subject)?
                        .context("unmapped live OAuth grant")?;
                    if owner == account {
                        subjects.insert(subject.clone());
                    }
                }
                Ok(Some((account, subjects)))
            })();
        let (account, subjects) = match reset {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(false),
            Err(e) => {
                i.tokens.healthy = false;
                return Err(e);
            }
        };
        i.tokens
            .access
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.tokens
            .refresh
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.tokens
            .spent
            .retain(|_, v| !subjects.contains(&v.grant.owner_id));
        i.codes
            .entries
            .retain(|_, v| !subjects.contains(&v.owner_id));
        i.codes.prune_metadata();
        i.pending.retain(|_, p| {
            p.tenant_consent
                .as_ref()
                .is_none_or(|b| b.account != account)
        });
        Ok(true)
    }

    async fn register_cluster_flow(
        &self,
        parent: Option<FlowKey>,
        key: FlowKey,
        account: Option<AccountId>,
    ) -> bool {
        let Some(cluster) = self.cluster.as_ref() else {
            return true;
        };
        let ttl = StdDuration::from_secs(300);
        match parent {
            Some(parent) => cluster.continue_flow(parent, key, account, ttl).await,
            None => cluster.register_flow(key, account, ttl).await,
        }
        .unwrap_or(false)
    }

    pub async fn configure_oidc(mut self) -> Result<Self> {
        let db = self.inner.lock().unwrap().tokens.db.clone();
        self.oidc = crate::oidc_login::OidcLogin::from_env(&self.issuer, db).await?;
        Ok(self)
    }
    pub(crate) async fn combined_named_router(
        self,
        relay: crate::relay::Relay,
        oauth: crate::oauth_resource::OAuthResource,
        fixture: bool,
    ) -> Result<(
        Router,
        Vec<tokio::task::JoinHandle<()>>,
        crate::relay::Relay,
    )> {
        ensure!(
            self.owner_hash.is_none()
                && self
                    .oidc
                    .as_ref()
                    .is_some_and(|login| login.is_mock() == fixture),
            "named HTTPS requires verified matching OIDC mode without legacy owner bearer"
        );
        let (issuer, relay) = self.prepare_combined(relay, oauth)?;
        let local = issuer.clone().finish_combined(relay.clone());
        let mut forwarders = Vec::new();
        let public = if issuer.cluster.is_some() {
            let context = cluster_issuer_http::RouteContext {
                issuer: issuer.clone(),
                relay: relay.clone(),
            };
            forwarders.push(cluster_issuer_http::start(context.clone(), local.clone()).await?);
            local
                .layer(middleware::from_fn_with_state(
                    context,
                    cluster_issuer_http::route,
                ))
                .layer(middleware::from_fn_with_state(
                    issuer.clone(),
                    issuer_host_gate,
                ))
        } else {
            local
        };
        match relay.activate_cluster_forwarder().await {
            Ok(Some(forwarder)) => forwarders.push(forwarder),
            Ok(None) => {}
            Err(e) => {
                for forwarder in forwarders {
                    forwarder.abort();
                }
                return Err(e);
            }
        }
        if let Some(task) = relay.start_call_retention() {
            forwarders.push(task);
        }
        if let Some(task) = relay.start_device_memory_maintenance() {
            forwarders.push(task);
        }
        // The operator must use this exact configured relay as well: its
        // retained results are authorized through the same current issuer.
        Ok((public, forwarders, relay))
    }
    fn client_with_db(&self, db: &AuthDb, i: &Inner, id: &str) -> Result<Option<RegisteredClient>> {
        tenant_client_record(
            db,
            &i.clients,
            id,
            self.dcr,
            &self.https_redirects,
            self.cimd.as_ref(),
        )
    }
    fn client_locked(&self, i: &Inner, id: &str) -> Result<Option<RegisteredClient>> {
        if !self.tenant_mode {
            return Ok(i.clients.get(id).cloned());
        }
        let db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        self.client_with_db(&db, i, id)
    }
    fn client_capacity_reached(&self, i: &Inner) -> Result<bool> {
        Ok(!self.tenant_mode && i.clients.len() >= MAX_CLIENTS)
    }
    fn request_registrar(&self, i: &Inner, id: &str) -> Result<Option<ClientMap>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let client = self
            .client_locked(i, id)?
            .context("missing OAuth registration")?;
        let mut registrar = ClientMap::new();
        registrar.register_client(registered(
            &client,
            &self.https_redirects,
            self.cimd.as_ref(),
        )?);
        Ok(Some(registrar))
    }
    fn pairing_clients_locked(
        &self,
        i: &Inner,
        account: Option<AccountId>,
    ) -> Result<Vec<PairingClient>> {
        ensure!(i.tokens.healthy, "authorization storage unavailable");
        if let Some(account) = account {
            let db = i
                .tokens
                .db
                .as_ref()
                .context("tenant issuer database missing")?
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant issuer database unavailable"))?;
            let mut eligible: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
            for (id, redirect) in db.tenant_live_bindings(account, Utc::now().timestamp())? {
                if self
                    .client_with_db(&db, i, &id)?
                    .is_some_and(|c| c.redirects.contains(&redirect))
                {
                    eligible.entry(id).or_default().insert(redirect);
                }
            }
            let mut clients = Vec::new();
            for (id, redirects) in eligible {
                let client = self
                    .client_with_db(&db, i, &id)?
                    .context("missing active OAuth client")?;
                clients.push(PairingClient {
                    client_id: id,
                    client_name_unverified: client.name,
                    active_redirect_uris: redirects.into_iter().collect(),
                });
            }
            clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
            return Ok(clients);
        }
        let db = if account.is_some() {
            let db = i
                .tokens
                .db
                .as_ref()
                .context("tenant issuer database missing")?;
            let db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant issuer database unavailable"))?;
            ensure!(
                db.tenant_ready().is_some(),
                "tenant issuer database not ready"
            );
            Some(db)
        } else {
            // Explicit non-tenant fixture/legacy mode only; no fallback
            // after migration.
            if let Some(db) = &i.tokens.db {
                ensure!(
                    db.lock()
                        .map_err(|_| anyhow::anyhow!("issuer database unavailable"))?
                        .tenant_ready()
                        .is_none(),
                    "tenant account required"
                );
            }
            None
        };
        let now = Utc::now();
        let mut eligible: HashMap<String, std::collections::BTreeSet<String>> = HashMap::new();
        for stored in i.tokens.access.values().chain(i.tokens.refresh.values()) {
            let grant = &stored.grant;
            let owner_matches = if let Some(db) = db.as_ref() {
                db.resolve_oauth_subject(&grant.owner_id)? == account
            } else {
                grant.owner_id == self.owner_subject
            };
            if grant.until <= now
                || !owner_matches
                || grant.scope.to_string() != SCOPE
                || !crate::device_binding::valid_client_id(&grant.client_id)
            {
                continue;
            }
            let Some(client) = i.clients.get(&grant.client_id) else {
                continue;
            };
            let redirect = grant.redirect_uri.to_string();
            if !client.redirects.contains(&redirect) {
                continue;
            }
            eligible
                .entry(client.id.clone())
                .or_default()
                .insert(redirect);
        }
        let mut clients: Vec<_> = eligible
            .into_iter()
            .filter_map(|(id, redirects)| {
                let client = i.clients.get(&id)?;
                Some(PairingClient {
                    client_id: id,
                    client_name_unverified: client.name.clone(),
                    active_redirect_uris: redirects.into_iter().collect(),
                })
            })
            .collect();
        clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(clients)
    }
    pub(crate) fn pairing_clients(&self, account: AccountId) -> Result<Vec<PairingClient>> {
        let i = self.inner.lock().unwrap();
        self.pairing_clients_locked(&i, Some(account))
    }
    pub(crate) fn pairing_clients_fixture(&self) -> Result<Vec<PairingClient>> {
        let i = self.inner.lock().unwrap();
        self.pairing_clients_locked(&i, None)
    }
    // Browser-only opaque identifier: not a token or raw grant-family UUID.
    fn family_selector(family: Uuid) -> String {
        crate::oauth_db::sql_family_selector(family)
    }

    pub(crate) fn account_authorized_client_page(
        &self,
        h: &HeaderMap,
        query: &crate::account_http::ClientPageQuery,
    ) -> Result<Option<serde_json::Value>> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        if !optional_browser_csrf(h, auth.principal.csrf()) {
            return Ok(None);
        }
        let account = auth.principal.account_id();
        let now = Utc::now().timestamp();
        let db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let (ids, previous, next) = if let Some(client) = query.client.as_ref() {
            (vec![client.clone()], None, None)
        } else {
            db.tenant_client_page(
                account,
                now,
                query.after_client.as_deref(),
                query.before_client.as_deref(),
            )?
        };
        let mut rows = Vec::new();
        for id in ids {
            let Some(client) = self.client_with_db(&db, &i, &id)? else {
                continue;
            };
            let callbacks: Vec<_> = db
                .tenant_client_redirects(account, &id, now)?
                .into_iter()
                .filter(|uri| client.redirects.contains(uri))
                .collect();
            if callbacks.is_empty() {
                continue;
            }
            let (families, count, expiry, first, last) = db.tenant_family_page(
                account,
                &id,
                now,
                query.after_family.as_deref(),
                query.before_family.as_deref(),
            )?;
            let aliases = if let (Some(first), Some(last)) = (families.first(), families.last()) {
                db.tenant_family_aliases(
                    account,
                    &id,
                    &Self::family_selector(first.token.family),
                    &Self::family_selector(last.token.family),
                )?
            } else {
                HashMap::new()
            };
            let mut grants = Vec::new();
            for row in families {
                let stored = i.tokens.stored_sql(&row)?;
                ensure!(
                    callbacks.contains(&stored.grant.redirect_uri.to_string()),
                    "invalid current OAuth callback"
                );
                let selector = Self::family_selector(stored.family);
                grants.push(json!({"id":selector,"redirect_uri":stored.grant.redirect_uri.to_string(),"expires_at":stored.grant.until.timestamp(),"alias":aliases.get(&selector)}));
            }
            let visible = grants.len();
            let mut row = json!({"client_id":id,"client_name_unverified":client.name,"active_redirect_uris":callbacks,"authorized_at":null,"expires_at":expiry,"grant_families":grants});
            if count > visible || first.is_some() || last.is_some() {
                row["grant_family_count"] = json!(count);
                row["grant_families_previous"] = json!(first);
                row["grant_families_next"] = json!(last);
            }
            rows.push(row);
        }
        let mut result = json!({"clients":rows});
        if let Some(previous) = previous {
            result["previous_client"] = json!(previous);
        }
        if let Some(next) = next {
            result["next_client"] = json!(next);
        }
        Ok(Some(result))
    }

    pub(crate) fn rename_account_client_family(
        &self,
        h: &HeaderMap,
        client: &str,
        selector: &str,
        expected: i64,
        alias: Option<&str>,
    ) -> Result<Option<bool>> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid {
            return Ok(None);
        }
        if !crate::device_binding::valid_client_id(client) || selector.len() != 44 {
            return Ok(Some(false));
        }
        let account = auth.principal.account_id();
        let mut db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let now = Utc::now().timestamp();
        let Some(row) = db.tenant_refresh_by_selector(account, client, selector, now)? else {
            return Ok(Some(false));
        };
        let stored = i.tokens.stored_sql(&row)?;
        if stored.grant.until.timestamp() != expected
            || Self::family_selector(stored.family) != selector
            || !self
                .client_with_db(&db, &i, client)?
                .is_some_and(|c| c.redirects.contains(&stored.grant.redirect_uri.to_string()))
        {
            return Ok(Some(false));
        }
        let alias = alias.map(checked_client_alias).transpose()?.flatten();
        Ok(Some(db.set_tenant_family_alias(
            account, client, selector, expected, now, alias,
        )?))
    }

    // The exact active refresh family is revalidated under the same issuer
    // lock used by refresh and revocation. An expired/revoked family cannot
    // be recreated by extension; the expected expiry fences stale UI actions.
    pub(crate) fn extend_account_client(
        &self,
        h: &HeaderMap,
        client: &str,
        selector: &str,
        expected_expiry: i64,
        days: u32,
    ) -> Result<Option<Option<i64>>> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid_csrf = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid_csrf {
            return Ok(None);
        }
        if !matches!(days, 7 | 30 | 90)
            || !crate::device_binding::valid_client_id(client)
            || selector.len() != 44
        {
            return Ok(Some(None));
        }
        let hash = {
            let db = i
                .tokens
                .db
                .as_ref()
                .context("tenant store unavailable")?
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
            let Some(row) = db.tenant_refresh_by_selector(
                auth.principal.account_id(),
                client,
                selector,
                Utc::now().timestamp(),
            )?
            else {
                return Ok(Some(None));
            };
            let stored = i.tokens.stored_sql(&row)?;
            if stored.grant.until.timestamp() != expected_expiry
                || Self::family_selector(stored.family) != selector
                || !self
                    .client_with_db(&db, &i, client)?
                    .is_some_and(|c| c.redirects.contains(&stored.grant.redirect_uri.to_string()))
            {
                return Ok(Some(None));
            }
            row.token.hash
        };
        let expiry = i
            .tokens
            .extend_refresh_family(hash, expected_expiry, days)
            .map_err(|_| anyhow::anyhow!("tenant grant extension unavailable"))?;
        Ok(Some(expiry))
    }

    pub(crate) fn revoke_account_client_family(
        &self,
        h: &HeaderMap,
        client: &str,
        selector: &str,
        expected: i64,
    ) -> Result<Option<bool>> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid_csrf = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid_csrf {
            return Ok(None);
        }
        if !crate::device_binding::valid_client_id(client) || selector.len() != 44 {
            return Ok(Some(false));
        }
        let account = auth.principal.account_id();
        let now = Utc::now().timestamp();
        let mut db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let Some(row) = db.tenant_refresh_by_selector(account, client, selector, now)? else {
            return Ok(Some(false));
        };
        let stored = i.tokens.stored_sql(&row)?;
        if stored.grant.until.timestamp() != expected
            || Self::family_selector(stored.family) != selector
            || !self
                .client_with_db(&db, &i, client)?
                .is_some_and(|c| c.redirects.contains(&stored.grant.redirect_uri.to_string()))
        {
            return Ok(Some(false));
        }
        Ok(Some(db.revoke_account_client_family_sql(
            &row, selector, expected, now,
        )?))
    }

    // Revalidate the browser identity and CSRF under the same issuer lock
    // as all live grants and refresh/code operations. Durable persistence
    // succeeds before reporting revocation; storage failure denies grants.
    pub(crate) fn revoke_account_client(
        &self,
        h: &HeaderMap,
        client: &str,
    ) -> Result<Option<bool>> {
        let mut i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("issuer unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "tenant issuer unavailable"
        );
        let Some(auth) = self.browser_auth_locked(&i, h) else {
            return Ok(None);
        };
        let mut values = h.get_all("x-aic-csrf").iter();
        let valid_csrf = values
            .next()
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| bool::from(digest(v).ct_eq(&digest(auth.principal.csrf()))))
            && values.next().is_none();
        if !same_origin(self, h) || !valid_csrf {
            return Ok(None);
        }
        let account = auth.principal.account_id();
        if !crate::device_binding::valid_client_id(client) {
            return Ok(Some(false));
        }
        let eligible = {
            let db = i
                .tokens
                .db
                .as_ref()
                .context("tenant store unavailable")?
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
            match self.client_with_db(&db, &i, client)? {
                Some(c) => db
                    .tenant_client_redirects(account, client, Utc::now().timestamp())?
                    .iter()
                    .any(|uri| c.redirects.contains(uri)),
                None => false,
            }
        };
        if !eligible {
            return Ok(Some(false));
        }
        let db = i.tokens.db.clone().context("tenant store unavailable")?;
        // Resolve only current outstanding authorization codes (short-lived
        // memory authority); durable active grants are revoked by account+client
        // in one indexed SQL mutation, spent replay markers remain.
        let outcome = (|| -> Result<std::collections::HashSet<String>> {
            let mut db = db
                .lock()
                .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
            let mut subjects = std::collections::HashSet::new();
            for grant in i.codes.entries.values().filter(|g| g.client_id == client) {
                if db
                    .resolve_oauth_subject(&grant.owner_id)?
                    .context("unmapped OAuth grant")?
                    == account
                {
                    subjects.insert(grant.owner_id.clone());
                }
            }
            ensure!(
                db.revoke_account_client_sql(account, client)? > 0,
                "tenant grant authority unavailable"
            );
            Ok(subjects)
        })();
        let subjects = match outcome {
            Ok(v) => v,
            Err(e) => {
                i.tokens.healthy = false;
                return Err(e);
            }
        };
        let codes = &mut i.codes;
        codes
            .entries
            .retain(|_, g| !(g.client_id == client && subjects.contains(&g.owner_id)));
        codes.prune_metadata();
        i.pending.retain(|_, p| {
            p.client_id != client
                || !p
                    .tenant_consent
                    .as_ref()
                    .is_some_and(|b| b.account == account)
        });
        Ok(Some(true))
    }

    // Hold the issuer lock across the synchronous relay transaction. The
    // caller must never hold the relay lock before entry or await here.
    // Revocation/registry changes cannot race the exact grant selection.
    pub(crate) fn with_pairing_client<R>(
        &self,
        account: AccountId,
        exact_client_id: &str,
        f: impl FnOnce(&PairingClient) -> R,
    ) -> Result<Option<R>> {
        let i = self.inner.lock().unwrap();
        if !i.tokens.healthy {
            return Ok(None);
        }
        let db = i
            .tokens
            .db
            .as_ref()
            .context("tenant store unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("tenant store unavailable"))?;
        let Some(client) = self.client_with_db(&db, &i, exact_client_id)? else {
            return Ok(None);
        };
        let redirects: Vec<_> = db
            .tenant_client_redirects(account, exact_client_id, Utc::now().timestamp())?
            .into_iter()
            .filter(|uri| client.redirects.contains(uri))
            .collect();
        if redirects.is_empty() {
            return Ok(None);
        }
        let client = PairingClient {
            client_id: client.id,
            client_name_unverified: client.name,
            active_redirect_uris: redirects,
        };
        drop(db);
        Ok(Some(f(&client)))
    }

    pub(crate) fn with_pairing_client_fixture<R>(
        &self,
        exact_client_id: &str,
        f: impl FnOnce(&PairingClient) -> R,
    ) -> Result<Option<R>> {
        let i = self.inner.lock().unwrap();
        let eligible = self.pairing_clients_locked(&i, None)?;
        Ok(eligible
            .iter()
            .find(|c| c.client_id == exact_client_id)
            .map(f))
    }
    pub fn combined_router(
        self,
        relay: crate::relay::Relay,
        oauth: crate::oauth_resource::OAuthResource,
    ) -> Result<Router> {
        let (issuer, relay) = self.prepare_combined(relay, oauth)?;
        Ok(issuer.finish_combined(relay))
    }
    fn prepare_combined(
        mut self,
        relay: crate::relay::Relay,
        oauth: crate::oauth_resource::OAuthResource,
    ) -> Result<(Self, crate::relay::Relay)> {
        let login = self
            .oidc
            .clone()
            .context("combined mode requires verified OIDC login configuration")?;
        ensure!(
            self.resource == format!("{}/mcp", self.issuer)
                && oauth.matches_issuer(
                    &self.issuer,
                    &self.resource,
                    &self.owner_subject,
                    &self.introspection_auth_hash
                ),
            "combined issuer and protected resource configuration mismatch"
        );
        ensure!(
            self.tenant_mode == oauth.tenant_enabled(),
            "issuer/resource tenant mode mismatch"
        );
        self.shared_dashboard = true;
        self.cluster = relay.cluster_runtime();
        let relay = relay
            .with_oauth_resource(Some(oauth))
            .with_admin_session(self.issuer.clone(), login)
            .with_pairing_issuer(self.clone());
        Ok((self, relay))
    }
    fn finish_combined(self, relay: crate::relay::Relay) -> Router {
        let merged = relay.router().merge(self.clone().router());
        merged.layer(middleware::from_fn_with_state(self, issuer_host_gate))
    }
    pub fn router(self) -> Router {
        let account_routes = self.tenant_mode;
        let router = Router::new()
            .route("/.well-known/oauth-authorization-server", get(metadata))
            .route("/authorize", get(prepare_consent))
            .route("/authorize/decision", post(decide))
            .route("/authorize/browser-decision", post(browser_decide))
            .route("/authorize/resume", get(resume_consent))
            .route("/signin/start", get(signin_start))
            .route("/signin/dashboard", get(signin_dashboard))
            .route("/signin/callback", get(signin_callback))
            .route("/signin/logout", post(signout))
            .route("/assets/consent.css", get(consent_css))
            .route("/token", post(token))
            .route("/register", post(register_client))
            .route("/introspect", post(introspect))
            .route("/revoke", post(revoke));
        let router = if account_routes {
            router.merge(crate::account_http::routes())
        } else {
            router
        };
        router
            .layer(axum::extract::DefaultBodyLimit::max(16384))
            .layer(middleware::from_fn_with_state(
                self.clone(),
                issuer_host_gate,
            ))
            .with_state(self)
    }
    pub fn check_bind(&self, addr: std::net::SocketAddr) -> Result<()> {
        let expected = local_url(
            &self.issuer,
            Some("/"),
            if crate::tls::configured()? {
                "https"
            } else {
                "http"
            },
        )?;
        ensure!(
            addr.ip().is_loopback() && expected.port_or_known_default() == Some(addr.port()),
            "issuer must identify bound loopback port"
        );
        let host = expected
            .host_str()
            .unwrap_or("")
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()?;
        ensure!(addr.ip() == host, "issuer and bound host mismatch");
        Ok(())
    }
}
async fn issuer_host_gate(
    State(s): State<AuthorizationServer>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let (scheme, expected) = s.issuer.split_once("://").expect("validated issuer");
    let host = hosts.next();
    let authority = req.uri().authority().map(|value| value.as_str());
    let request_scheme = req.uri().scheme_str();
    let valid_host = if req.version() == axum::http::Version::HTTP_2 {
        // HTTP/2 identifies the destination with :authority; Host may be
        // absent. If present, it must agree with the configured authority.
        authority == Some(expected)
            && request_scheme == Some(scheme)
            && host.is_none_or(|value| value.to_str().ok() == Some(expected))
    } else {
        host.and_then(|value| value.to_str().ok()) == Some(expected)
            && authority.is_none_or(|value| value == expected)
            && request_scheme.is_none_or(|value| value == scheme)
    };
    if !valid_host || hosts.next().is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid_host");
    }
    secure(next.run(req).await)
}
fn response(status: StatusCode, value: Value) -> Response {
    secure((status, Json(value)).into_response())
}
fn secure(mut r: Response) -> Response {
    // Only the signed, hash-addressed public Web asset handler can set
    // this internal response extension. Authenticated/API/HTML responses
    // retain the existing no-store policy.
    if r.extensions()
        .get::<crate::relay::web_channel::VerifiedImmutableWebAsset>()
        .is_none()
    {
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r.headers_mut()
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    r
}
fn error(status: StatusCode, code: &str) -> Response {
    response(status, json!({"error":code}))
}
fn auth(h: &HeaderMap, hash: &Hash) -> bool {
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    let Some(v) = values.next().and_then(|h| h.to_str().ok()) else {
        return false;
    };
    values.next().is_none() && bool::from(digest(v).ct_eq(hash))
}
fn parameters(raw: &[u8]) -> Option<HashMap<String, String>> {
    if raw.len() > 16384 {
        return None;
    }
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw) {
        if k.len() > 64 || v.len() > 4096 || out.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(out)
}
fn getp<'a>(p: &'a HashMap<String, String>, key: &str) -> &'a str {
    p.get(key).map(String::as_str).unwrap_or("")
}
fn exactly(p: &HashMap<String, String>, keys: &[&str]) -> bool {
    p.keys().all(|k| keys.contains(&k.as_str()))
}
fn form(h: &HeaderMap, body: &Bytes) -> Option<HashMap<String, String>> {
    if h.get(header::CONTENT_TYPE)?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        != "application/x-www-form-urlencoded"
    {
        return None;
    }
    parameters(body)
}
// The dispatch and receiving nodes must derive the same hashed routing key
// from the original request using the issuer's own duplicate-aware parser.
// A route lookup is not authorization; only the original handler may approve.
pub(crate) fn cluster_route_key(
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Option<crate::storage::cluster_transient::FlowKey> {
    use crate::storage::cluster_transient::{FlowKey, FlowKind};

    if method.as_str() == "POST"
        && matches!(
            uri.path(),
            "/device/verify" | "/device/approve" | "/device/poll"
        )
    {
        return crate::relay::pair_route_key(uri.path(), headers, body);
    }
    let (kind, key) = match (method.as_str(), uri.path()) {
        ("GET", "/signin/callback") if body.is_empty() => {
            let p = parameters(uri.query()?.as_bytes())?;
            (FlowKind::OidcState, p.get("state")?.clone())
        }
        ("GET", "/signin/start" | "/authorize/resume") if body.is_empty() => {
            let p = parameters(uri.query()?.as_bytes())?;
            if !exactly(&p, &["consent_id"]) {
                return None;
            }
            (FlowKind::Consent, p.get("consent_id")?.clone())
        }
        ("POST", "/authorize/browser-decision" | "/signin/logout") => {
            let p = form(headers, body)?;
            (FlowKind::Consent, p.get("consent_id")?.clone())
        }
        ("POST", "/token") => {
            let p = form(headers, body)?;
            if getp(&p, "grant_type") != "authorization_code" {
                return None;
            }
            (FlowKind::AuthorizationCode, p.get("code")?.clone())
        }
        _ => return None,
    };
    // All current issuer-generated keys are URL-safe. Do not accept arbitrary
    // strings or turn malformed inputs into routable request identities.
    if key.is_empty() || key.len() > 4096 || !urlsafe(&key) {
        return None;
    }
    Some(FlowKey {
        kind,
        hash: digest(&key),
    })
}

#[cfg(test)]
mod cluster_route_tests {
    use super::*;
    use crate::storage::cluster_transient::FlowKind;
    use axum::http::{Method, Uri};

    #[test]
    fn recognized_routes_use_original_parser_and_exact_kind() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let key = |method: Method, uri: &str, body: &'static str| {
            cluster_route_key(
                &method,
                &uri.parse::<Uri>().unwrap(),
                &headers,
                &Bytes::from_static(body.as_bytes()),
            )
        };
        let consent = key(Method::GET, "/signin/start?consent_id=abc", "").unwrap();
        assert_eq!(consent.kind, FlowKind::Consent);
        assert_eq!(consent.hash, digest("abc"));
        assert_eq!(
            Some(consent),
            key(Method::GET, "/authorize/resume?consent_id=abc", "")
        );
        assert_eq!(
            Some(consent),
            key(
                Method::POST,
                "/authorize/browser-decision",
                "consent_id=abc&csrf=proof&decision=allow",
            )
        );
        assert_eq!(
            key(Method::GET, "/signin/callback?state=abc&code=external", "")
                .unwrap()
                .kind,
            FlowKind::OidcState
        );
        assert_eq!(
            key(
                Method::POST,
                "/token",
                "grant_type=authorization_code&code=abc",
            )
            .unwrap()
            .kind,
            FlowKind::AuthorizationCode
        );
        for (method, uri, body) in [
            (
                Method::GET,
                "/signin/start?consent_id=abc&consent_id=other",
                "",
            ),
            (Method::GET, "/signin/start?consent_id=abc&extra=1", ""),
            (Method::GET, "/signin/callback?state=abc&state=other", ""),
            (Method::GET, "/signin/callback?state=abc%2Fdef", ""),
            (Method::GET, "/authorize/resume/extra?consent_id=abc", ""),
            (Method::POST, "/token", "grant_type=refresh_token&code=abc"),
            (
                Method::GET,
                "/token?grant_type=authorization_code&code=abc",
                "",
            ),
            (
                Method::POST,
                "/token",
                "grant_type=authorization_code&code=abc&code=other",
            ),
            (Method::POST, "/account/login", "consent_id=abc"),
        ] {
            assert!(key(method, uri, body).is_none(), "unexpected routable path");
        }
    }
}

fn pkce_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len()) && urlsafe(v)
}
fn addons() -> AddonList {
    let mut a = AddonList::new();
    a.push_code(Pkce::required());
    a
}
async fn metadata(State(s): State<AuthorizationServer>) -> Response {
    let mut value = json!({"issuer":s.issuer,"authorization_endpoint":format!("{}/authorize",s.issuer),"token_endpoint":format!("{}/token",s.issuer),"introspection_endpoint":format!("{}/introspect",s.issuer),"revocation_endpoint":format!("{}/revoke",s.issuer),"response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"scopes_supported":[SCOPE],"authorization_response_iss_parameter_supported":true});
    if s.dcr {
        value["registration_endpoint"] = json!(format!("{}/register", s.issuer))
    }
    if s.cimd.is_some() {
        value["client_id_metadata_document_supported"] = json!(true)
    }
    response(StatusCode::OK, value)
}
#[derive(Deserialize)]
struct Registration {
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    application_type: Option<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
    software_statement: Option<String>,
}
async fn register_client(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Registration>,
) -> Response {
    if !s.dcr {
        return error(StatusCode::NOT_FOUND, "registration_disabled");
    }
    if h.contains_key(header::AUTHORIZATION) || p.software_statement.is_some() {
        return error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    let application_type = p.application_type.unwrap_or_else(|| {
        // OAuth web clients may omit the optional application_type field.
        // Only infer web when all supplied redirects are HTTPS and still
        // require a configured exact redirect or a supported platform pattern.
        if !p.redirect_uris.is_empty() && p.redirect_uris.iter().all(|r| r.starts_with("https://"))
        {
            "web".into()
        } else {
            "native".into()
        }
    });
    if p.token_endpoint_auth_method
        .as_deref()
        .is_some_and(|v| v != "none")
        || p.scope.as_deref().is_some_and(|v| v != SCOPE)
        || p.grant_types.as_ref().is_some_and(|v| {
            v.len() != 2
                || !v.iter().any(|v| v == "authorization_code")
                || !v.iter().any(|v| v == "refresh_token")
        })
        || p.response_types
            .as_ref()
            .is_some_and(|v| v.len() != 1 || v[0] != "code")
        || p.redirect_uris
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != p.redirect_uris.len()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_client_metadata");
    }
    let client = RegisteredClient {
        id: secret(),
        name: p
            .client_name
            .unwrap_or_else(|| "Unverified application".into()),
        redirects: p.redirect_uris,
        application_type,
        issued: Utc::now().timestamp(),
    };
    let Ok(registration) = registered(&client, &s.https_redirects, None) else {
        return error(StatusCode::BAD_REQUEST, "invalid_redirect_uri");
    };
    let mut i = s.inner.lock().unwrap();
    match s.client_capacity_reached(&i) {
        Ok(true) => return error(StatusCode::TOO_MANY_REQUESTS, "registration_capacity"),
        Ok(false) => {}
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    }
    if !i.tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    if let Some(db) = &i.tokens.db {
        let db = db.lock().unwrap();
        if s.tenant_mode {
            match db.save_tenant_client_limited(&client, Utc::now().timestamp()) {
                Ok(true) => {}
                Ok(false) => return registration_retry(),
                Err(_) => {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                }
            }
        } else if db.save_client(&client).is_err() {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    }
    if !s.tenant_mode {
        i.registrar.register_client(registration);
        i.clients.insert(client.id.clone(), client.clone());
    }
    response(
        StatusCode::CREATED,
        json!({"client_id":client.id,"client_id_issued_at":client.issued,"client_name":client.name,"redirect_uris":client.redirects,"application_type":client.application_type,"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":SCOPE}),
    )
}

fn registration_retry() -> Response {
    let mut response = error(
        StatusCode::TOO_MANY_REQUESTS,
        "registration_temporarily_limited",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    response
}
fn invalidate_client(s: &AuthorizationServer, id: &str) -> std::result::Result<(), ()> {
    let mut i = s.inner.lock().unwrap();
    i.pending.retain(|_, p| p.client_id != id);
    i.codes.entries.retain(|_, g| g.client_id != id);
    i.codes.prune_metadata();
    let tokens = &mut i.tokens;
    if tokens.sql_tenant() {
        tokens
            .db
            .as_ref()
            .ok_or(())?
            .lock()
            .map_err(|_| ())?
            .revoke_registered_client_sql(id)
            .map_err(|_| ())?;
        return Ok(());
    }
    let old = tokens.access.len() + tokens.refresh.len();
    tokens.access.retain(|_, v| v.grant.client_id != id);
    tokens.refresh.retain(|_, v| v.grant.client_id != id);
    if old != tokens.access.len() + tokens.refresh.len() {
        tokens.persist()?
    }
    Ok(())
}
async fn ensure_cimd_client(
    s: &AuthorizationServer,
    id: &str,
) -> std::result::Result<(), Response> {
    if !id.starts_with("https://") && !id.starts_with("http://") {
        return Ok(());
    }
    let Some(policy) = s.cimd.as_ref().filter(|p| p.allows(id)) else {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
    };
    let record = match policy.fetch(id).await {
        Ok(v) => v,
        Err(FetchError::Transient) => {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
            ));
        }
        Err(FetchError::Invalid) => {
            if invalidate_client(s, id).is_err() {
                return Err(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                ));
            }
            return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
        }
    };
    let mut i = s.inner.lock().unwrap();
    if let Some(existing) = s.client_locked(&i, id).map_err(|_| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        )
    })? {
        if existing.name == record.name
            && existing.redirects == record.redirects
            && existing.application_type == record.application_type
        {
            return Ok(());
        }
        // A changed security-sensitive document is not silently accepted.
        // Revoke observed old grants and require operator re-onboarding.
        drop(i);
        if invalidate_client(s, id).is_err() {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            ));
        }
        return Err(error(StatusCode::BAD_REQUEST, "invalid_client"));
    }
    if s.client_capacity_reached(&i).map_err(|_| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        )
    })? {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            "registration_capacity",
        ));
    }
    if !i.tokens.healthy {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        ));
    }
    let client = registered(&record, &s.https_redirects, Some(policy))
        .map_err(|_| error(StatusCode::BAD_REQUEST, "invalid_client"))?;
    if let Some(db) = &i.tokens.db {
        let db = db.lock().unwrap();
        if s.tenant_mode {
            match db.save_tenant_client_limited(&record, Utc::now().timestamp()) {
                Ok(true) => {}
                Ok(false) => return Err(registration_retry()),
                Err(_) => {
                    return Err(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    ));
                }
            }
        } else {
            db.save_client(&record).map_err(|_| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                )
            })?;
        }
    }
    if !s.tenant_mode {
        i.registrar.register_client(client);
        i.clients.insert(id.into(), record);
    }
    Ok(())
}
async fn prepare_consent(
    State(s): State<AuthorizationServer>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(query) = query else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(mut p) = parameters(query.as_bytes()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // ChatGPT supplies the optional OIDC ui_locales presentation hint.
    // This relay does not localize consent yet: validate and discard the
    // hint, without changing any security-relevant OAuth parameter.
    let query = if let Some(locales) = p.remove("ui_locales") {
        let nonempty_tags = locales.split(' ').all(|tag| !tag.is_empty());
        let valid = locales
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" -".contains(&b));
        if locales.len() > 256 || !nonempty_tags || !valid {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(p.iter())
            .finish()
    } else {
        query
    };
    let challenge = getp(&p, "code_challenge");
    if !exactly(
        &p,
        &[
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "resource",
            "code_challenge",
            "code_challenge_method",
        ],
    ) || getp(&p, "response_type") != "code"
        || getp(&p, "scope") != SCOPE
        || getp(&p, "resource") != s.resource
        || getp(&p, "state").len() < 16
        || getp(&p, "code_challenge_method") != "S256"
        || challenge.len() != 43
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if let Err(r) = ensure_cimd_client(&s, getp(&p, "client_id")).await {
        return r;
    }
    let (id, client, redirect) = {
        let mut i = s.inner.lock().unwrap();
        let client = match s.client_locked(&i, getp(&p, "client_id")) {
            Ok(v) => v,
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        };
        let Some(client) =
            client.filter(|c| c.redirects.iter().any(|r| r == getp(&p, "redirect_uri")))
        else {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let redirect = getp(&p, "redirect_uri").to_owned();
        i.pending.retain(|_, p| p.deadline > Instant::now());
        if !s.tenant_mode && i.pending.len() >= MAX {
            return error(StatusCode::TOO_MANY_REQUESTS, "capacity");
        }
        let resources = if s.tenant_mode {
            let estimate = crate::resources::METADATA_BYTES.saturating_add(
                (query.len() + client.id.len() + client.name.len() + redirect.len()) as u64 * 2,
            );
            match crate::resources::global_memory_budget().reserve(estimate) {
                Ok(v) => Some(Arc::new(v)),
                Err(_) => {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_temporarily_unavailable",
                    );
                }
            }
        } else {
            None
        };
        let id = secret();
        i.pending.insert(
            digest(&id),
            Pending {
                client_id: client.id.clone(),
                client_name: client.name.clone(),
                redirect: redirect.clone(),
                query,
                deadline: Instant::now() + StdDuration::from_secs(300),
                tenant_consent: None,
                _resources: resources,
            },
        );
        (id, client, redirect)
    };
    let key = FlowKey {
        kind: FlowKind::Consent,
        hash: digest(&id),
    };
    if !s.register_cluster_flow(None, key, None).await {
        s.inner.lock().unwrap().pending.remove(&key.hash);
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_temporarily_unavailable",
        );
    }
    if headers
        .get(header::ACCEPT)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.split(',').any(|x| x.trim().starts_with("text/html")))
    {
        return consent_page(&s, &id, &headers);
    }
    response(
        StatusCode::OK,
        json!({"consent_id":id,"client_id":client.id,"client_name":client.name,"redirect_uri":redirect,"resource":s.resource,"scope":SCOPE,"requires_owner_consent":true,"preview":true}),
    )
}
fn pending_valid(s: &AuthorizationServer, id: &str) -> bool {
    s.inner
        .lock()
        .unwrap()
        .pending
        .get(&digest(id))
        .is_some_and(|p| p.deadline > Instant::now())
}
fn query_params(raw: Option<String>) -> Option<HashMap<String, String>> {
    parameters(raw?.as_bytes())
}
fn redirect_to(location: &str, cookies: &[String]) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        return error(StatusCode::BAD_REQUEST, "invalid_redirect");
    };
    let mut r = secure(StatusCode::SEE_OTHER.into_response());
    r.headers_mut().insert(header::LOCATION, location);
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            r.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    r
}
async fn signin_start(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(oidc) = &s.oidc else {
        return signin_problem(StatusCode::NOT_FOUND, &h, None);
    };
    let Some(p) = query_params(q) else {
        return signin_problem(StatusCode::BAD_REQUEST, &h, None);
    };
    let id = getp(&p, "consent_id");
    if !exactly(&p, &["consent_id"]) || !pending_valid(&s, id) {
        return signin_problem(StatusCode::BAD_REQUEST, &h, None);
    }
    if s.tenant_mode && !s.browser_login_available(&h) {
        return signin_problem(
            StatusCode::FORBIDDEN,
            &h,
            Some(crate::oidc_login::LoginDenial::AccountSwitch),
        );
    }
    match oidc.start(id, &h) {
        Ok((url, cookie, hash)) => {
            let key = FlowKey {
                kind: FlowKind::OidcState,
                hash,
            };
            let parent = FlowKey {
                kind: FlowKind::Consent,
                hash: digest(id),
            };
            if !s.register_cluster_flow(Some(parent), key, None).await {
                oidc.discard_pending_flow(&hash);
                return signin_problem(StatusCode::SERVICE_UNAVAILABLE, &h, None);
            }
            redirect_to(&url, &[cookie])
        }
        Err(_) => signin_problem(StatusCode::SERVICE_UNAVAILABLE, &h, None),
    }
}
async fn signin_dashboard(State(s): State<AuthorizationServer>, h: HeaderMap) -> Response {
    if !s.shared_dashboard {
        return signin_problem(StatusCode::NOT_FOUND, &h, None);
    }
    let Some(oidc) = &s.oidc else {
        return signin_problem(StatusCode::NOT_FOUND, &h, None);
    };
    if (s.tenant_mode && s.browser_auth(&h).is_some())
        || (!s.tenant_mode && oidc.csrf(&h).is_some())
    {
        return redirect_to("/", &[]);
    }
    if s.tenant_mode && !s.browser_login_available(&h) {
        return signin_problem(
            StatusCode::FORBIDDEN,
            &h,
            Some(crate::oidc_login::LoginDenial::AccountSwitch),
        );
    }
    match oidc.start("__dashboard__", &h) {
        Ok((url, cookie, hash)) => {
            let key = FlowKey {
                kind: FlowKind::OidcState,
                hash,
            };
            if !s.register_cluster_flow(None, key, None).await {
                oidc.discard_pending_flow(&hash);
                return signin_problem(StatusCode::SERVICE_UNAVAILABLE, &h, None);
            }
            redirect_to(&url, &[cookie])
        }
        Err(_) => signin_problem(StatusCode::SERVICE_UNAVAILABLE, &h, None),
    }
}
/// Browser-facing OIDC errors are static, localized HTML. Never reflect
/// a provider error description, email, subject, state, code or redirect.
fn signin_problem(
    status: StatusCode,
    headers: &HeaderMap,
    denial: Option<crate::oidc_login::LoginDenial>,
) -> Response {
    use crate::oidc_login::LoginDenial::*;
    let zh = chinese_consent(headers);
    let (heading, body, back, note) = if zh {
        (
            "无法完成登录",
            match denial {
                Some(RegistrationDisabled) => {
                    "暂未开放新账号注册。已绑定的 Google 账户仍可正常登录。"
                }
                Some(VerifiedEmailRequired) => {
                    "首次登录需要已验证的 Google 邮箱。请验证邮箱后再试。"
                }
                Some(EmailClaimed) => {
                    "该邮箱已属于现有账号。请使用原账号登录，再在账号设置中明确绑定 Google，不会自动合并账号。"
                }
                Some(AccountSwitch) => "请先退出当前账号，再使用另一个账号登录。",
                None => "登录已取消、过期或无法验证。请返回登录页重新尝试。",
            },
            "返回登录",
            "如果正在接入 AI 客户端，请从客户端重新发起授权。",
        )
    } else {
        (
            "Could not complete sign-in",
            match denial {
                Some(RegistrationDisabled) => {
                    "New account registration is not available. Previously linked Google accounts can still sign in."
                }
                Some(VerifiedEmailRequired) => {
                    "A verified Google email is required for a new account. Verify your email and try again."
                }
                Some(EmailClaimed) => {
                    "This email belongs to an existing account. Sign in to that account and explicitly link Google in account settings. Accounts are never merged automatically."
                }
                Some(AccountSwitch) => {
                    "Sign out of your current account before switching accounts."
                }
                None => {
                    "Sign-in was cancelled, expired, or could not be verified. Return to sign-in and try again."
                }
            },
            "Back to sign-in",
            "If connecting an AI client, restart authorization from that client.",
        )
    };
    let html = format!(
        r#"<!doctype html><html lang="{}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><title>{heading} · AI Commander</title><link rel="stylesheet" href="/assets/consent.css"></head><body><main><header><span>AI Commander</span></header><h1>{heading}</h1><p>{body}</p><p><a href="/">{back}</a></p><p class="foot">{note}</p></main></body></html>"#,
        if zh { "zh-CN" } else { "en" }
    );
    let mut r = secure((status, axum::response::Html(html)).into_response());
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    r
}
async fn signin_callback(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(oidc) = &s.oidc else {
        return signin_problem(StatusCode::NOT_FOUND, &h, None);
    };
    let Some(p) = query_params(q) else {
        return signin_problem(StatusCode::BAD_REQUEST, &h, None);
    };
    if p.contains_key("error") {
        return signin_problem(StatusCode::UNAUTHORIZED, &h, None);
    }
    match oidc
        .finish(
            &h,
            getp(&p, "state"),
            getp(&p, "code"),
            s.account_registration_enabled(),
        )
        .await
    {
        Ok((id, cookie)) if s.tenant_mode && id == "__account_link__" => {
            redirect_to("/?linked=google", &[cookie])
        }
        Ok((id, cookie)) if s.shared_dashboard && id == "__dashboard__" => {
            redirect_to("/", &[cookie, oidc.clear_flow_cookie()])
        }
        Ok((id, cookie)) if pending_valid(&s, &id) => redirect_to(
            &format!("/authorize/resume?consent_id={id}"),
            &[cookie, oidc.clear_flow_cookie()],
        ),
        Err(e) => signin_problem(
            StatusCode::UNAUTHORIZED,
            &h,
            e.downcast_ref::<crate::oidc_login::LoginDenial>().copied(),
        ),
        _ => signin_problem(StatusCode::UNAUTHORIZED, &h, None),
    }
}
async fn resume_consent(
    State(s): State<AuthorizationServer>,
    RawQuery(q): RawQuery,
    h: HeaderMap,
) -> Response {
    let Some(p) = query_params(q) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let id = getp(&p, "consent_id");
    if !exactly(&p, &["consent_id"]) || !pending_valid(&s, id) {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    }
    consent_page(&s, id, &h)
}
pub(crate) fn optional_browser_csrf(h: &HeaderMap, expected: &str) -> bool {
    let mut values = h.get_all("x-aic-csrf").iter();
    let Some(value) = values.next() else {
        return true;
    };
    values.next().is_none()
        && value
            .to_str()
            .ok()
            .is_some_and(|value| bool::from(digest(value).ct_eq(&digest(expected))))
}

#[test]
fn optional_browser_csrf_requires_one_exact_supplied_header() {
    let mut headers = HeaderMap::new();
    assert!(optional_browser_csrf(&headers, "session-a"));
    headers.insert("x-aic-csrf", "session-a".parse().unwrap());
    assert!(optional_browser_csrf(&headers, "session-a"));
    assert!(!optional_browser_csrf(&headers, "session-b"));
    headers.append("x-aic-csrf", "session-a".parse().unwrap());
    assert!(!optional_browser_csrf(&headers, "session-a"));
}

fn same_origin(s: &AuthorizationServer, h: &HeaderMap) -> bool {
    let mut origins = h.get_all(header::ORIGIN).iter();
    origins.next().and_then(|h| h.to_str().ok()) == Some(s.issuer.as_str())
        && origins.next().is_none()
}
async fn signout(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(oidc) = &s.oidc else {
        return error(StatusCode::NOT_FOUND, "OIDC not configured");
    };
    if !same_origin(&s, &h) {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !exactly(&p, &["csrf", "consent_id"]) {
        return error(StatusCode::FORBIDDEN, "invalid_session");
    }
    let csrf = getp(&p, "csrf");
    let mut cookies = vec![oidc.clear_session_cookie()];
    if s.tenant_mode {
        let Some(auth) = s.browser_auth(&h) else {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        };
        if !bool::from(digest(csrf).ct_eq(&digest(auth.principal.csrf()))) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        let logged_out = if auth.principal.is_local() {
            s.auth_db()
                .and_then(|db| {
                    db.lock()
                        .ok()?
                        .with_accounts(|store| {
                            store.logout(&auth.raw, csrf, Utc::now().timestamp())
                        })
                        .ok()
                })
                .unwrap_or(false)
        } else {
            oidc.logout(&h, csrf)
        };
        if !logged_out {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        cookies.push(crate::account_http::clear_local_cookie());
    } else if !oidc.logout(&h, csrf) {
        return error(StatusCode::FORBIDDEN, "invalid_session");
    }
    let id = getp(&p, "consent_id");
    if !s.tenant_mode && pending_valid(&s, id) {
        redirect_to(&format!("/authorize/resume?consent_id={id}"), &cookies)
    } else {
        let mut r = secure(StatusCode::NO_CONTENT.into_response());
        for cookie in cookies {
            r.headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
        }
        r
    }
}
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .replace('{', "&#123;")
        .replace('}', "&#125;")
}
/// Only fixed display locales, never influenced by credentials or consent identity.
fn chinese_consent(headers: &HeaderMap) -> bool {
    if let Some(country) = headers.get("cf-ipcountry").and_then(|v| v.to_str().ok()) {
        if matches!(country, "CN" | "HK" | "MO" | "TW") {
            return true;
        }
        if country.len() == 2 && country != "XX" && country.bytes().all(|v| v.is_ascii_uppercase())
        {
            return false;
        }
    }
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .split('-')
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("zh"))
        })
}

/// Expand only placeholders in the immutable template, never scan inserted
/// client-provided display text for template instructions or form markup.
fn render_consent_template(values: &[(&str, &str)]) -> String {
    let mut parts = include_str!("../web/consent.html").split("{{");
    let mut html = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (key, rest) = part.split_once("}}").expect("valid consent template");
        html.push_str(
            values
                .iter()
                .find(|(name, _)| *name == key)
                .expect("known consent marker")
                .1,
        );
        html.push_str(rest);
    }
    html
}

#[test]
fn consent_template_never_reinterprets_client_display_markers() {
    let mock = html_escape("{{CONTROLS}}<client&name>");
    let values = [
        ("LANG", "en"),
        ("TITLE", "t"),
        ("ICON", ""),
        ("BADGE", "b"),
        ("HEADING", "h"),
        ("LEAD", "l"),
        ("APPLICATION", "a"),
        ("CLIENT", mock.as_str()),
        ("RESOURCE_LABEL", "r"),
        ("RESOURCE", "r"),
        ("REDIRECT_LABEL", "d"),
        ("REDIRECT", "d"),
        ("PERMISSION_LABEL", "p"),
        ("PERMISSION", "p"),
        ("CONTROLS", "<form></form>"),
        ("EXPIRY", "e"),
    ];
    let html = render_consent_template(&values);
    assert_eq!(html.matches("<form>").count(), 1);
    assert!(html.contains(mock.as_str()));
    assert!(html.contains("&#123;&#123;CONTROLS&#125;&#125;&lt;client&amp;name&gt;"));
    assert!(!html.contains("<client"));
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCEPT_LANGUAGE,
        "zh-CN,zh;q=0.9,en;q=0.8".parse().unwrap(),
    );
    assert!(chinese_consent(&headers));
}

fn consent_page(s: &AuthorizationServer, id: &str, headers: &HeaderMap) -> Response {
    let (client, redirect, tenant_csrf) = {
        let mut i = s.inner.lock().unwrap();
        let auth = if s.tenant_mode {
            s.browser_auth_locked(&i, headers)
        } else {
            None
        };
        let Some(p) = i
            .pending
            .get_mut(&digest(id))
            .filter(|p| p.deadline > Instant::now())
        else {
            return error(StatusCode::BAD_REQUEST, "invalid_consent");
        };
        let tenant_csrf = if let Some(auth) = auth {
            if p.tenant_consent
                .as_ref()
                .is_some_and(|prior| prior != &auth.binding)
            {
                return error(StatusCode::FORBIDDEN, "invalid_consent_session");
            }
            p.tenant_consent = Some(auth.binding);
            Some(auth.principal.csrf().to_owned())
        } else {
            if s.tenant_mode && p.tenant_consent.is_some() {
                return error(StatusCode::FORBIDDEN, "invalid_consent_session");
            }
            None
        };
        (p.client_name.clone(), p.redirect.clone(), tenant_csrf)
    };
    let zh = chinese_consent(headers);
    let tr = |en: &'static str, cn: &'static str| if zh { cn } else { en };
    let duration = tr(
        "Authorization duration (days, 1–90)",
        "授权有效期（1–90 天）",
    );
    let deny = tr("Deny", "拒绝");
    let allow = tr("Authorize", "授权");
    let signout = tr("Sign out", "退出登录");
    let alias_field = if s.tenant_mode {
        format!(
            r#"<label for="client-alias">{}</label><input id="client-alias" name="client_alias" type="text" maxlength="80" autocomplete="off" placeholder="{}">"#,
            tr("Client alias (optional)", "客户端别名（选填）"),
            tr("Leave blank to use the client name", "留空则显示客户端名称")
        )
    } else {
        String::new()
    };
    let controls = if let Some(oidc) = &s.oidc {
        let csrf = if s.tenant_mode {
            tenant_csrf
        } else {
            oidc.csrf(headers)
        };
        if let Some(csrf) = csrf {
            format!(
                r#"<div class="notice">{notice}</div><form method="post" action="/authorize/browser-decision"><input type="hidden" name="consent_id" value="{id}"><input type="hidden" name="csrf" value="{csrf}">{alias_field}<label for="grant-days">{duration}</label><input id="grant-days" name="grant_days" type="number" min="1" max="90" step="1" value="30" required><div class="actions"><button name="decision" value="deny" formnovalidate class="secondary">{deny}</button><button name="decision" value="allow" class="primary">{allow}</button></div></form><form method="post" action="/signin/logout"><input type="hidden" name="consent_id" value="{id}"><input type="hidden" name="csrf" value="{csrf}"><button class="secondary" type="submit">{signout}</button></form>"#,
                id = html_escape(id),
                csrf = html_escape(&csrf),
                notice = tr(
                    "Verified owner account. Review the exact requested permissions.",
                    "所有者身份已验证，请确认请求的权限。"
                )
            )
        } else {
            let label = if oidc.is_mock() {
                tr(
                    "Sign in with test identity provider",
                    "使用测试身份提供方登录",
                )
            } else {
                tr("Sign in with Google", "使用 Google 登录")
            };
            let email_link = if s.tenant_mode {
                format!(
                    r#"<p><a class="secondary sign-in" href="/account/login?consent_id={}">{}</a></p>"#,
                    html_escape(id),
                    tr("Sign in with email", "使用邮箱登录")
                )
            } else {
                String::new()
            };
            format!(
                r#"<div class="notice">{notice}</div><p><a class="primary sign-in" href="/signin/start?consent_id={}">{label}</a></p>{email_link}"#,
                html_escape(id),
                notice = tr(
                    "Sign in to verify the owner account before approving access.",
                    "请先登录，验证所有者身份后再授权。"
                )
            )
        }
    } else {
        format!(
            r#"<div class="notice">{notice}</div><form method="post" action="/authorize/browser-decision"><input type="hidden" name="consent_id" value="{}"><label for="credential">{credential_label}</label><input id="credential" name="credential" type="password" autocomplete="off" required><label for="grant-days">{duration}</label><input id="grant-days" name="grant_days" type="number" min="1" max="90" step="1" value="30" required><div class="actions"><button name="decision" value="deny" formnovalidate class="secondary">{deny}</button><button name="decision" value="allow" class="primary">{allow}</button></div></form>"#,
            html_escape(id),
            notice = tr(
                "This is an isolated local test. Use only the generated test owner credential. Google or email login is not enabled.",
                "当前为隔离的本机测试，仅使用生成的本机测试所有者凭据；不支持 Google 或邮箱登录。"
            ),
            credential_label = tr("Local test owner credential", "本机测试所有者凭据")
        )
    };
    let html = render_consent_template(&[
        ("LANG", tr("en", "zh-CN")),
        ("TITLE", tr("Authorize", "授权")),
        ("ICON", include_str!("../assets/ai-commander.svg")),
        ("BADGE", tr("Authorization", "授权")),
        ("HEADING", tr("Connect AI assistant", "连接 AI 助手")),
        (
            "LEAD",
            tr(
                "Review the requested access before authorizing the application.",
                "授权前，请核对应用请求的访问权限。",
            ),
        ),
        (
            "APPLICATION",
            tr("Application (unverified name)", "应用（名称未验证）"),
        ),
        ("CLIENT", &html_escape(&client)),
        ("RESOURCE_LABEL", tr("Resource", "资源")),
        ("RESOURCE", &html_escape(s.resource.as_str())),
        ("REDIRECT_LABEL", tr("Return to", "返回地址")),
        ("REDIRECT", &html_escape(redirect.as_str())),
        ("PERMISSION_LABEL", tr("Permission", "权限")),
        (
            "PERMISSION",
            tr(
                "Use remote tools on your authorized devices.",
                "使用已授权设备上的远程工具。",
            ),
        ),
        ("CONTROLS", &controls),
        (
            "EXPIRY",
            tr(
                "This one-time request expires in five minutes. Authorization remains subject to device permissions.",
                "此一次性请求将在五分钟后失效。授权仍受设备权限约束。",
            ),
        ),
    ]);
    let destination = Url::parse(&redirect)
        .expect("validated URL")
        .origin()
        .ascii_serialization();
    let csp = format!(
        "default-src 'none'; style-src 'self'; form-action 'self' {destination}; frame-ancestors 'none'; base-uri 'none'"
    );
    let mut r = secure(
        (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            html,
        )
            .into_response(),
    );
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).expect("validated origin"),
    );
    // A no-referrer policy makes browser navigation POSTs send Origin: null.
    // Keep the real same-origin header for the consent and logout forms while
    // withholding the full authorization URL from external destinations.
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    r
}
async fn consent_css() -> Response {
    secure(
        (
            [
                (header::CONTENT_TYPE, "text/css; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            include_str!("../web/consent.css"),
        )
            .into_response(),
    )
}
async fn browser_decide(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    if !same_origin(&s, &h) {
        return error(StatusCode::FORBIDDEN, "invalid_origin");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !matches!(getp(&p, "decision"), "allow" | "deny") {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let allow = getp(&p, "decision") == "allow";
    let tenant = if s.tenant_mode {
        if !exactly(
            &p,
            &[
                "consent_id",
                "csrf",
                "decision",
                "grant_days",
                "client_alias",
            ],
        ) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        let Some(auth) = s.browser_auth(&h) else {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        };
        if !bool::from(digest(getp(&p, "csrf")).ct_eq(&digest(auth.principal.csrf()))) {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        Some((auth.binding, h.clone()))
    } else if let Some(oidc) = &s.oidc {
        if !exactly(&p, &["consent_id", "csrf", "decision", "grant_days"])
            || !oidc.valid_csrf(&h, getp(&p, "csrf"))
        {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        None
    } else {
        if !exactly(&p, &["consent_id", "credential", "decision", "grant_days"]) {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let presented = digest(&format!("Bearer {}", getp(&p, "credential")));
        if !s
            .owner_hash
            .as_ref()
            .is_some_and(|hash| bool::from(presented.ct_eq(hash)))
        {
            return error(StatusCode::UNAUTHORIZED, "owner_required");
        }
        None
    };
    let grant_days = if allow {
        let Some(days) = parse_grant_days(p.get("grant_days").map(String::as_str)) else {
            return error(StatusCode::BAD_REQUEST, "invalid_grant_days");
        };
        Some(days)
    } else {
        None
    };
    decide_inner(
        s,
        Consent {
            consent_id: getp(&p, "consent_id").into(),
            allow,
            grant_days,
            client_alias: p.get("client_alias").cloned(),
        },
        tenant,
    )
    .await
}
#[derive(Deserialize)]
struct Consent {
    consent_id: String,
    allow: bool,
    #[serde(default)]
    grant_days: Option<u32>,
    #[serde(default)]
    client_alias: Option<String>,
}
async fn decide(
    State(s): State<AuthorizationServer>,
    h: HeaderMap,
    Json(p): Json<Consent>,
) -> Response {
    if s.oidc.is_some() || !s.owner_hash.as_ref().is_some_and(|hash| auth(&h, hash)) {
        return error(StatusCode::UNAUTHORIZED, "owner_required");
    }
    decide_inner(s, p, None).await
}
async fn decide_inner(
    s: AuthorizationServer,
    p: Consent,
    tenant: Option<(TenantConsentBinding, HeaderMap)>,
) -> Response {
    let alias = if p.allow && tenant.is_some() {
        match checked_client_alias(p.client_alias.as_deref().unwrap_or("")) {
            Ok(alias) => alias.map(str::to_owned),
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_client_alias"),
        }
    } else {
        None
    };
    let grant_days = match p.grant_days {
        None => DEFAULT_FAMILY_DAYS,
        Some(days) if (MIN_FAMILY_DAYS..=MAX_FAMILY_DAYS).contains(&days) => days,
        Some(_) => return error(StatusCode::BAD_REQUEST, "invalid_grant_days"),
    };
    let pending = {
        let mut i = s.inner.lock().unwrap();
        if s.tenant_mode {
            let Some((expected, headers)) = tenant.as_ref() else {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            };
            if s.browser_auth_locked_for_decision(&i, headers, expected)
                .is_none()
                || !i
                    .pending
                    .get(&digest(&p.consent_id))
                    .is_some_and(|p| p.tenant_consent.as_ref() == Some(expected))
            {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            }
        } else if tenant.is_some() {
            return error(StatusCode::FORBIDDEN, "invalid_session");
        }
        if s.tenant_mode {
            // Keep the scoped consent record until the final locked decision.
            // A same-account client revocation can cancel this record during
            // asynchronous client metadata validation.
            i.pending.get(&digest(&p.consent_id)).cloned()
        } else {
            i.pending.remove(&digest(&p.consent_id))
        }
    };
    let Some(pending) = pending.filter(|p| p.deadline > Instant::now()) else {
        return error(StatusCode::BAD_REQUEST, "invalid_consent");
    };
    if let Err(r) = ensure_cimd_client(&s, &pending.client_id).await {
        return r;
    }
    let Ok(req) = Request::builder()
        .uri(format!("/authorize?{}", pending.query))
        .body(Body::empty())
    else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(request) = OAuthRequest::from_request(req, &()).await else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let parent = FlowKey {
        kind: FlowKind::Consent,
        hash: digest(&p.consent_id),
    };
    let account = tenant.as_ref().map(|(binding, _)| binding.account);
    let (response, created) = {
        let mut i = s.inner.lock().unwrap();
        let owner = if let Some((expected, headers)) = tenant {
            let Some(current) = s.browser_auth_locked_for_decision(&i, &headers, &expected) else {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            };
            if !i.pending.get(&digest(&p.consent_id)).is_some_and(|record| {
                record.tenant_consent.as_ref() == Some(&expected)
                    && record.deadline > Instant::now()
            }) {
                return error(StatusCode::BAD_REQUEST, "invalid_consent");
            }
            i.pending.remove(&digest(&p.consent_id));
            let Some(db) = i.tokens.db.as_ref() else {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            };
            let mut db = match db.lock() {
                Ok(db) => db,
                Err(_) => {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                }
            };
            match db.ensure_oauth_subject(current) {
                Ok(subject) => subject,
                Err(_) => {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                }
            }
        } else {
            if s.tenant_mode {
                return error(StatusCode::FORBIDDEN, "invalid_session");
            }
            s.owner_subject.clone()
        };
        let local_registrar = match s.request_registrar(&i, &pending.client_id) {
            Ok(v) => v,
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        };
        let Inner {
            registrar, codes, ..
        } = &mut *i;
        let registrar = local_registrar.as_ref().unwrap_or(&*registrar);
        codes.next_days = Some(grant_days);
        codes.next_alias = alias;
        codes.next_created = None;
        let solicitor = FnSolicitor(move |_: &mut OAuthRequest, _: Solicitation<'_>| {
            if p.allow {
                OwnerConsent::Authorized(owner.clone())
            } else {
                OwnerConsent::Denied
            }
        });
        let endpoint = Extended::extend_with(
            Generic {
                registrar: &*registrar,
                authorizer: codes,
                issuer: Vacant,
                solicitor,
                scopes: Vacant,
                response: Vacant,
            },
            addons(),
        );
        let outcome =
            AuthorizationFlow::prepare(endpoint).and_then(|mut flow| flow.execute(request));
        i.codes.next_days = None;
        i.codes.next_alias = None;
        let created = i.codes.next_created.take();
        let response = match outcome {
            Ok(r) => {
                let mut response = r.into_response();
                if let Some(location) = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| Url::parse(v).ok())
                {
                    let mut location = location;
                    location.query_pairs_mut().append_pair("iss", &s.issuer);
                    if let Ok(value) = HeaderValue::from_str(location.as_str()) {
                        response.headers_mut().insert(header::LOCATION, value);
                    }
                }
                secure(response)
            }
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_request"),
        };
        (response, created)
    };
    if let Some(hash) = created {
        let key = FlowKey {
            kind: FlowKind::AuthorizationCode,
            hash,
        };
        if !s.register_cluster_flow(Some(parent), key, account).await {
            let mut i = s.inner.lock().unwrap();
            i.codes.entries.remove(&hash);
            i.codes.prune_metadata();
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_temporarily_unavailable",
            );
        }
    }
    response
}
// Compatibility for the observed Google Antigravity public OAuth refresh
// request format. These are exact, explicitly configured DCR callbacks, not
// self-reported client names or generic domain/origin matches.
fn antigravity_callback(s: &AuthorizationServer, redirect: &str) -> bool {
    matches!(
        redirect,
        "https://antigravity.google/oauth-callback"
            | "https://antigravity.google.com/oauth/callback"
    ) && s.https_redirects.iter().any(|allowed| allowed == redirect)
}

fn compatible_public_refresh_client(s: &AuthorizationServer, client: &RegisteredClient) -> bool {
    s.dcr
        && client.application_type == "web"
        && !client.id.is_empty()
        && client.id.len() <= 128
        && urlsafe(&client.id)
        && client.redirects.iter().any(|r| antigravity_callback(s, r))
}

// Public DCR clients have no secret. Some OAuth libraries nevertheless send
// client_id as HTTP Basic with an empty password. Interpret that exact syntax
// only as an identifier, never as confidential client authentication.
fn public_refresh_basic(h: &HeaderMap) -> Option<String> {
    let mut values = h.get_all(header::AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() || raw.len() > 192 {
        return None;
    }
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.is_empty() || encoded.len() > 176 {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    if STANDARD.encode(&decoded) != encoded {
        return None;
    }
    let (id, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    (!id.is_empty() && id.len() <= 128 && urlsafe(id) && password.is_empty()).then(|| id.to_owned())
}

fn compatible_refresh_grant(
    s: &AuthorizationServer,
    client: &RegisteredClient,
    stored: &Stored,
) -> bool {
    let grant = &stored.grant;
    grant.client_id == client.id
        && grant.scope.to_string() == SCOPE
        && grant.until > Utc::now()
        && client
            .redirects
            .iter()
            .any(|r| r == grant.redirect_uri.as_str())
        && antigravity_callback(s, grant.redirect_uri.as_str())
}

async fn token(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(mut p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let is_refresh = getp(&p, "grant_type") == "refresh_token";
    let compatibility = !p.contains_key("resource") || h.contains_key(header::AUTHORIZATION);
    // An explicit empty/mismatched resource is never implicit. Duplicate
    // fields are already rejected by form()/parameters().
    if (p.contains_key("resource") && getp(&p, "resource") != s.resource)
        || (compatibility && !is_refresh)
    {
        return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
    }
    if compatibility {
        if h.contains_key(header::AUTHORIZATION) {
            let Some(id) = public_refresh_basic(&h) else {
                return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
            };
            if p.contains_key("client_id") && getp(&p, "client_id") != id {
                return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
            }
            p.insert("client_id".into(), id);
        }
        // This issuer has exactly one fixed resource. Inference is restricted
        // further below to a live/spent grant bound to an exact allowed callback.
        p.entry("resource".into())
            .or_insert_with(|| s.resource.clone());
    } else if let Err(r) = ensure_cimd_client(&s, getp(&p, "client_id")).await {
        return r;
    }
    let client = match s.client_locked(&s.inner.lock().unwrap(), getp(&p, "client_id")) {
        Ok(v) => v,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    };
    let Some(client) = client else {
        return error(
            StatusCode::BAD_REQUEST,
            if compatibility {
                "invalid_client_or_resource"
            } else {
                "invalid_client"
            },
        );
    };
    if compatibility && !compatible_public_refresh_client(&s, &client) {
        return error(StatusCode::BAD_REQUEST, "invalid_client_or_resource");
    }
    let grant_type = getp(&p, "grant_type");
    if is_refresh {
        if !exactly(
            &p,
            &[
                "grant_type",
                "client_id",
                "resource",
                "refresh_token",
                "scope",
            ],
        ) || getp(&p, "refresh_token").is_empty()
            || (p.contains_key("scope") && getp(&p, "scope") != SCOPE)
        {
            return error(StatusCode::BAD_REQUEST, "invalid_request");
        }
    } else if grant_type != "authorization_code"
        || !exactly(
            &p,
            &[
                "grant_type",
                "client_id",
                "resource",
                "code",
                "redirect_uri",
                "code_verifier",
            ],
        )
        || !client
            .redirects
            .iter()
            .any(|r| r == getp(&p, "redirect_uri"))
        || !pkce_verifier(getp(&p, "code_verifier"))
        || getp(&p, "code").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    // Pass a single normalized public client ID/resource to Oxide Auth only
    // for the compatible refresh shape; the standard flow is byte-for-byte
    // unchanged. Never forward the Basic header as client authentication.
    let body = if compatibility {
        let mut encoded = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in &p {
            encoded.append_pair(name, value);
        }
        Bytes::from(encoded.finish())
    } else {
        body
    };
    let req = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let Ok(request) = OAuthRequest::from_request(req, &()).await else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut i = s.inner.lock().unwrap();
    let local_registrar = match s.request_registrar(&i, &client.id) {
        Ok(v) => v,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    };
    let Inner {
        registrar,
        codes,
        tokens,
        ..
    } = &mut *i;
    let registrar = local_registrar.as_ref().unwrap_or(&*registrar);
    if !tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    let result = if is_refresh {
        if compatibility {
            let hash = digest(getp(&p, "refresh_token"));
            // A live refresh or tracked spent refresh must already be bound to
            // this exact registered client, owner grant, scope and approved
            // callback. A spent match proceeds to existing replay revocation.
            let stored = match tokens.get_stored(&hash, 1) {
                Ok(Some(v)) => Some(v),
                Ok(None) => match tokens.get_stored(&hash, 2) {
                    Ok(v) => v,
                    Err(_) => {
                        return error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "authorization_storage_unavailable",
                        );
                    }
                },
                Err(_) => {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                }
            };
            if stored
                .as_ref()
                .is_none_or(|stored| !compatible_refresh_grant(&s, &client, stored))
            {
                return error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
        }
        match tokens.replay(getp(&p, "refresh_token"), &client.id) {
            Ok(true) => return error(StatusCode::BAD_REQUEST, "invalid_grant"),
            Ok(false) => {}
            Err(()) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        }
        // Public clients are not confidentially authenticated by the library.
        // Enforce the request's client identifier before the library flow,
        // rather than relying on the recovered grant to identify the requester.
        let live = match tokens.get_stored(&digest(getp(&p, "refresh_token")), 1) {
            Ok(v) => v,
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "authorization_storage_unavailable",
                );
            }
        };
        if live.is_none_or(|v| v.grant.client_id != client.id || v.grant.until <= Utc::now()) {
            return error(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        let ep = Generic {
            registrar: &*registrar,
            authorizer: Vacant,
            issuer: &mut *tokens,
            solicitor: Vacant,
            scopes: Vacant,
            response: Vacant,
        };
        match RefreshFlow::prepare(ep).and_then(|mut flow| flow.execute(request)) {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    } else {
        let code_hash = digest(getp(&p, "code"));
        if codes.entries.get(&code_hash).is_none_or(|g| {
            g.client_id != client.id
                || g.redirect_uri.as_str() != getp(&p, "redirect_uri")
                || g.until <= Utc::now()
        }) {
            return error(StatusCode::BAD_REQUEST, "invalid_grant");
        }
        tokens.next_family_alias = codes.aliases.get(&code_hash).cloned();
        tokens.next_family_days = Some(
            codes
                .days
                .get(&code_hash)
                .copied()
                .unwrap_or(DEFAULT_FAMILY_DAYS),
        );
        let ep = Extended::extend_with(
            Generic {
                registrar: &*registrar,
                authorizer: codes,
                issuer: &mut *tokens,
                solicitor: Vacant,
                scopes: Vacant,
                response: Vacant,
            },
            addons(),
        );
        let outcome = AccessTokenFlow::prepare(ep).and_then(|mut flow| flow.execute(request));
        tokens.next_family_days = None;
        tokens.next_family_alias = None;
        match outcome {
            Ok(r) => secure(r.into_response()),
            Err(_) => error(StatusCode::BAD_REQUEST, "invalid_grant"),
        }
    };
    if !tokens.healthy {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        )
    } else {
        result
    }
}
async fn introspect(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    if !auth(&h, &s.introspection_auth_hash) {
        return error(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !exactly(&p, &["token", "token_type_hint"]) {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let i = s.inner.lock().unwrap();
    if !i.tokens.healthy {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    match i.tokens.recover_token(getp(&p, "token")) {
        Ok(Some(g)) => {
            let mut value = json!({"active":true,"iss":s.issuer,"aud":s.resource,"sub":g.owner_id,"client_id":g.client_id,"scope":g.scope.to_string(),"exp":g.until.timestamp(),"token_type":"Bearer"});
            if s.tenant_mode {
                let Some(db) = i.tokens.db.as_ref() else {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                };
                let Ok(db) = db.lock() else {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "authorization_storage_unavailable",
                    );
                };
                match db.resolve_oauth_subject(&g.owner_id) {
                    Ok(Some(account)) => value["account_id"] = json!(account.db()),
                    Ok(None) => return response(StatusCode::OK, json!({"active":false})),
                    Err(_) => {
                        return error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "authorization_storage_unavailable",
                        );
                    }
                }
            }
            response(StatusCode::OK, value)
        }
        _ => response(StatusCode::OK, json!({"active":false})),
    }
}
async fn revoke(State(s): State<AuthorizationServer>, h: HeaderMap, body: Bytes) -> Response {
    let Some(p) = form(&h, &body) else {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if h.contains_key(header::AUTHORIZATION)
        || !exactly(&p, &["client_id", "token", "token_type_hint"])
        || getp(&p, "token").is_empty()
    {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut i = s.inner.lock().unwrap();
    match s.client_locked(&i, getp(&p, "client_id")) {
        Ok(Some(_)) => {}
        Ok(None) => return error(StatusCode::BAD_REQUEST, "invalid_client"),
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization_storage_unavailable",
            );
        }
    }
    if i.tokens
        .revoke(getp(&p, "token"), getp(&p, "client_id"))
        .is_err()
    {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "authorization_storage_unavailable",
        );
    }
    secure(StatusCode::OK.into_response())
}

// Test-only real in-memory issuer state for relay authorization regression
// fixtures. Mint through the actual token store; no environment mutation,
// grant bypass, HTTP listener, or production constructor is exposed.
#[cfg(test)]
pub(crate) fn test_pairing_issuer(client_ids: &[&str]) -> AuthorizationServer {
    let owner_subject = "fixture-owner".to_owned();
    let redirect = "http://127.0.0.1:9999/cb";
    let mut registrar = ClientMap::new();
    let mut clients = HashMap::new();
    let mut tokens = TokenStore::default();
    for &id in client_ids {
        let record = RegisteredClient {
            id: id.into(),
            name: id.into(),
            redirects: vec![redirect.into()],
            application_type: "native".into(),
            issued: Utc::now().timestamp(),
        };
        registrar.register_client(registered(&record, &[], None).unwrap());
        assert!(clients.insert(record.id.clone(), record).is_none());
        tokens
            .issue(Grant {
                owner_id: owner_subject.clone(),
                client_id: id.into(),
                scope: SCOPE.parse().unwrap(),
                redirect_uri: redirect.parse().unwrap(),
                until: Utc::now() + Duration::minutes(5),
                extensions: Default::default(),
            })
            .unwrap();
    }
    let issuer = AuthorizationServer {
        inner: Arc::new(Mutex::new(Inner {
            codes: Default::default(),
            tokens,
            pending: Default::default(),
            registrar,
            clients,
        })),
        issuer: "http://127.0.0.1:9999".into(),
        resource: "http://127.0.0.1:9999/mcp".into(),
        dcr: false,
        https_redirects: vec![],
        cimd: None,
        owner_subject,
        owner_hash: None,
        introspection_auth_hash: digest(&secret()),
        oidc: None,
        shared_dashboard: false,
        tenant_mode: false,
        account_http: None,
        cluster: None,
    };
    let eligible = issuer.pairing_clients_fixture().unwrap();
    assert_eq!(eligible.len(), client_ids.len());
    for id in client_ids {
        assert!(eligible.iter().any(|c| c.client_id == *id));
    }
    issuer
}

#[cfg(test)]
mod tests {
    use super::*;
    fn grant() -> Grant {
        Grant {
            owner_id: "fixture".into(),
            client_id: "fixture-client".into(),
            scope: SCOPE.parse().unwrap(),
            redirect_uri: "http://127.0.0.1:9999/cb".parse().unwrap(),
            until: Utc::now() + Duration::minutes(5),
            extensions: Default::default(),
        }
    }
    #[test]
    fn gemini_dynamic_redirects_remain_exact_and_platform_scoped() {
        for host in [
            "oauth-redirect.googleusercontent.com",
            "oauth-redirect-sandbox.googleusercontent.com",
            "oauth-redirect-test.googleusercontent.com",
        ] {
            for path in ["r", "a"] {
                let raw = format!("https://{host}/{path}/synthetic-user_bound-123");
                assert!(valid_redirect(&raw, "web", &[]));
                assert!(!valid_redirect(&raw, "native", &[]));
            }
        }
        for raw in [
            "https://oauth-redirect.googleusercontent.com.evil.invalid/r/test",
            "https://evil.invalid/r/test",
            "http://oauth-redirect.googleusercontent.com/r/test",
            "https://oauth-redirect.googleusercontent.com:8443/r/test",
            "https://oauth-redirect.googleusercontent.com/r/",
            "https://oauth-redirect.googleusercontent.com/r/x/y",
            "https://oauth-redirect.googleusercontent.com/r/x%2Fy",
            "https://oauth-redirect.googleusercontent.com/r/x?next=test",
            "https://oauth-redirect.googleusercontent.com/r/x#fragment",
            "https://oauth-redirect.googleusercontent.com/z/test",
        ] {
            assert!(!valid_redirect(raw, "web", &[]), "{raw}");
        }
    }
    #[test]
    fn public_basic_is_only_one_exact_empty_password_identifier() {
        let mut h = HeaderMap::new();
        assert!(public_refresh_basic(&h).is_none());
        let value = format!("Basic {}", STANDARD.encode("public-client:"));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert_eq!(public_refresh_basic(&h).as_deref(), Some("public-client"));
        h.append(
            header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap(),
        );
        assert!(public_refresh_basic(&h).is_none());
        for raw in [
            "public-client:password",
            "public-client",
            ":",
            "http://foreign.invalid/id:",
            "client space:",
            "a::",
        ] {
            let v = format!("Basic {}", STANDARD.encode(raw));
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(&v).unwrap());
            assert!(public_refresh_basic(&h).is_none(), "{raw}");
        }
        for raw in [
            "Bearer abc",
            "Basic !!!!",
            "Basic  YTo=",
            "Basic YTo",
            "Basic YTo==",
        ] {
            h.insert(header::AUTHORIZATION, HeaderValue::from_static(raw));
            assert!(public_refresh_basic(&h).is_none(), "{raw}");
        }
    }
    #[test]
    fn expired_code_cannot_be_redeemed() {
        let mut codes = CodeStore::default();
        let code = codes.authorize(grant()).unwrap();
        codes.entries.get_mut(&digest(&code)).unwrap().until = Utc::now() - Duration::seconds(1);
        assert!(codes.extract(&code).unwrap().is_none());
        assert!(codes.extract(&code).unwrap().is_none());
    }
    #[test]
    fn expired_access_and_absolute_refresh_deadline() {
        let mut tokens = TokenStore::default();
        let pair = tokens.issue(grant()).unwrap();
        let refresh = pair.refresh.unwrap();
        tokens
            .access
            .get_mut(&digest(&pair.token))
            .unwrap()
            .grant
            .until = Utc::now() - Duration::seconds(1);
        assert!(tokens.recover_token(&pair.token).unwrap().is_none());
        assert!(tokens.recover_refresh(&refresh).unwrap().is_some());
        tokens
            .refresh
            .get_mut(&digest(&refresh))
            .unwrap()
            .grant
            .until = Utc::now() - Duration::seconds(1);
        assert!(tokens.recover_refresh(&refresh).unwrap().is_none());
        assert!(tokens.refresh(&refresh, grant()).is_err());
    }
    #[test]
    fn extension_preserves_access_expiry_and_spent_replay_defense() {
        let mut tokens = TokenStore::default();
        let first = tokens.issue(grant()).unwrap();
        let first_refresh = first.refresh.unwrap();
        let second = tokens.refresh(&first_refresh, grant()).unwrap();
        let live = second.refresh.unwrap();
        let hash = digest(&live);
        let prior = tokens.refresh.get(&hash).unwrap().grant.until.timestamp();
        let access_expiry = tokens.recover_token(&second.token).unwrap().unwrap().until;
        let unrelated = tokens.issue(grant()).unwrap().refresh.unwrap();
        let other_expiry = tokens.recover_refresh(&unrelated).unwrap().unwrap().until;
        assert_eq!(tokens.extend_refresh_family(hash, prior, 8).unwrap(), None);
        let new = tokens
            .extend_refresh_family(hash, prior, 7)
            .unwrap()
            .unwrap();
        assert_eq!(new, prior + 7 * 86400);
        assert_eq!(
            tokens
                .spent
                .get(&digest(&first_refresh))
                .unwrap()
                .grant
                .until
                .timestamp(),
            new
        );
        assert_eq!(
            tokens.recover_token(&second.token).unwrap().unwrap().until,
            access_expiry
        );
        assert_eq!(
            tokens.recover_refresh(&unrelated).unwrap().unwrap().until,
            other_expiry
        );
        assert_eq!(tokens.extend_refresh_family(hash, prior, 7).unwrap(), None);
        assert!(tokens.replay(&first_refresh, "fixture-client").unwrap());
        assert!(tokens.recover_refresh(&live).unwrap().is_none());
        assert_eq!(tokens.extend_refresh_family(hash, new, 30).unwrap(), None);
        let other = digest(&unrelated);
        tokens.refresh.get_mut(&other).unwrap().grant.until = Utc::now() - Duration::seconds(1);
        let expired = tokens.refresh.get(&other).unwrap().grant.until.timestamp();
        assert_eq!(
            tokens.extend_refresh_family(other, expired, 7).unwrap(),
            None
        );
    }
    #[test]
    fn custom_grant_days_bounded_and_applied() {
        assert_eq!(parse_grant_days(None), Some(30));
        assert_eq!(parse_grant_days(Some("1")), Some(1));
        assert_eq!(parse_grant_days(Some("30")), Some(30));
        assert_eq!(parse_grant_days(Some("90")), Some(90));
        assert_eq!(parse_grant_days(Some(" 45 ")), Some(45));
        assert_eq!(parse_grant_days(Some("")), None);
        assert_eq!(parse_grant_days(Some("0")), None);
        assert_eq!(parse_grant_days(Some("91")), None);
        assert_eq!(parse_grant_days(Some("-5")), None);
        assert_eq!(parse_grant_days(Some("abc")), None);

        let mut tokens = TokenStore::default();
        let before = Utc::now();
        let default_pair = tokens.issue(grant()).unwrap();
        let default_until = tokens
            .recover_refresh(default_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(default_until >= before + Duration::days(29));
        assert!(default_until <= Utc::now() + Duration::days(31));

        tokens.next_family_days = Some(90);
        let max_pair = tokens.issue(grant()).unwrap();
        let max_until = tokens
            .recover_refresh(max_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(max_until >= before + Duration::days(89));
        assert!(max_until <= Utc::now() + Duration::days(91));

        tokens.next_family_days = Some(1);
        let min_pair = tokens.issue(grant()).unwrap();
        let min_until = tokens
            .recover_refresh(min_pair.refresh.as_deref().unwrap())
            .unwrap()
            .unwrap()
            .until;
        assert!(min_until >= before + Duration::hours(23));
        assert!(min_until <= Utc::now() + Duration::hours(25));
    }
}
