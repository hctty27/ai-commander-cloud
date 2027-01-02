//! Named HTTPS combined-server candidate. The default and fixture listen
//! only on literal loopback. Production may explicitly select a private
//! IPv4 proxy listener with TLS, automatically discovering an assigned address;
//! it cannot use test credentials or
//! mock OIDC.
use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
use url::{Host, Url};

pub struct NamedServer {
    pub(crate) origin: String,
    pub(crate) host: String,
    pub(crate) addr: SocketAddr,
    pub(crate) fixture: bool,
    private_proxy: bool,
    pub(crate) dcr: bool,
    pub(crate) https_redirects: Vec<String>,
    pub(crate) cimd: Option<crate::cimd::CimdPolicy>,
    db: PathBuf,
    auth_db: PathBuf,
    binding: [u8; 32],
    tenant_mode: bool,
    postgres: Option<crate::storage::PostgresConfig>,
    cluster: Option<crate::storage::cluster_runtime::BrokerConfig>,
    cluster_control: Option<PathBuf>,
    cluster_peer_ca: Option<PathBuf>,
    service_role: crate::connection_plane::ServiceRole,
}

fn required(key: &str) -> Result<String> {
    let v = std::env::var(key).with_context(|| format!("missing {key}"))?;
    ensure!(!v.is_empty() && v.len() <= 4096, "invalid {key}");
    Ok(v)
}
fn absent(keys: &[&str]) -> Result<()> {
    for key in keys {
        ensure!(
            std::env::var_os(key).is_none(),
            "{key} not allowed for named HTTPS server"
        );
    }
    Ok(())
}
fn private_path(raw: &str) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let p = Path::new(raw);
    ensure!(
        p.is_absolute() && p.file_name().is_some(),
        "named HTTPS database requires an absolute file path"
    );
    let parent = p.parent().context("missing database parent")?;
    let m = std::fs::symlink_metadata(parent)?;
    ensure!(
        parent.canonicalize()? == parent
            && m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.permissions().mode() & 0o077 == 0,
        "named HTTPS databases require a canonical private directory"
    );
    if let Ok(m) = std::fs::symlink_metadata(p) {
        ensure!(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.permissions().mode() & 0o077 == 0
                && m.nlink() == 1,
            "named HTTPS database must be a private regular file"
        );
    }
    Ok(p.to_owned())
}

// The network address is supplied by the local operator, never by MCP
// arguments. Ipv4Addr::is_private is exactly the RFC1918 address ranges.
pub(crate) fn private_proxy_listener(addr: SocketAddr) -> bool {
    addr.port() != 0 && matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private())
}

// 0.0.0.0 is an automatic-selection request in the explicit private-proxy
// mode, never a wildcard socket bind. Select just one assigned RFC1918 IPv4.
// Ambiguous deployments can continue supplying the exact private address.
fn auto_private_proxy(addr: SocketAddr) -> bool {
    addr.port() != 0 && addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

fn select_private_proxy_addr(
    port: u16,
    addresses: impl IntoIterator<Item = Ipv4Addr>,
) -> Result<SocketAddr> {
    ensure!(port != 0, "private proxy requires a nonzero port");
    let mut private: Vec<_> = addresses.into_iter().filter(Ipv4Addr::is_private).collect();
    private.sort_unstable();
    private.dedup();
    ensure!(
        private.len() == 1,
        "automatic private proxy requires exactly one active RFC1918 IPv4 address; found {} (specify a private listener address if multiple interfaces are configured)",
        private.len()
    );
    Ok(SocketAddr::from((private[0], port)))
}

fn active_ipv4_addresses() -> Result<Vec<Ipv4Addr>> {
    // getifaddrs owns a linked list of local kernel-supplied interfaces.
    // The guard frees the original head even if a traversal returns early.
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }
    let mut head = std::ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("enumerate local interfaces");
    }
    let interfaces = Interfaces(head);
    let mut current = interfaces.0;
    let mut addresses = Vec::new();
    while !current.is_null() {
        // getifaddrs guarantees the address points to a sockaddr of sa_family.
        let entry = unsafe { &*current };
        if (entry.ifa_flags & libc::IFF_UP as libc::c_uint) != 0
            && (entry.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint) == 0
            && !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family as libc::c_int } == libc::AF_INET
        {
            let socket = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
            addresses.push(Ipv4Addr::from(socket.sin_addr.s_addr.to_ne_bytes()));
        }
        current = entry.ifa_next;
    }
    Ok(addresses)
}

fn validate_listener(
    fixture: bool,
    addr: SocketAddr,
    loopback_proxy: bool,
    private_proxy: bool,
) -> Result<()> {
    ensure!(
        !(loopback_proxy && private_proxy),
        "named loopback and private proxy settings are mutually exclusive"
    );
    if private_proxy {
        ensure!(!fixture, "named private proxy is production-candidate only");
        ensure!(
            private_proxy_listener(addr) || auto_private_proxy(addr),
            "named private proxy requires a nonzero RFC1918 IPv4 listener or automatic 0.0.0.0 selection"
        );
    } else {
        ensure!(
            addr.ip().is_loopback() && addr.port() != 0,
            "named HTTPS candidate requires a fixed literal loopback listener"
        );
    }
    Ok(())
}

fn validate_production_cluster(
    mode: &str,
    fixture: bool,
    tenant: bool,
    postgres: bool,
    private_proxy: bool,
    addr: SocketAddr,
) -> Result<()> {
    ensure!(
        mode == "1"
            && !fixture
            && tenant
            && postgres
            && private_proxy
            && private_proxy_listener(addr),
        "production cluster requires named HTTPS tenant, PostgreSQL and private proxy listener"
    );
    Ok(())
}

impl NamedServer {
    pub fn from_env(mode: &str, addr: SocketAddr, db: &str) -> Result<Self> {
        crate::connection_plane::ServiceRole::check_compiled_role()?;
        let fixture = match mode {
            "fixture" => true,
            "production-candidate" => false,
            _ => anyhow::bail!("invalid AIC_NAMED_HTTPS_MODE"),
        };
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "named HTTPS server requires a dedicated non-root account"
        );
        // No fall-through to the older test-owner-token server.
        absent(&[
            "AIC_TEST_OWNER_TOKEN",
            "AIC_AUTH_TEST_OWNER_TOKEN",
            "AIC_COMBINED_LOCAL_PREVIEW",
            "AIC_AUTH_SERVER_LOCAL_PREVIEW",
            "AIC_OAUTH_MOCK_LOOPBACK",
            "AIC_AUTH_CIMD_MOCK_URLS",
            "AIC_AUTH_CIMD_URLS",
            "AIC_AUTH_DCR_LOCAL_PREVIEW",
            "AIC_AUTH_DCR_HTTPS_REDIRECTS",
        ])?;
        // Reject fixture controls before loading TLS, database or OIDC
        // credentials. Even false/empty values are not production config.
        if !fixture {
            absent(&[
                "AIC_TEST_SHARED_SPACE",
                "AIC_TEST_DEVICE_MEMORY",
                "AIC_TEST_SHARED_CLUSTER",
                "AIC_TEST_SHARED_CLUSTER_TRACE",
                "AIC_TEST_FORWARD_FAULT_DIR",
                "AIC_TEST_SHARED_HTTP",
                "AIC_TEST_ROOT_SHARED",
                "AIC_TEST_SHARED_OLD_AGENT",
                "AIC_TEST_CLUSTER_SHARED_ONLY",
                "AIC_TEST_CLUSTER_MODE",
                "AIC_TEST_CLUSTER_CONTROL_SOCKET",
                "AIC_TEST_NATS_ENDPOINT",
                "AIC_TEST_NATS_USER",
                "AIC_TEST_NATS_PASSWORD",
                "AIC_TEST_NATS_CA",
            ])?;
        }
        let loopback_proxy = match std::env::var("AIC_NAMED_LOOPBACK_PROXY") {
            Ok(v) => {
                ensure!(v == "1", "invalid named loopback proxy setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let private_proxy = match std::env::var("AIC_NAMED_PRIVATE_PROXY") {
            Ok(v) => {
                ensure!(v == "1", "invalid named private proxy setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        // Only the isolated debug integration harness may bind the fixed
        // routed fixture address. A release build cannot enable this path,
        // and existing production/private-proxy validation is untouched.
        let routed_fixture = cfg!(debug_assertions)
            && fixture
            && std::env::var("AIC_TEST_PUBLIC_DIRECT_ROUTED").as_deref() == Ok("1")
            && addr.ip() == std::net::Ipv4Addr::new(10, 251, 0, 1)
            && addr.port() != 0
            && !loopback_proxy
            && !private_proxy
            && crate::tls::explicit_ca()
            && std::env::var("AIC_OIDC_MOCK_LOOPBACK").as_deref() == Ok("1");
        if !routed_fixture {
            validate_listener(fixture, addr, loopback_proxy, private_proxy)?;
        }
        let addr = if private_proxy && auto_private_proxy(addr) {
            select_private_proxy_addr(addr.port(), active_ipv4_addresses()?)?
        } else {
            addr
        };
        ensure!(
            crate::tls::configured()?,
            "named HTTPS server requires TLS certificate and private key"
        );
        let proxy = loopback_proxy || private_proxy || routed_fixture;
        let origin = required("AIC_AUTH_ISSUER")?;
        let u = Url::parse(&origin)?;
        let Some(Host::Domain(host)) = u.host() else {
            anyhow::bail!("named HTTPS server requires a DNS hostname");
        };
        ensure!(
            u.scheme() == "https"
                && u.path() == "/"
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.as_str().strip_suffix('/') == Some(origin.as_str())
                && host.len() <= 253
                && host.split('.').all(|l| !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
                && (proxy || u.port_or_known_default() == Some(addr.port())),
            "named HTTPS requires exact canonical origin and matching listener port"
        );
        let provider = required("AIC_OIDC_ISSUER")?;
        if fixture {
            ensure!(
                host == "localhost"
                    && std::env::var("AIC_OIDC_MOCK_LOOPBACK").as_deref() == Ok("1")
                    && crate::tls::explicit_ca(),
                "fixture requires localhost, explicit CA and isolated mock OIDC"
            );
        } else {
            absent(&["AIC_OIDC_MOCK_LOOPBACK", "AIC_TLS_CA"])?;
            ensure!(
                host.contains('.')
                    && !host.ends_with(".localhost")
                    && !host.ends_with(".local")
                    && provider == "https://accounts.google.com",
                "production candidate requires named HTTPS and Google OIDC"
            );
        }
        let dcr = match std::env::var("AIC_NAMED_DCR") {
            Ok(v) => {
                ensure!(v == "1", "invalid named DCR setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let https_redirects = match std::env::var("AIC_NAMED_DCR_HTTPS_REDIRECTS") {
            Ok(v) => {
                ensure!(dcr, "named HTTPS callbacks require explicit named DCR");
                serde_json::from_str::<Vec<String>>(&v)?
            }
            Err(std::env::VarError::NotPresent) => vec![],
            Err(e) => return Err(e.into()),
        };
        ensure!(https_redirects.len() <= 32 && https_redirects.iter().all(|r| {
            Url::parse(r).is_ok_and(|u| u.scheme()=="https" && matches!(u.host(),Some(Host::Domain(h)) if h.contains('.') && !h.ends_with('.') && !h.ends_with(".localhost") && !h.ends_with(".local"))
                && u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none()
                && u.as_str()==r && u.path()!="/")
        }), "invalid named DCR HTTPS allowlist");
        let resource = format!("{origin}/mcp");
        let cimd = crate::cimd::CimdPolicy::from_named_env(&origin, &resource, fixture, addr.ip())?;
        ensure!(
            required("AIC_AUTH_RESOURCE")? == resource
                && required("AIC_OAUTH_RESOURCE")? == resource
                && required("AIC_OAUTH_ISSUER")? == origin
                && required("AIC_OAUTH_INTROSPECTION_URL")? == format!("{origin}/introspect"),
            "named HTTPS requires exact same-origin issuer, resource and introspection"
        );
        let owner = required("AIC_AUTH_OWNER_SUBJECT")?;
        let oidc_owner = required("AIC_OIDC_OWNER_SUBJECT")?;
        ensure!(
            required("AIC_OAUTH_OWNER_SUBJECT")? == owner && owner == oidc_owner,
            "named HTTPS requires exact same verified owner subject"
        );
        let id = required("AIC_AUTH_INTROSPECTION_ID")?;
        let secret = required("AIC_AUTH_INTROSPECTION_SECRET")?;
        ensure!(
            required("AIC_OAUTH_CLIENT_ID")? == id
                && required("AIC_OAUTH_CLIENT_SECRET")? == secret,
            "named HTTPS requires matching internal introspection credentials"
        );
        let oidc_client = required("AIC_OIDC_CLIENT_ID")?;
        let oidc_secret = required("AIC_OIDC_CLIENT_SECRET")?;
        ensure!(
            oidc_secret != secret,
            "OIDC and introspection secrets must differ"
        );
        let tenant_mode = match std::env::var("AIC_TENANT_MODE") {
            Ok(v) => {
                ensure!(v == "1", "invalid tenant mode");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let postgres = match std::env::var("AIC_DATABASE_BACKEND").as_deref() {
            Ok("sqlite") | Err(std::env::VarError::NotPresent) => {
                absent(&[
                    "AIC_POSTGRES_URL",
                    "AIC_POSTGRES_TLS",
                    "AIC_POSTGRES_CA_FILE",
                ])?;
                None
            }
            Ok("postgres") => {
                ensure!(tenant_mode, "PostgreSQL requires tenant mode");
                Some(crate::storage::PostgresConfig::from_env()?)
            }
            _ => anyhow::bail!("AIC_DATABASE_BACKEND must be sqlite or postgres"),
        };
        // Single-instance mode remains the default. Production clustering is
        // explicit and operator-configured; synthetic fixture credentials
        // cannot opt a production server into cluster mode.
        let production_cluster_keys = [
            "AIC_CLUSTER_NATS_ENDPOINT",
            "AIC_CLUSTER_NATS_USER",
            "AIC_CLUSTER_NATS_PASSWORD",
            "AIC_CLUSTER_NATS_CA",
            "AIC_CLUSTER_PEER_CA",
            "AIC_CLUSTER_CONTROL_SOCKET",
        ];
        let (cluster, cluster_control, cluster_peer_ca) = match std::env::var("AIC_CLUSTER_MODE") {
            Ok(mode) => {
                validate_production_cluster(
                    &mode,
                    fixture,
                    tenant_mode,
                    postgres.is_some(),
                    private_proxy,
                    addr,
                )?;
                let broker = crate::storage::cluster_runtime::BrokerConfig {
                    endpoint: required("AIC_CLUSTER_NATS_ENDPOINT")?,
                    user: required("AIC_CLUSTER_NATS_USER")?,
                    password: required("AIC_CLUSTER_NATS_PASSWORD")?,
                    ca: required("AIC_CLUSTER_NATS_CA")?.into(),
                };
                (
                    Some(broker),
                    Some(required("AIC_CLUSTER_CONTROL_SOCKET")?.into()),
                    Some(required("AIC_CLUSTER_PEER_CA")?.into()),
                )
            }
            Err(std::env::VarError::NotPresent) => {
                absent(&production_cluster_keys)?;
                let test_cluster = match std::env::var("AIC_TEST_CLUSTER_MODE") {
                    Ok(mode) => {
                        ensure!(
                            fixture
                                && tenant_mode
                                && postgres.is_some()
                                && loopback_proxy
                                && mode == "1",
                            "cluster fixture requires isolated HTTPS tenant and PostgreSQL"
                        );
                        Some(crate::storage::cluster_runtime::BrokerConfig {
                            endpoint: required("AIC_TEST_NATS_ENDPOINT")?,
                            user: required("AIC_TEST_NATS_USER")?,
                            password: required("AIC_TEST_NATS_PASSWORD")?,
                            ca: required("AIC_TEST_NATS_CA")?.into(),
                        })
                    }
                    Err(std::env::VarError::NotPresent) => None,
                    Err(error) => return Err(error.into()),
                };
                let control =
                    std::env::var_os("AIC_TEST_CLUSTER_CONTROL_SOCKET").map(PathBuf::from);
                ensure!(
                    control.is_none() || test_cluster.is_some(),
                    "cluster control fixture requires cluster mode"
                );
                let ca = if test_cluster.is_some() {
                    Some(required("AIC_TLS_CA")?.into())
                } else {
                    None
                };
                (test_cluster, control, ca)
            }
            Err(error) => return Err(error.into()),
        };
        let (db, auth_db) = if postgres.is_none() {
            let db = private_path(db)?;
            let auth_db = private_path(&required("AIC_AUTH_DB")?)?;
            ensure!(db != auth_db, "relay and OAuth databases must be separate");
            (db, auth_db)
        } else {
            // PostgreSQL does not open or create SQLite files.
            (PathBuf::new(), PathBuf::new())
        };
        if !tenant_mode {
            absent(&["AIC_ACCOUNT_REGISTRATION", "AIC_ACCOUNT_TEST_MAIL_DIR"])?;
        }
        let service_role = crate::connection_plane::ServiceRole::from_env(cluster.is_some())?;
        let binding = crate::wire::digest(&serde_json::to_string(&[
            mode,
            &origin,
            &provider,
            &owner,
            &oidc_client,
        ])?);
        let host = host.to_owned();
        Ok(Self {
            origin,
            host,
            addr,
            fixture,
            private_proxy: private_proxy || routed_fixture,
            dcr,
            https_redirects,
            cimd,
            db,
            auth_db,
            binding,
            tenant_mode,
            postgres,
            cluster,
            cluster_control,
            cluster_peer_ca,
            service_role,
        })
    }

    pub async fn run(mut self) -> Result<()> {
        let cluster_config = self.cluster.take();
        let cluster_startup = if cluster_config.is_some() {
            Some(crate::storage::ClusterStartup::open(
                self.postgres
                    .as_ref()
                    .context("cluster PostgreSQL required")?,
            )?)
        } else {
            None
        };
        let postgres = cluster_startup
            .as_ref()
            .map(|guard| guard.config())
            .or(self.postgres.as_ref());
        // Tenant startup acquires both private DB locks and proves the
        // matching migration markers before opening any HTTP listener. The
        // explicitly un-migrated legacy named mode remains separate.
        let (issuer, oauth, relay) = if self.tenant_mode {
            use crate::tenant_migration::LegacyConfig;
            // Validate optional mail configuration before migration; no
            // provider request is made during construction.
            let account_http = crate::account_http::AccountHttp::from_named(&self)?;
            let provider = required("AIC_OIDC_ISSUER")?;
            let oidc_subject = required("AIC_OIDC_OWNER_SUBJECT")?;
            let oauth_subject = required("AIC_AUTH_OWNER_SUBJECT")?;
            let oidc_client = required("AIC_OIDC_CLIENT_ID")?;
            let oidc_secret = required("AIC_OIDC_CLIENT_SECRET")?;
            let static_client = required("AIC_AUTH_CLIENT_ID")?;
            let static_redirect = required("AIC_AUTH_REDIRECT")?;
            let resource = required("AIC_AUTH_RESOURCE")?;
            // Reconstruct exactly the previous released binding, not a new
            // inferred user identity. Migration SQL verifies it before any
            // ownership assignment and preserves old session/token bytes.
            let auth_identity = crate::wire::digest(&serde_json::to_string(&[
                self.origin.as_str(),
                resource.as_str(),
                static_client.as_str(),
                static_redirect.as_str(),
                oauth_subject.as_str(),
                provider.as_str(),
                oidc_client.as_str(),
                oidc_subject.as_str(),
                if self.fixture {
                    "named-fixture"
                } else {
                    "named-production-candidate"
                },
            ])?);
            let session_binding = crate::wire::digest(&serde_json::to_string(&[
                self.origin.as_str(),
                provider.as_str(),
                oidc_client.as_str(),
                oidc_subject.as_str(),
                oidc_secret.as_str(),
                if self.fixture { "mock" } else { "google" },
            ])?);
            let legacy = LegacyConfig {
                auth_identity: &auth_identity,
                relay_identity: &self.binding,
                session_binding: &session_binding,
                oidc_issuer: &provider,
                oidc_subject: &oidc_subject,
                oauth_subject: &oauth_subject,
                static_client: &static_client,
                static_redirect: &static_redirect,
            };
            let (mut auth, prepared) = crate::oauth_db::AuthDb::open_tenant_prepare_backend(
                &self.auth_db,
                &legacy,
                chrono::Utc::now().timestamp(),
                postgres,
            )?;
            let (mut relay_db, marker) =
                crate::db::Db::open_tenant_prepare_backend(&self.db, &prepared, &legacy, postgres)?;
            let ready = auth.finish_tenant(&relay_db, &prepared, &marker, &legacy)?;
            relay_db.set_tenant_ready(&ready)?;
            let issuer =
                crate::oauth_issuer::AuthorizationServer::from_named_tenant_db(&self, auth)?
                    .configure_oidc()
                    .await?
                    .configure_accounts(account_http)?;
            let oauth = crate::oauth_resource::OAuthResource::from_named_env(&self)?
                .context("named HTTPS requires configured protected resource")?
                .with_tenant_db(issuer.auth_db().context("tenant issuer DB unavailable")?)?;
            let relay = if let Some(broker) = cluster_config {
                let runtime = crate::storage::cluster_runtime::Runtime::prepare(
                    postgres.context("cluster PostgreSQL required")?.clone(),
                    broker,
                )
                .await?;
                // Restrict the inter-node TLS trust store to the
                // operator-selected CA and canonical public issuer hostname.
                let peer_ca = self
                    .cluster_peer_ca
                    .as_deref()
                    .context("cluster peer TLS CA unavailable")?;
                runtime
                    .configure_peer_data(self.addr, &self.origin, peer_ca, self.fixture)
                    .await?;
                runtime.verify_existing_ready_peers().await?;
                crate::relay::Relay::persistent_cluster_tenant(relay_db)?
                    .with_cluster(std::sync::Arc::new(runtime))?
            } else {
                crate::relay::Relay::persistent_tenant(relay_db)?
            };
            (issuer, oauth, relay)
        } else {
            let issuer = crate::oauth_issuer::AuthorizationServer::from_named_env(&self)?
                .configure_oidc()
                .await?;
            let oauth = crate::oauth_resource::OAuthResource::from_named_env(&self)?
                .context("named HTTPS requires configured protected resource")?;
            let relay = crate::relay::Relay::persistent_named(&self.db, &self.binding)?;
            (issuer, oauth, relay)
        };
        let (router, mut forwarders, control_relay) = issuer
            .combined_named_router(
                relay.with_service_role(self.service_role),
                oauth,
                self.fixture,
            )
            .await?;
        let router = router.layer(axum::middleware::from_fn(crate::abuse::guard_ingress));
        let ingress = self
            .cluster_control
            .as_ref()
            .map(|_| crate::ingress::IngressDrain::new());
        if let Some(path) = &self.cluster_control {
            let runtime = control_relay
                .cluster_runtime()
                .context("cluster control runtime unavailable")?;
            match crate::cluster_operator::start(
                path,
                control_relay,
                runtime,
                ingress.clone().expect("cluster control ingress"),
                self.service_role,
            ) {
                Ok(task) => forwarders.push(task),
                Err(error) => {
                    for task in forwarders {
                        task.abort();
                    }
                    return Err(error);
                }
            }
        }
        drop(cluster_startup);
        // Keep the original authenticated router for NATS owner forwarding;
        // the public/private TLS ingress imposes the configured service role.
        let router = self.service_role.restrict_ingress(router);
        #[cfg(not(feature = "connection-profile"))]
        let _web_watch = if self.service_role.serves_business() {
            crate::relay::web_channel::start_from_env()?
        } else {
            None
        };
        let served = if let Some(ingress) = ingress {
            crate::tls::serve_cluster(
                router,
                self.addr,
                if self.private_proxy {
                    "AI Commander named HTTPS private-proxy candidate on"
                } else {
                    "AI Commander named HTTPS loopback candidate on"
                },
                self.private_proxy,
                ingress,
            )
            .await
        } else if self.private_proxy {
            crate::tls::serve_named_private_proxy(
                router,
                self.addr,
                "AI Commander named HTTPS private-proxy candidate on",
            )
            .await
        } else {
            crate::tls::serve(
                router,
                self.addr,
                "AI Commander named HTTPS loopback candidate on",
            )
            .await
        };
        for forwarder in forwarders {
            forwarder.abort();
        }
        served
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn named_private_listener_is_exactly_rfc1918_ipv4() {
        for value in [
            "10.0.0.1:8765",
            "10.255.255.254:8765",
            "172.16.0.1:8765",
            "172.31.255.254:8765",
            "192.168.0.1:8765",
            "192.168.255.254:8765",
        ] {
            assert!(private_proxy_listener(addr(value)), "{value}");
            assert!(validate_listener(false, addr(value), false, true).is_ok());
            assert!(validate_listener(false, addr(value), false, false).is_err());
            assert!(validate_listener(false, addr(value), true, false).is_err());
            assert!(validate_listener(true, addr(value), false, true).is_err());
            assert!(validate_listener(false, addr(value), true, true).is_err());
        }
        for value in [
            "0.0.0.0:0",
            "127.0.0.1:8765",
            "169.254.1.2:8765",
            "100.64.0.1:8765",
            "172.15.0.1:8765",
            "172.32.0.1:8765",
            "192.167.0.1:8765",
            "192.169.0.1:8765",
            "192.0.2.1:8765",
            "8.8.8.8:8765",
            "224.0.0.1:8765",
            "255.255.255.255:8765",
            "[::]:8765",
            "[::1]:8765",
            "[fd00::1]:8765",
            "[::ffff:10.0.0.1]:8765",
            "10.0.0.1:0",
        ] {
            assert!(!private_proxy_listener(addr(value)), "{value}");
            assert!(validate_listener(false, addr(value), false, true).is_err());
        }
    }

    #[test]
    fn automatic_private_proxy_is_selection_not_wildcard_bind() {
        let request = addr("0.0.0.0:8765");
        assert!(!private_proxy_listener(request));
        assert!(validate_listener(false, request, false, true).is_ok());
        assert!(validate_listener(true, request, false, true).is_err());
        assert!(validate_listener(false, request, false, false).is_err());
        assert!(validate_listener(false, request, true, true).is_err());
        let private = Ipv4Addr::new(172, 19, 250, 42);
        let public = Ipv4Addr::new(8, 8, 8, 8);
        let loopback = Ipv4Addr::LOCALHOST;
        assert_eq!(
            select_private_proxy_addr(8765, [public, loopback, private, private]).unwrap(),
            addr("172.19.250.42:8765")
        );
        assert!(select_private_proxy_addr(8765, [public, loopback]).is_err());
        assert!(select_private_proxy_addr(8765, [private, Ipv4Addr::new(10, 1, 0, 2)]).is_err());
        assert!(select_private_proxy_addr(0, [private]).is_err());
    }

    #[test]
    fn production_cluster_cannot_use_test_or_non_private_listeners() {
        assert!(
            validate_production_cluster("1", false, true, true, true, addr("10.5.0.1:8765"))
                .is_ok()
        );
        for (mode, fixture, tenant, postgres, proxy, ip) in [
            ("0", false, true, true, true, "10.5.0.1:8765"),
            ("1", true, true, true, true, "10.5.0.1:8765"),
            ("1", false, false, true, true, "10.5.0.1:8765"),
            ("1", false, true, false, true, "10.5.0.1:8765"),
            ("1", false, true, true, false, "10.5.0.1:8765"),
            ("1", false, true, true, true, "127.0.0.1:8765"),
            ("1", false, true, true, true, "8.8.8.8:8765"),
            ("1", false, true, true, true, "0.0.0.0:8765"),
        ] {
            assert!(
                validate_production_cluster(mode, fixture, tenant, postgres, proxy, addr(ip))
                    .is_err()
            );
        }
    }

    #[test]
    fn default_and_fixture_keep_fixed_loopback_behavior() {
        for fixture in [false, true] {
            for value in ["127.0.0.1:8765", "[::1]:8765"] {
                assert!(validate_listener(fixture, addr(value), false, false).is_ok());
                assert!(validate_listener(fixture, addr(value), true, false).is_ok());
                assert!(validate_listener(fixture, addr(value), false, true).is_err());
            }
            for value in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:8765"] {
                assert!(validate_listener(fixture, addr(value), false, false).is_err());
                assert!(validate_listener(fixture, addr(value), true, false).is_err());
            }
        }
    }
}
