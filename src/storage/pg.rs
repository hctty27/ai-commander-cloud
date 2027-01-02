//! One native PostgreSQL connection per logical store. All calls are serialized
//! on its owning thread; the single-instance lock lasts for the connection.
use anyhow::{Context, Result, ensure};
use bytes::BytesMut;
use postgres::{
    Client, Config, NoTls, Statement,
    config::SslMode,
    types::{IsNull, ToSql, Type, to_sql_checked},
};
use rusqlite::types::Value;
use std::{
    collections::HashMap,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(crate) enum Schema {
    Relay,
    Auth,
}
impl Schema {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Relay => "aic_relay",
            Self::Auth => "aic_auth",
        }
    }
    pub(super) fn lock(self) -> i64 {
        match self {
            Self::Relay => 0x4149435f52454c41,
            Self::Auth => 0x4149435f41555448,
        }
    }
}
#[derive(Clone)]
pub(crate) struct PostgresConfig {
    // Never derive Debug or include the connection string in diagnostics.
    dsn: String,
    plain: bool,
    ca_file: Option<std::path::PathBuf>,
    shared_cluster: bool,
}
impl PostgresConfig {
    pub(crate) fn from_env() -> Result<Self> {
        let dsn = std::env::var("AIC_POSTGRES_URL").context("missing AIC_POSTGRES_URL")?;
        ensure!(
            !dsn.is_empty() && dsn.len() <= 8192,
            "invalid AIC_POSTGRES_URL"
        );
        let plain = match std::env::var("AIC_POSTGRES_TLS").as_deref() {
            Ok("disable") => true,
            Ok("require") | Err(std::env::VarError::NotPresent) => false,
            _ => anyhow::bail!("AIC_POSTGRES_TLS must be require or disable"),
        };
        let ca_file = std::env::var_os("AIC_POSTGRES_CA_FILE").map(Into::into);
        ensure!(!plain || ca_file.is_none(), "CA file requires TLS");
        Ok(Self {
            dsn,
            plain,
            ca_file,
            shared_cluster: false,
        })
    }
    pub(super) fn connect(&self) -> Result<Client> {
        let mut cfg: Config = self
            .dsn
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection configuration"))?;
        cfg.connect_timeout(Duration::from_secs(10));
        // Explicit operator selection controls TLS, not a URL's permissive
        // sslmode. The safe default verifies the certificate and hostname.
        if self.plain {
            cfg.ssl_mode(SslMode::Disable);
            return cfg
                .connect(NoTls)
                .map_err(|_| anyhow::anyhow!("PostgreSQL connection failed"));
        }
        cfg.ssl_mode(SslMode::Require);
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &self.ca_file {
            let file = std::fs::File::open(path).context("unable to open PostgreSQL CA file")?;
            let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(file))
                .collect::<std::io::Result<Vec<_>>>()?;
            ensure!(
                !certs.is_empty(),
                "PostgreSQL CA file contains no certificates"
            );
            for cert in certs {
                roots.add(cert)?;
            }
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.connect(tokio_postgres_rustls::MakeRustlsConnect::new(tls))
            .map_err(|_| anyhow::anyhow!("PostgreSQL TLS connection failed"))
    }
}
// Serialize startup/migration across shared cluster processes. The per-schema
// shared session locks remain held afterwards and exclude legacy standalone
// processes using their original exclusive locks. Do not expose a cluster
// configuration directly from environment until the full runtime is ready.
const CLUSTER_STARTUP_LOCK: i64 = 0x4149435f53544152;
const CLUSTER_STARTUP_WAIT: Duration = Duration::from_secs(30);
const CLUSTER_STARTUP_RETRY: Duration = Duration::from_millis(200);

pub(crate) struct ClusterStartup {
    config: PostgresConfig,
    close: Option<mpsc::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl ClusterStartup {
    pub(crate) fn open(config: &PostgresConfig) -> Result<Self> {
        Self::open_with_wait(config, CLUSTER_STARTUP_WAIT)
    }

    pub(super) fn open_with_wait(config: &PostgresConfig, wait: Duration) -> Result<Self> {
        let mut config = config.clone();
        config.shared_cluster = true;
        let worker_config = config.clone();
        let (close, closed) = mpsc::channel();
        let (init, ready) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("postgres-cluster-startup".into())
            .spawn(move || {
                let result = (|| -> Result<Client> {
                    let mut client = worker_config.connect()?;
                    // A normal concurrent cluster startup is transient. Wait
                    // only for the same exclusive startup lock; database errors
                    // and standalone exclusion still fail immediately.
                    let deadline = Instant::now() + wait;
                    loop {
                        if client
                            .query_one("SELECT pg_try_advisory_lock($1)", &[&CLUSTER_STARTUP_LOCK])?
                            .get::<_, bool>(0)
                        {
                            break;
                        }
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        ensure!(
                            !remaining.is_zero(),
                            "another cluster startup is in progress (timed out waiting for lock)"
                        );
                        thread::sleep(CLUSTER_STARTUP_RETRY.min(remaining));
                        ensure!(
                            Instant::now() < deadline,
                            "another cluster startup is in progress (timed out waiting for lock)"
                        );
                    }
                    // Prove standalone exclusion before schema work starts. The
                    // normal runtime connections obtain their own shared locks.
                    for schema in [Schema::Auth, Schema::Relay] {
                        ensure!(
                            client
                                .query_one(
                                    "SELECT pg_try_advisory_lock_shared($1)",
                                    &[&schema.lock()]
                                )?
                                .get::<_, bool>(0),
                            "standalone PostgreSQL server must stop before cluster startup"
                        );
                    }
                    Ok(client)
                })();
                match result {
                    Ok(client) => {
                        if init.send(Ok(())).is_ok() {
                            let _ = closed.recv();
                        }
                        drop(client);
                    }
                    Err(error) => {
                        let _ = init.send(Err(redact_error(error)));
                    }
                }
            })?;
        ready
            .recv()
            .context("cluster startup guard unavailable")??;
        Ok(Self {
            config,
            close: Some(close),
            worker: Some(worker),
        })
    }

    pub(crate) fn config(&self) -> &PostgresConfig {
        &self.config
    }
}

impl Drop for ClusterStartup {
    fn drop(&mut self) {
        self.close.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn redact_error(e: anyhow::Error) -> anyhow::Error {
    if let Some(pg) = e.downcast_ref::<postgres::Error>() {
        let state = pg.code().map(|v| v.code()).unwrap_or("connection");
        anyhow::anyhow!("PostgreSQL operation failed ({state})")
    } else {
        e
    }
}
// Per-connection SQL preparation only. The hot shared HTTP fences repeatedly
// execute these exact static, parameterized reads. Never cache rows, grant
// decisions, transactions, or bound values; each invocation still locks and
// reads the current database snapshot. Limit retention independently of load.
const MAX_PREPARED_FENCE_QUERIES: usize = 32;
struct PreparedFences {
    enabled: bool,
    statements: HashMap<String, Statement>,
}
impl PreparedFences {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            statements: HashMap::new(),
        }
    }
    fn eligible(sql: &str) -> bool {
        // The only unfenced lookups here are the tenant migration identity and
        // dynamic client record, which are also read afresh for every check.
        let sql = sql.trim_start();
        (sql.starts_with("SELECT ") || sql.starts_with("WITH "))
            && (sql.contains("FOR SHARE")
                || matches!(
                    sql,
                    "SELECT m.legacy_account,m.config_digest,m.phase,m.version,m.old_identity,i.identity FROM tenant_auth_migration m JOIN auth_identity i ON i.id=1 WHERE m.id=1"
                        | "SELECT record_json FROM auth_clients WHERE id=$1"
                ))
    }
    fn batch(&mut self, sql: &str) {
        // The runtime transactions do not alter schema/query resolution.
        // Clear plans before every other batch, including startup migrations.
        if !matches!(
            sql,
            "BEGIN ISOLATION LEVEL READ COMMITTED"
                | "BEGIN ISOLATION LEVEL SERIALIZABLE"
                | "COMMIT"
                | "ROLLBACK"
        ) {
            self.statements.clear();
        }
    }
    fn query(
        &mut self,
        c: &mut Client,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<postgres::Row>> {
        if !self.enabled || !Self::eligible(sql) {
            return Ok(c.query(sql, params)?);
        }
        if !self.statements.contains_key(sql) {
            if self.statements.len() >= MAX_PREPARED_FENCE_QUERIES {
                self.statements.clear();
            }
            self.statements.insert(sql.to_owned(), c.prepare(sql)?);
        }
        let result = c.query(&self.statements[sql], params);
        // Never retry an authorization check or a transaction on error.
        // Dropping this statement allows a later, independent call to prepare
        // a fresh plan if a migration or connection error invalidated it.
        if result.is_err() {
            self.statements.remove(sql);
        }
        Ok(result?)
    }
}
type Job = Box<dyn FnOnce(&mut Client, &mut PreparedFences) + Send>;
pub(crate) struct Connection {
    shared_cluster: bool,
    tasks: Option<mpsc::Sender<Job>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Connection {
    pub(super) fn open(config: &PostgresConfig, schema: Schema) -> Result<Self> {
        let config = config.clone();
        let shared_cluster = config.shared_cluster;
        let (tasks, rx) = mpsc::channel::<Job>();
        let (init, ready) = mpsc::sync_channel(1);
        let worker=thread::Builder::new().name(format!("postgres-{}",schema.name())).spawn(move||{
            let result=(||->Result<Client>{
                let mut c=config.connect()?;
                // Lock before inspecting or creating any schema; other
                // instances trying this same logical database fail closed.
                let acquire = if config.shared_cluster { "SELECT pg_try_advisory_lock_shared($1)" } else { "SELECT pg_try_advisory_lock($1)" };
                ensure!(c.query_one(acquire, &[&schema.lock()])?.try_get::<_,bool>(0)?,"PostgreSQL store already in use or incompatible deployment mode");
                c.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {0}; SET search_path TO {0}, pg_catalog; SET statement_timeout='15s'; SET lock_timeout='5s'; SET idle_in_transaction_session_timeout='60s';",schema.name()))?;
                Ok(c)
            })();
            match result{
                Ok(mut c)=>{if init.send(Ok(())).is_ok(){let mut prepared=PreparedFences::new(shared_cluster && matches!(schema, Schema::Auth));for job in rx {job(&mut c, &mut prepared);}}},
                Err(e)=>{let _=init.send(Err(redact_error(e)));}
            }
        })?;
        ready
            .recv()
            .context("PostgreSQL connector stopped before readiness")??;
        Ok(Self {
            shared_cluster,
            tasks: Some(tasks),
            worker: Some(worker),
        })
    }
    pub(super) fn is_shared_cluster(&self) -> bool {
        self.shared_cluster
    }
    fn call<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Client, &mut PreparedFences) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.tasks
            .as_ref()
            .context("PostgreSQL connection closed")?
            .send(Box::new(move |c, prepared| {
                let _ = tx.send(job(c, prepared).map_err(redact_error));
            }))
            .map_err(|_| anyhow::anyhow!("PostgreSQL connection stopped"))?;
        rx.recv()
            .context("PostgreSQL connection stopped before reply")?
    }
    pub(super) fn batch(&self, sql: &str) -> Result<()> {
        let sql = sql.to_owned();
        self.call(move |c, prepared| {
            prepared.batch(&sql);
            Ok(c.batch_execute(&sql)?)
        })
    }
    pub(super) fn execute(&self, sql: &str, values: Vec<Value>) -> Result<usize> {
        let sql = sql.to_owned();
        self.call(move |c, _prepared| {
            let params: Vec<_> = values.into_iter().map(Param).collect();
            let params: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as _).collect();
            Ok(c.execute(&sql, &params)?.try_into()?)
        })
    }
    pub(super) fn query(&self, sql: &str, values: Vec<Value>) -> Result<Vec<Vec<Value>>> {
        let sql = sql.to_owned();
        self.call(move |c, prepared| {
            let params: Vec<_> = values.into_iter().map(Param).collect();
            let params: Vec<&(dyn ToSql + Sync)> = params.iter().map(|v| v as _).collect();
            prepared
                .query(c, &sql, &params)?
                .iter()
                .map(row_values)
                .collect()
        })
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.tasks.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
pub(super) struct Param(pub(super) Value);
// Do not leak credentials/token digests through parameter debug formatting.
impl std::fmt::Debug for Param {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Param(<redacted>)")
    }
}
impl ToSql for Param {
    fn to_sql(
        &self,
        t: &Type,
        b: &mut BytesMut,
    ) -> std::result::Result<IsNull, Box<dyn std::error::Error + Send + Sync>> {
        match &self.0 {
            Value::Null => Ok(IsNull::Yes),
            Value::Integer(v) => match *t {
                Type::INT8 => v.to_sql(t, b),
                Type::INT4 => i32::try_from(*v)?.to_sql(t, b),
                Type::INT2 => i16::try_from(*v)?.to_sql(t, b),
                Type::BOOL if *v == 0 || *v == 1 => (*v == 1).to_sql(t, b),
                _ => Err("unexpected integer parameter type".into()),
            },
            Value::Text(v)
                if matches!(*t, Type::TEXT | Type::VARCHAR | Type::NAME | Type::BPCHAR) =>
            {
                v.to_sql(t, b)
            }
            Value::Blob(v) if *t == Type::BYTEA => v.to_sql(t, b),
            Value::Real(v) if *t == Type::FLOAT8 => v.to_sql(t, b),
            _ => Err("unexpected SQL parameter type".into()),
        }
    }
    fn accepts(_: &Type) -> bool {
        true
    }
    to_sql_checked!();
}

pub(super) fn row_values(r: &postgres::Row) -> Result<Vec<Value>> {
    r.columns()
        .iter()
        .enumerate()
        .map(|(i, col)| {
            macro_rules! optional {
                ($t:ty,$convert:expr) => {
                    r.try_get::<_, Option<$t>>(i)?
                        .map($convert)
                        .unwrap_or(Value::Null)
                };
            }
            Ok(match *col.type_() {
                Type::BOOL => optional!(bool, |v| Value::Integer(i64::from(v))),
                Type::INT2 => optional!(i16, |v| Value::Integer(v.into())),
                Type::INT4 => optional!(i32, |v| Value::Integer(v.into())),
                Type::INT8 => optional!(i64, Value::Integer),
                Type::TEXT | Type::VARCHAR | Type::NAME | Type::BPCHAR => {
                    optional!(String, Value::Text)
                }
                Type::BYTEA => optional!(Vec<u8>, Value::Blob),
                Type::FLOAT8 => optional!(f64, Value::Real),
                _ => anyhow::bail!("unsupported PostgreSQL result type {}", col.type_()),
            })
        })
        .collect()
}

#[cfg(test)]
pub(super) fn exercise_prepared_fences(config: &PostgresConfig) -> Result<()> {
    // This is a connection-local temporary table in the disposable PostgreSQL
    // fixture; no application schema or durable records are modified.
    let mut c = config.connect()?;
    c.batch_execute("CREATE TEMP TABLE prepared_fence_probe (id BIGINT PRIMARY KEY, live BOOLEAN NOT NULL); INSERT INTO prepared_fence_probe VALUES (1,TRUE),(2,TRUE)")?;
    let mut prepared = PreparedFences::new(true);
    const FENCE: &str = "SELECT id FROM prepared_fence_probe WHERE id=$1 AND live FOR SHARE";
    c.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")?;
    assert_eq!(
        prepared.query(&mut c, FENCE, &[&1i64])?[0].get::<_, i64>(0),
        1
    );
    assert_eq!(prepared.statements.len(), 1);
    assert_eq!(
        prepared.query(&mut c, FENCE, &[&2i64])?[0].get::<_, i64>(0),
        2
    );
    c.batch_execute("COMMIT")?;
    c.execute(
        "UPDATE prepared_fence_probe SET live=FALSE WHERE id=$1",
        &[&1i64],
    )?;
    c.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")?;
    // The exact same statement and former identity must see revocation.
    assert!(prepared.query(&mut c, FENCE, &[&1i64])?.is_empty());
    assert_eq!(
        prepared.query(&mut c, FENCE, &[&2i64])?[0].get::<_, i64>(0),
        2
    );
    assert_eq!(prepared.statements.len(), 1);
    c.batch_execute("COMMIT")?;
    for i in 0..MAX_PREPARED_FENCE_QUERIES * 2 {
        let sql = format!("{FENCE} /* disposable shape {i} */");
        assert!(prepared.query(&mut c, &sql, &[&1i64])?.is_empty());
        assert!(prepared.statements.len() <= MAX_PREPARED_FENCE_QUERIES);
    }
    prepared.batch("ALTER TABLE prepared_fence_probe ADD COLUMN extra BIGINT");
    assert!(prepared.statements.is_empty());
    // No silent retry or stale success even when preparation itself succeeds
    // but the current execution fails.
    let failing = "SELECT id FROM prepared_fence_probe WHERE id=CAST($1 AS BIGINT) / CAST($2 AS BIGINT) AND live FOR SHARE";
    assert!(prepared.query(&mut c, failing, &[&1i64, &0i64]).is_err());
    assert!(!prepared.statements.contains_key(failing));
    Ok(())
}
