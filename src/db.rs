use crate::account_auth::AccountId;
use crate::calls::{CallOrigin, RecordedCall};
use crate::device_binding::{BindingStamp, DeviceBinding};
use crate::storage::{Connection, OptionalExtension, params};
use crate::support::Case;
use crate::tenant_migration::{
    LegacyConfig, PreparedTenant, RelayMarker, TenantReady, finish_auth, migrate_relay,
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use uuid::Uuid;

#[path = "cluster_calls.rs"]
#[allow(dead_code)]
mod cluster_calls;
#[allow(unused_imports)]
pub(crate) use cluster_calls::{ClusterAdmission, ClusterCallAdmissionMode, ForwardObservation};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DevicePlatform {
    Linux,
    Windows,
}
impl DevicePlatform {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

pub struct SavedDevice {
    pub id: Uuid,
    pub name: String,
    pub alias: Option<String>,
    pub hash: [u8; 32],
    pub revoked: bool,
    pub(crate) binding: Option<DeviceBinding>,
    pub(crate) platform: Option<DevicePlatform>,
}
// Technical batch size only: paging does not delete or cap durable history.
pub(crate) const CALL_PAGE: usize = 256;
pub struct Db {
    conn: Connection,
    _lock: Option<File>,
    tenant_prepared: bool,
    tenant: Option<TenantReady>,
}
#[cfg(any(test, feature = "scope-fixture"))]
pub(crate) struct DynamicCandidateOwnerLock<'a> {
    conn: &'a Connection,
    key: i64,
}
#[cfg(test)]
impl DynamicCandidateOwnerLock<'_> {
    pub(crate) fn key(&self) -> i64 {
        self.key
    }
}
#[cfg(any(test, feature = "scope-fixture"))]
impl Drop for DynamicCandidateOwnerLock<'_> {
    fn drop(&mut self) {
        let _ = self
            .conn
            .query_row("SELECT pg_advisory_unlock(?1)", [self.key], |row| {
                row.get::<_, bool>(0)
            });
    }
}
impl Db {
    // Test-only candidate: lock the actual relay connection, not the auth
    // connection, so losing that session also makes the old writer incapable
    // of committing a directory mutation after a recovery takes the lock.
    #[cfg(any(test, feature = "scope-fixture"))]
    pub(crate) fn dynamic_candidate_owner_lock(
        &self,
        owner: AccountId,
    ) -> Result<DynamicCandidateOwnerLock<'_>> {
        self.checked_tenant()?;
        ensure!(
            self.conn.is_postgres(),
            "dynamic candidate PG lock requires PostgreSQL"
        );
        let hash = crate::wire::digest(&format!("aic:scope-transition:owner:v1:{}", owner.db()));
        let key = i64::from_be_bytes(hash[..8].try_into()?);
        ensure!(
            self.conn
                .query_row("SELECT pg_try_advisory_lock(?1)", [key], |row| row
                    .get::<_, bool>(0))?,
            "owner scope transition lock busy"
        );
        Ok(DynamicCandidateOwnerLock {
            conn: &self.conn,
            key,
        })
    }
    #[cfg(feature = "scope-fixture")]
    pub(crate) fn dynamic_scope_lock(
        &self,
        owner: AccountId,
    ) -> Result<Option<DynamicCandidateOwnerLock<'_>>> {
        self.checked_tenant()?;
        if self.conn.is_postgres() {
            return self.dynamic_candidate_owner_lock(owner).map(Some);
        }
        // The actual SQLite relay/auth DB handles already own their exclusive
        // file locks; caller additionally holds issuer/auth -> relay mutex.
        Ok(None)
    }
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, None, false, None)
    }
    pub(crate) fn open_bound(path: &Path, binding: &[u8; 32]) -> Result<Self> {
        Self::open_inner(path, Some(binding), false, None)
    }
    fn open_inner(
        path: &Path,
        binding: Option<&[u8; 32]>,
        tenant_prepared: bool,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<Self> {
        let (conn, file) = if let Some(config) = postgres {
            (
                Connection::postgres(config, crate::storage::Schema::Relay)?,
                None,
            )
        } else {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let pm = fs::symlink_metadata(parent)?;
            ensure!(
                pm.is_dir()
                    && pm.uid() == unsafe { libc::geteuid() }
                    && pm.permissions().mode() & 0o077 == 0,
                "database requires a private 0700 directory owned by server user"
            );
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            let m = file.metadata()?;
            ensure!(
                m.is_file()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.permissions().mode() & 0o077 == 0
                    && m.nlink() == 1,
                "database must be a private regular file"
            );
            ensure!(
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
                "relay database already used by another server"
            );
            (Connection::open(path)?, Some(file))
        };

        conn.execute_schema("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL CHECK(length(token_hash)=32), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS remote_calls(id TEXT PRIMARY KEY, created INTEGER NOT NULL, status TEXT NOT NULL, record_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS support_cases(id TEXT PRIMARY KEY, record_json TEXT NOT NULL);", include_str!("storage/sql/relay_base.sql"))?;
        conn.execute_schema("CREATE TABLE IF NOT EXISTS relay_identity(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL CHECK(length(identity)=32))", include_str!("storage/sql/relay_identity.sql"))?;
        // A bound row is explicit and separate from legacy device records.
        // No public route creates or changes this row in this phase.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_bindings(device_id TEXT PRIMARY KEY REFERENCES devices(id), client_id TEXT NOT NULL, grant_id TEXT NOT NULL UNIQUE, epoch INTEGER NOT NULL CHECK(epoch>0), wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1)), runtime_contract TEXT, access_mode TEXT NOT NULL DEFAULT 'full_current_account_v1' CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1')));", include_str!("storage/sql/relay_bindings.sql"))?;
        // Existing dormant rows default to pending, never authenticated by a
        // legacy WSS handshake after migration.
        let names = conn.columns("device_bindings")?;
        if !names.iter().any(|name| name == "wire_pending") {
            conn.execute_schema("ALTER TABLE device_bindings ADD COLUMN wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1));", include_str!("storage/sql/binding_pending.sql"))?;
        }
        if !names.iter().any(|name| name == "runtime_contract") {
            conn.execute_schema(
                "ALTER TABLE device_bindings ADD COLUMN runtime_contract TEXT;",
                include_str!("storage/sql/binding_contract.sql"),
            )?;
        }
        if !names.iter().any(|name| name == "access_mode") {
            conn.execute_schema("ALTER TABLE device_bindings ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'full_current_account_v1' CHECK(access_mode IN ('full_current_account_v1','full_linux_root_v1'));", include_str!("storage/sql/binding_access.sql"))?;
        }
        // Optional display metadata does not change the existing device or
        // binding row schema and is never an authorization input.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_platforms(device_id TEXT PRIMARY KEY REFERENCES devices(id),platform TEXT NOT NULL CHECK(platform IN ('linux','windows')));", include_str!("storage/sql/device_platforms.sql"))?;
        // User-facing aliases are independent of the authenticated device identity.
        conn.execute_schema("CREATE TABLE IF NOT EXISTS device_aliases(device_id TEXT PRIMARY KEY REFERENCES devices(id),alias TEXT);", include_str!("storage/sql/device_aliases.sql"))?;
        let orphaned: i64 = conn.query_row("SELECT count(*) FROM device_bindings b LEFT JOIN devices d ON d.id=b.device_id WHERE d.id IS NULL", [], |row| row.get(0))?;
        ensure!(orphaned == 0, "orphaned durable device binding");
        use crate::storage::OptionalExtension;
        let existing = conn
            .query_row(
                "SELECT identity FROM relay_identity WHERE id=1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        match (existing, binding) {
            (None, None) => {}
            (Some(old), Some(expected)) => ensure!(
                old.as_slice() == expected || (tenant_prepared && conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tenant_relay_migration')",[],|r|r.get::<_,bool>(0))?),
                "relay database bound to a different named identity"
            ),
            (None, Some(expected)) => {
                let rows: i64 = conn.query_row("SELECT (SELECT count(*) FROM devices)+(SELECT count(*) FROM audit)+(SELECT count(*) FROM remote_calls)+(SELECT count(*) FROM support_cases)+(SELECT count(*) FROM device_bindings)", [], |row| row.get(0))?;
                ensure!(rows == 0, "cannot adopt populated unbound preview database");
                conn.execute(
                    "INSERT INTO relay_identity(id,identity) VALUES(1,?1)",
                    [expected.as_slice()],
                )?;
            }
            (Some(_), None) => {
                anyhow::bail!("named relay database cannot be opened in test-owner mode")
            }
        }
        Ok(Self {
            conn,
            _lock: file,
            tenant_prepared,
            tenant: None,
        })
    }

    pub(crate) fn open_tenant_prepare(
        path: &Path,
        prepared: &PreparedTenant,
        cfg: &LegacyConfig<'_>,
    ) -> Result<(Self, RelayMarker)> {
        Self::open_tenant_prepare_backend(path, prepared, cfg, None)
    }
    pub(crate) fn open_tenant_prepare_backend(
        path: &Path,
        prepared: &PreparedTenant,
        cfg: &LegacyConfig<'_>,
        postgres: Option<&crate::storage::PostgresConfig>,
    ) -> Result<(Self, RelayMarker)> {
        let mut db = Self::open_inner(path, Some(cfg.relay_identity), true, postgres)?;
        let marker = migrate_relay(&mut db.conn, prepared, cfg)?;
        db.conn
            .execute_batch(include_str!("storage/sql/device_groups.sql"))?;
        db.conn.execute_batch(crate::usage::SCHEMA)?;
        db.conn.execute_batch(crate::abuse::SCHEMA)?;
        crate::call_retention::relay_indexes(&db.conn)?;
        // Existing expression index also supports deferred result keyset pages.
        db.conn.execute_schema(
            "CREATE INDEX IF NOT EXISTS tenant_results ON remote_calls(account_id,json_extract(record_json,'$.deferred'),created,id) WHERE status IN ('completed','failed','interrupted')",
            "CREATE INDEX IF NOT EXISTS tenant_results ON remote_calls(account_id,(record_json::jsonb ->> 'deferred'),created,id) WHERE status IN ('completed','failed','interrupted')",
        )?;
        db.conn.execute_schema(
            "CREATE INDEX IF NOT EXISTS tenant_results_created ON remote_calls(account_id,created DESC,id DESC) WHERE status IN ('completed','failed','interrupted'); CREATE INDEX IF NOT EXISTS tenant_active_created ON remote_calls(created,id) WHERE status NOT IN ('completed','failed','interrupted'); CREATE INDEX IF NOT EXISTS tenant_result_device_status ON remote_calls(account_id,device_id,status) WHERE status IN ('completed','failed','interrupted')",
            "CREATE INDEX IF NOT EXISTS tenant_results_created ON remote_calls(account_id,created DESC,id DESC) WHERE status IN ('completed','failed','interrupted'); CREATE INDEX IF NOT EXISTS tenant_active_created ON remote_calls(created,id) WHERE status NOT IN ('completed','failed','interrupted')",
        )?;
        Ok((db, marker))
    }
    pub(crate) fn attach_membership_authority(&self, auth: &Connection) -> Result<()> {
        if let Connection::Sqlite(relay) = &self.conn {
            let path = relay.path().context("relay database has no path")?;
            let uri = url::Url::from_file_path(path)
                .map_err(|_| anyhow::anyhow!("invalid relay database path"))?;
            auth.execute(
                "ATTACH DATABASE ?1 AS aic_relay",
                [format!("{}?mode=ro", uri)],
            )?;
        }
        Ok(())
    }
    pub(crate) fn finish_tenant_auth(
        &self,
        auth: &mut Connection,
        prepared: &PreparedTenant,
        marker: &RelayMarker,
        cfg: &LegacyConfig<'_>,
    ) -> Result<TenantReady> {
        ensure!(self.tenant_prepared, "missing prepared relay authority");
        finish_auth(auth, &self.conn, prepared, marker, cfg)
    }
    pub(crate) fn set_tenant_ready(&mut self, ready: &TenantReady) -> Result<()> {
        ensure!(self.tenant_prepared, "missing prepared relay authority");
        ready.verify_relay(&self.conn)?;
        self.conn
            .execute_batch(crate::operator_admin_store::RELAY_SCHEMA)?;
        self.tenant = Some(ready.clone());
        Ok(())
    }
    pub(crate) fn cluster_compatible(&self) -> bool {
        self.conn.is_shared_cluster() && self.tenant.is_some()
    }
    pub(crate) fn tenant_ready(&self) -> Option<&TenantReady> {
        self.tenant.as_ref()
    }
    fn checked_tenant(&self) -> Result<&TenantReady> {
        let ready = self.tenant.as_ref().context("tenant relay not ready")?;
        ready.verify_relay(&self.conn)?;
        Ok(ready)
    }
    fn legacy_only(&self) -> Result<()> {
        ensure!(
            !self.tenant_prepared,
            "legacy relay database API denied after tenant preparation"
        );
        Ok(())
    }
    // Only verified current browser/MCP principals may supply account IDs to
    // registry and request paths; restoration uses immutable persisted IDs.
    pub(crate) fn ensure_tenant_account(&self, account: AccountId) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO tenant_owners(account_id) VALUES(?1) ON CONFLICT(account_id) DO NOTHING",
            [account.db()],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_accounts(&self) -> Result<Vec<AccountId>> {
        self.checked_tenant()?;
        let mut stmt = self
            .conn
            .prepare("SELECT account_id FROM tenant_owners ORDER BY account_id")?;
        let mut out = Vec::new();
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            out.push(AccountId::from_db(&row?)?);
        }
        Ok(out)
    }
    // All-owner restore only, never returned directly to HTTP/MCP callers.
    pub(crate) fn tenant_devices(&self) -> Result<Vec<(AccountId, SavedDevice)>> {
        self.checked_tenant()?;
        let devices = self.load_devices()?;
        let mut out = Vec::with_capacity(devices.len());
        for device in devices {
            let raw:String=self.conn.query_row("SELECT d.account_id FROM devices d JOIN tenant_owners a ON a.account_id=d.account_id WHERE d.id=?1",[device.id.to_string()],|r|r.get(0))?;
            out.push((AccountId::from_db(&raw)?, device));
        }
        Ok(out)
    }
    // Cluster callers must refresh exact durable device state instead of
    // interpreting the process-local startup cache as authority.
    pub(crate) fn tenant_device_snapshot(
        &self,
        account: AccountId,
        id: Uuid,
    ) -> Result<Option<SavedDevice>> {
        self.checked_tenant()?;
        let mut rows = self.load_devices_where(
            " JOIN tenant_owners o ON o.account_id=d.account_id WHERE d.account_id=?1 AND d.id=?2",
            params![account.db(), id.to_string()],
        )?;
        ensure!(rows.len() <= 1, "duplicate durable device identity");
        Ok(rows.pop())
    }
    pub(crate) fn tenant_device_for_token(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<(AccountId, SavedDevice)>> {
        self.checked_tenant()?;
        // The unique durable token index is shared by both nodes; take the
        // tenant from that exact row, never from an agent-supplied account.
        let owner: Option<String> = self.conn.query_row(
            "SELECT d.account_id FROM devices d JOIN tenant_owners o ON o.account_id=d.account_id
             WHERE d.token_hash=?1 AND d.revoked=0",
            [hash.as_slice()],
            |row| row.get(0),
        ).optional()?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let account = AccountId::from_db(&owner)?;
        let mut rows = self.load_devices_where(
            " JOIN tenant_owners o ON o.account_id=d.account_id
              WHERE d.token_hash=?1 AND d.account_id=?2 AND d.revoked=0",
            params![hash.as_slice(), owner],
        )?;
        ensure!(rows.len() <= 1, "duplicate durable device credential");
        Ok(rows.pop().map(|device| (account, device)))
    }
    pub(crate) fn tenant_account_devices(&self, account: AccountId) -> Result<Vec<SavedDevice>> {
        self.checked_tenant()?;
        self.load_devices_where(
            " JOIN tenant_owners o ON o.account_id=d.account_id WHERE d.account_id=?1",
            [account.db()],
        )
    }
    pub(crate) fn tenant_insert_device(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        audit: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked,account_id) VALUES(?1,?2,?3,0,?4)",
            params![id.to_string(), name, hash.as_slice(), account.db()],
        )?;
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![audit, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_insert_full_pending(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        binding: &DeviceBinding,
        audit: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        ensure!(
            binding.wire_pending(),
            "full pairing must remain wire pending"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked,account_id) VALUES(?1,?2,?3,0,?4)",
            params![id.to_string(), name, hash.as_slice(), account.db()],
        )?;
        tx.execute("INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode) VALUES(?1,?2,?3,?4,1,?5,?6)",params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,binding.pending_contract(),binding.access_mode().as_str()])?;
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![audit, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn tenant_save_device_platform(
        &self,
        account: AccountId,
        id: Uuid,
        token_hash: &[u8; 32],
        platform: DevicePlatform,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let changed=self.conn.execute("INSERT INTO device_platforms(device_id,platform) SELECT ?1,?2 FROM devices WHERE id=?1 AND token_hash=?3 AND revoked=0 AND account_id=?4 ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform",params![id.to_string(),platform.as_str(),token_hash.as_slice(),account.db()])?;
        Ok(changed == 1)
    }
    pub(crate) fn tenant_activate_full_runtime(
        &self,
        account: AccountId,
        id: Uuid,
        token_hash: &[u8; 32],
        binding: &DeviceBinding,
        event: &str,
    ) -> Result<()> {
        self.checked_tenant()?;
        ensure!(
            binding.wire_pending() || binding.runtime_activated(),
            "stale full runtime marker"
        );
        let tx = self.conn.unchecked_transaction()?;
        let changed=tx.execute("UPDATE device_bindings SET wire_pending=0, runtime_contract=?6 WHERE device_id=?1 AND client_id=?2 AND grant_id=?3 AND epoch=?4 AND access_mode=?7 AND ((wire_pending=1 AND runtime_contract IS ?8) OR (wire_pending=0 AND runtime_contract=?6)) AND EXISTS(SELECT 1 FROM devices d WHERE d.id=?1 AND d.token_hash=?5 AND d.revoked=0 AND d.account_id=?9)",
            params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,token_hash.as_slice(),binding.runtime_contract(),binding.access_mode().as_str(),binding.pending_contract(),account.db()])?;
        ensure!(changed == 1, "durable full runtime authorization changed");
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        tx.commit()?;
        Ok(())
    }
    // Only for dormant share requests; callers must revalidate before any
    // future activation. Does not read device credentials or grant access.
    pub(crate) fn tenant_owns_live_device(&self, account: AccountId, id: Uuid) -> Result<bool> {
        self.checked_tenant()?;
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND account_id=?2 AND revoked=0)",
            params![id.to_string(), account.db()],
            |r| r.get(0),
        )
    }

    /// Browser member projection, called only after the exact space membership
    /// and durable consent have been checked. Return public display metadata,
    /// never pairing credentials, original hostname behind an alias or groups.
    pub(crate) fn tenant_shared_public_device(
        &self,
        owner: AccountId,
        device: Uuid,
        expected: &crate::wire::AccessGrant,
    ) -> Result<Option<(String, Option<DevicePlatform>)>> {
        self.checked_tenant()?;
        let row = self.conn.query_row(
            "SELECT COALESCE(a.alias,d.name),p.platform,b.client_id,b.grant_id,b.epoch,b.access_mode,b.runtime_contract
             FROM devices d JOIN device_bindings b ON b.device_id=d.id
             LEFT JOIN device_aliases a ON a.device_id=d.id
             LEFT JOIN device_platforms p ON p.device_id=d.id
             WHERE d.id=?1 AND d.account_id=?2 AND d.revoked=0
               AND b.wire_pending=0 AND b.runtime_contract IS NOT NULL",
            params![device.to_string(), owner.db()],
            |r| Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            )),
        ).optional()?;
        let Some((name, platform, client, grant, epoch, mode, contract)) = row else {
            return Ok(None);
        };
        let mode = match mode.as_str() {
            "full_current_account_v1" => crate::wire::AccessMode::FullCurrentAccountV1,
            "full_linux_root_v1" => crate::wire::AccessMode::FullLinuxRootV1,
            _ => anyhow::bail!("invalid durable share device mode"),
        };
        let grant_id = Uuid::parse_str(&grant)?;
        ensure!(
            grant_id.to_string() == grant,
            "invalid durable share grant identity"
        );
        let binding = DeviceBinding::restored_mode(
            client,
            grant_id,
            epoch.try_into()?,
            false,
            mode,
            Some(&contract),
        )?;
        if !binding.is_account_wide()
            || !binding.runtime_activated()
            || binding.access_grant().as_ref() != Some(expected)
        {
            return Ok(None);
        }
        Ok(Some((
            name,
            platform.as_deref().and_then(DevicePlatform::parse),
        )))
    }

    // Exact bearer + device lookup for status/self-logout on any cluster
    // worker. Revoked credentials remain eligible for their own idempotent
    // revocation receipt; they never authorize runtime or account operations.
    pub(crate) fn tenant_device_credential_status(
        &self,
        id: Uuid,
        hash: &[u8; 32],
    ) -> Result<Option<(AccountId, bool)>> {
        self.checked_tenant()?;
        let row = self.conn.query_row(
            "SELECT d.account_id,d.revoked FROM devices d JOIN tenant_owners o ON o.account_id=d.account_id WHERE d.id=?1 AND d.token_hash=?2",
            params![id.to_string(), hash.as_slice()],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        ).optional()?;
        row.map(|(owner, revoked)| {
            ensure!(
                matches!(revoked, 0 | 1),
                "invalid durable revocation marker"
            );
            Ok((AccountId::from_db(&owner)?, revoked == 1))
        })
        .transpose()
    }

    pub(crate) fn tenant_device_revoked(
        &self,
        account: AccountId,
        id: Uuid,
        hash: &[u8; 32],
    ) -> Result<Option<bool>> {
        self.checked_tenant()?;
        let revoked: Option<i64> = self
            .conn
            .query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2 AND account_id=?3",
                params![id.to_string(), hash.as_slice(), account.db()],
                |r| r.get(0),
            )
            .optional()?;
        match revoked {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            None => Ok(None),
            Some(_) => anyhow::bail!("invalid durable revocation marker"),
        }
    }
    pub(crate) fn tenant_revoke_self(
        &self,
        account: AccountId,
        id: Uuid,
        hash: &[u8; 32],
        event: &str,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed=tx.execute("UPDATE devices SET revoked=1 WHERE id=?1 AND token_hash=?2 AND account_id=?3 AND revoked=0",params![id.to_string(),hash.as_slice(),account.db()])?;
        ensure!(changed <= 1, "unexpected self-revocation count");
        if changed == 1 {
            tx.execute(
                "DELETE FROM device_group_members WHERE device_id=?1 AND account_id=?2",
                params![id.to_string(), account.db()],
            )?;
            tx.execute(
                "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
                params![event, account.db()],
            )?;
        } else {
            let revoked: bool = tx.query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2 AND account_id=?3",
                params![id.to_string(), hash.as_slice(), account.db()],
                |r| r.get(0),
            )?;
            ensure!(revoked, "self-revocation identity not confirmed");
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    pub(crate) fn tenant_revoke_owner(
        &self,
        account: AccountId,
        id: Uuid,
        event: &str,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE devices SET revoked=1 WHERE id=?1 AND account_id=?2 AND revoked=0",
            params![id.to_string(), account.db()],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        ensure!(changed == 1, "unexpected owner revoke count");
        tx.execute(
            "DELETE FROM device_group_members WHERE device_id=?1 AND account_id=?2",
            params![id.to_string(), account.db()],
        )?;
        tx.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn tenant_append_audit(&self, account: AccountId, event: &str) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO audit(event_json,account_id) VALUES(?1,?2)",
            params![event, account.db()],
        )?;
        Ok(())
    }
    pub(crate) fn tenant_append_system_audit(&self, event: &str) -> Result<()> {
        self.checked_tenant()?;
        self.conn.execute(
            "INSERT INTO tenant_system_audit(event_json) VALUES(?1)",
            [event],
        )?;
        Ok(())
    }
    pub(crate) fn prune_ordinary_calls(
        &self,
        now: i64,
        node: Option<Uuid>,
        live: impl Fn(Uuid) -> bool,
    ) -> Result<(usize, usize)> {
        self.checked_tenant()?;
        crate::call_retention::relay(&self.conn, now, node, live)
    }
    pub(crate) fn tenant_recent_audit(&self, account: AccountId) -> Result<Vec<String>> {
        self.checked_tenant()?;
        let mut stmt = self.conn.prepare(
            "SELECT event_json FROM audit WHERE account_id=?1 ORDER BY id DESC LIMIT 2048",
        )?;
        let mut rows = stmt
            .query_map([account.db()], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>>>()?;
        rows.reverse();
        Ok(rows)
    }
    pub(crate) fn reserve_call_storage(&self) -> Result<Option<crate::resources::DiskReservation>> {
        // SQLite owns an already validated database file descriptor. Reserve
        // journal/index headroom for metadata-only new records across live work.
        // Full payloads are never written here for new operations.
        // Remote PostgreSQL disk capacity is enforced by its actual server;
        // do not estimate it from this client's local filesystem.
        self._lock
            .as_ref()
            .map(|file| crate::resources::reserve_disk(file, 256 * 1024))
            .transpose()
    }
    pub(crate) fn operator_connection(&self) -> Result<&Connection> {
        self.checked_tenant()?;
        Ok(&self.conn)
    }
    pub(crate) fn usage(
        &self,
        account: AccountId,
        period: crate::usage::Period,
    ) -> Result<crate::usage::Usage> {
        self.checked_tenant()?;
        crate::usage::read(&self.conn, account, period)
    }
    pub(crate) fn usage_history(
        &self,
        account: AccountId,
        created: i64,
        now: i64,
    ) -> Result<Vec<crate::usage::HistoryPeriod>> {
        self.checked_tenant()?;
        crate::usage::history(&self.conn, account, created, now)
    }
    pub(crate) fn reserve_usage(
        &self,
        account: AccountId,
        period: crate::usage::Period,
        id: Uuid,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        let accepted = crate::usage::reserve(&tx, account, period, id)?;
        tx.commit()?;
        Ok(accepted)
    }
    pub(crate) fn settle_usage(&self, account: AccountId, id: Uuid, consumed: bool) -> Result<()> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        crate::usage::settle(&tx, account, id, consumed)?;
        tx.commit()
    }
    pub(crate) fn recover_usage(&self) -> Result<()> {
        self.checked_tenant()?;
        crate::usage::recover(&self.conn)
    }
    pub(crate) fn abuse_admit(
        &self,
        account: AccountId,
        cached_denials: i64,
    ) -> Result<crate::abuse::Decision> {
        crate::abuse::admit(
            &self.conn,
            account,
            chrono::Utc::now().timestamp_millis(),
            crate::abuse::Policy::default(),
            cached_denials,
        )
    }

    pub(crate) fn tenant_insert_call(&self, account: AccountId, c: &RecordedCall) -> Result<bool> {
        self.checked_tenant()?;
        Self::insert_call_sql(&self.conn, account, c)
    }
    pub(crate) fn tenant_insert_call_metered(
        &self,
        account: AccountId,
        c: &RecordedCall,
        period: crate::usage::Period,
    ) -> Result<Option<bool>> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !crate::usage::reserve(&tx, account, period, c.id)? {
            return Ok(None);
        }
        let inserted = Self::insert_call_sql(&tx, account, c)?;
        if inserted {
            tx.commit()?;
        }
        Ok(Some(inserted))
    }
    fn insert_call_sql(conn: &Connection, account: AccountId, c: &RecordedCall) -> Result<bool> {
        ensure!(c.status == "pending", "expected new call");
        ensure!(
            !c.ephemeral_result || c.result.is_none(),
            "ephemeral payload must not be persisted"
        );
        let value = serde_json::to_string(c)?;
        ensure!(value.len() <= 2 * 1024 * 1024, "call record too large");
        // A retained review ID is still used even when it is no longer in memory.
        let inserted = conn.execute(
            "INSERT INTO remote_calls(id,created,status,record_json,account_id,device_id)
             SELECT ?1,?2,?3,?4,?5,?6 WHERE EXISTS(SELECT 1 FROM devices WHERE id=?6 AND account_id=?5)
             ON CONFLICT(id) DO NOTHING",
            params![c.id.to_string(), c.created, c.status, value, account.db(), c.device.to_string()],
        )?;
        if inserted == 0 {
            ensure!(
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND account_id=?2)",
                    params![c.device.to_string(), account.db()],
                    |r| r.get::<_, bool>(0),
                )?,
                "call owner/device changed"
            );
        }
        Ok(inserted == 1)
    }
    pub(crate) fn tenant_save_call(&self, account: AccountId, c: &RecordedCall) -> Result<()> {
        self.tenant_save_call_metered(account, c, None)
    }
    pub(crate) fn tenant_save_call_metered(
        &self,
        account: AccountId,
        c: &RecordedCall,
        consumed: Option<bool>,
    ) -> Result<()> {
        self.checked_tenant()?;
        if let Some(consumed) = consumed {
            let tx = self.conn.unchecked_immediate_transaction()?;
            Self::save_call_sql(&tx, account, c)?;
            crate::usage::settle(&tx, account, c.id, consumed)?;
            tx.commit()
        } else {
            Self::save_call_sql(&self.conn, account, c)
        }
    }
    fn save_call_sql(conn: &Connection, account: AccountId, c: &RecordedCall) -> Result<()> {
        ensure!(
            !c.ephemeral_result || c.result.is_none(),
            "ephemeral payload must not be persisted"
        );
        let value = serde_json::to_string(c)?;
        ensure!(value.len() <= 2 * 1024 * 1024, "call record too large");
        let changed = conn.execute(
            "UPDATE remote_calls SET status=?3,record_json=?4
             WHERE id=?1 AND created=?2 AND account_id=?5 AND device_id=?6
               AND (status=?3 OR status NOT IN ('completed','failed','interrupted'))
               AND COALESCE(json_extract(record_json,'$.ephemeral_result'),0)=?7
               AND json_extract(record_json,'$.origin') IS ?8
               AND json_extract(record_json,'$.binding_stamp') IS ?9
               AND EXISTS(SELECT 1 FROM devices WHERE id=?6 AND account_id=?5)",
            params![
                c.id.to_string(),
                c.created,
                c.status,
                value,
                account.db(),
                c.device.to_string(),
                c.ephemeral_result,
                c.origin.as_ref().map(serde_json::to_string).transpose()?,
                c.binding_stamp
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?
            ],
        )?;
        ensure!(changed == 1, "call owner/device changed");
        Ok(())
    }
    fn read_call(row: &crate::storage::Row<'_>) -> Result<RecordedCall> {
        let call: RecordedCall = serde_json::from_str(&row.get::<_, String>(0)?)?;
        ensure!(
            call.id.to_string() == row.get::<_, String>(1)?
                && call.device.to_string() == row.get::<_, String>(2)?
                && call.created == row.get::<_, u64>(3)?
                && call.status == row.get::<_, String>(4)?
                && (!call.ephemeral_result || call.result.is_none()),
            "stored call identity or privacy marker mismatch"
        );
        Ok(call)
    }
    pub(crate) fn tenant_call(&self, account: AccountId, id: Uuid) -> Result<Option<RecordedCall>> {
        self.checked_tenant()?;
        self.conn
            .query_row(
                "SELECT c.record_json,c.id,c.device_id,c.created,c.status FROM remote_calls c
             JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
             WHERE c.account_id=?1 AND c.id=?2",
                params![account.db(), id.to_string()],
                Self::read_call,
            )
            .optional()
    }
    pub(crate) fn tenant_results_page(
        &self,
        account: AccountId,
        before: Option<(u64, Uuid)>,
        deferred_only: bool,
    ) -> Result<Vec<RecordedCall>> {
        self.tenant_results_page_mode(account, before, deferred_only, false)
    }
    pub(crate) fn tenant_cluster_results_page(
        &self,
        account: AccountId,
        before: Option<(u64, Uuid)>,
        deferred_only: bool,
    ) -> Result<Vec<RecordedCall>> {
        self.tenant_results_page_mode(account, before, deferred_only, true)
    }
    fn tenant_results_page_mode(
        &self,
        account: AccountId,
        before: Option<(u64, Uuid)>,
        deferred_only: bool,
        include_active: bool,
    ) -> Result<Vec<RecordedCall>> {
        self.checked_tenant()?;
        // All fragments are static application SQL, not caller inputs.
        let statuses = if include_active {
            "('pending','executing','completed','failed','interrupted')"
        } else {
            "('completed','failed','interrupted')"
        };
        let deferred = if deferred_only {
            " AND json_extract(c.record_json,'$.deferred')=1"
        } else {
            ""
        };
        let cursor = if before.is_some() {
            " AND (c.created<?2 OR (c.created=?2 AND c.id<?3))"
        } else {
            ""
        };
        let limit = if before.is_some() { "?4" } else { "?2" };
        let sql = format!(
            "SELECT json_remove(c.record_json,'$.result'),c.id,c.device_id,c.created,c.status
             FROM remote_calls c JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
             WHERE c.account_id=?1 AND c.status IN {statuses}
             {deferred}{cursor} ORDER BY c.created DESC,c.id DESC LIMIT {limit}"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = match before {
            Some((created, id)) => stmt.query_map(
                params![account.db(), created, id.to_string(), CALL_PAGE],
                Self::read_call,
            )?,
            None => stmt.query_map(params![account.db(), CALL_PAGE], Self::read_call)?,
        };
        rows.collect()
    }
    #[cfg(test)]
    pub(crate) fn tenant_results(&self, account: AccountId) -> Result<Vec<RecordedCall>> {
        self.tenant_results_page(account, None, false)
    }
    pub(crate) fn tenant_result_counts(
        &self,
        account: AccountId,
        device: Uuid,
        stamp: Option<&BindingStamp>,
    ) -> Result<Vec<(String, usize)>> {
        self.tenant_result_counts_for(account, device, stamp, None)
    }
    pub(crate) fn tenant_result_counts_for(
        &self,
        account: AccountId,
        device: Uuid,
        stamp: Option<&BindingStamp>,
        origin: Option<&CallOrigin>,
    ) -> Result<Vec<(String, usize)>> {
        self.tenant_result_counts_for_mode(account, device, stamp, origin, false)
    }
    pub(crate) fn tenant_cluster_result_counts_for(
        &self,
        account: AccountId,
        device: Uuid,
        stamp: Option<&BindingStamp>,
        origin: Option<&CallOrigin>,
    ) -> Result<Vec<(String, usize)>> {
        self.tenant_result_counts_for_mode(account, device, stamp, origin, true)
    }
    fn tenant_result_counts_for_mode(
        &self,
        account: AccountId,
        device: Uuid,
        stamp: Option<&BindingStamp>,
        origin: Option<&CallOrigin>,
        include_active: bool,
    ) -> Result<Vec<(String, usize)>> {
        let statuses = if include_active {
            "('pending','executing','completed','failed','interrupted')"
        } else {
            "('completed','failed','interrupted')"
        };
        self.checked_tenant()?;
        let stamp = stamp.map(serde_json::to_string).transpose()?;
        let origin = origin.map(serde_json::to_string).transpose()?;
        // At most five known status groups per eligible physical device.
        // Always validate durable identity, even rows with a stale binding.
        self.conn.prepare(&format!(
            "SELECT c.status,
             SUM(CASE WHEN json_extract(c.record_json,'$.binding_stamp') IS ?3
                AND (json_extract(c.record_json,'$.ephemeral_result') IS NULL OR json_extract(c.record_json,'$.origin') IS ?4)
                AND COALESCE(json_extract(c.record_json,'$.tool'),'')<>'device_memory_check'
                THEN 1 ELSE 0 END),
             SUM(CASE WHEN COALESCE(json_extract(c.record_json,'$.id'),'')<>c.id
               OR COALESCE(json_extract(c.record_json,'$.device'),'')<>c.device_id
               OR COALESCE(json_extract(c.record_json,'$.status'),'')<>c.status
               OR COALESCE(CAST(json_extract(c.record_json,'$.created') AS TEXT),'')<>CAST(c.created AS TEXT)
               THEN 1 ELSE 0 END)
             FROM remote_calls c JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
             WHERE c.account_id=?1 AND c.device_id=?2 AND c.status IN {statuses}
             GROUP BY c.status",
        ))?.query_map(params![account.db(), device.to_string(), stamp, origin], |r| {
            ensure!(r.get::<_, i64>(2)? == 0, "stored call identity mismatch");
            Ok((r.get(0)?, usize::try_from(r.get::<_, i64>(1)?)?))
        })?.collect()
    }
    pub(crate) fn tenant_active_calls(&self) -> Result<Vec<(AccountId, RecordedCall)>> {
        self.checked_tenant()?;
        // Recovery marks a bounded batch terminal before fetching the next;
        // no global in-memory scan or count limit. No call is replayed.
        self.conn.prepare(
            "SELECT c.record_json,c.id,c.device_id,c.created,c.status,c.account_id FROM remote_calls c
             JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id
             WHERE c.status NOT IN ('completed','failed','interrupted') ORDER BY c.created,c.id LIMIT ?1",
        )?.query_map([CALL_PAGE], |row| {
            Ok((AccountId::from_db(&row.get::<_, String>(5)?)?, Self::read_call(row)?))
        })?.collect()
    }
    pub(crate) fn tenant_support_cases(&self) -> Result<Vec<(AccountId, Case)>> {
        self.checked_tenant()?;
        let accounts = self.tenant_accounts()?;
        let mut out = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT id,record_json FROM support_cases WHERE account_id=?1 LIMIT 512")?;
        for account in accounts {
            for row in stmt.query_map([account.db()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })? {
                let (id, raw) = row?;
                let case: Case = serde_json::from_str(&raw)?;
                ensure!(
                    case.id.to_string() == id,
                    "stored support identity mismatch"
                );
                out.push((account, case));
            }
        }
        Ok(out)
    }
    pub(crate) fn tenant_account_support_cases(&self, account: AccountId) -> Result<Vec<Case>> {
        self.checked_tenant()?;
        let rows = self
            .conn
            .prepare("SELECT id,record_json FROM support_cases WHERE account_id=?1 LIMIT 513")?
            .query_map([account.db()], |r| {
                let id: String = r.get(0)?;
                let case: Case = serde_json::from_str(&r.get::<_, String>(1)?)?;
                ensure!(
                    case.id.to_string() == id,
                    "stored support identity mismatch"
                );
                Ok(case)
            })?
            .collect::<Result<Vec<_>>>()?;
        ensure!(rows.len() <= 512, "support case capacity exceeded");
        Ok(rows)
    }
    pub(crate) fn tenant_support_case_count(&self) -> Result<i64> {
        self.checked_tenant()?;
        self.conn
            .query_row("SELECT count(*) FROM support_cases", [], |r| r.get(0))
    }
    pub(crate) fn tenant_save_support_case(&self, account: AccountId, c: &Case) -> Result<()> {
        self.checked_tenant()?;
        let changed=self.conn.execute("INSERT INTO support_cases(id,record_json,account_id) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET record_json=excluded.record_json WHERE support_cases.account_id=excluded.account_id",params![c.id.to_string(),serde_json::to_string(c)?,account.db()])?;
        ensure!(changed == 1, "support case owner changed");
        Ok(())
    }
    pub fn devices(&self) -> Result<Vec<SavedDevice>> {
        self.legacy_only()?;
        self.load_devices()
    }
    fn load_devices(&self) -> Result<Vec<SavedDevice>> {
        self.load_devices_where("", [])
    }
    fn load_devices_where<P: crate::storage::Params>(
        &self,
        suffix: &str,
        params: P,
    ) -> Result<Vec<SavedDevice>> {
        // All suffixes above are fixed SQL; values remain bound parameters.
        let sql = format!(
            "SELECT d.id, d.name, d.token_hash, d.revoked, b.client_id, b.grant_id, b.epoch, b.wire_pending, b.runtime_contract, b.access_mode, p.platform, a.alias FROM devices d LEFT JOIN device_bindings b ON b.device_id=d.id LEFT JOIN device_platforms p ON p.device_id=d.id LEFT JOIN device_aliases a ON a.device_id=d.id{suffix}"
        );
        let mut q = self.conn.prepare(&sql)?;
        let rows = q.query_map(params, |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (
                id,
                name,
                h,
                revoked,
                client,
                grant,
                epoch,
                pending,
                contract,
                mode,
                platform,
                alias,
            ) = row?;
            let binding = match (client, grant, epoch, pending, contract, mode) {
                (None, None, None, None, None, None) => None,
                (Some(client), Some(grant), Some(epoch), Some(pending), contract, Some(mode)) => {
                    let mode = match mode.as_str() {
                        "full_current_account_v1" => crate::wire::AccessMode::FullCurrentAccountV1,
                        "full_linux_root_v1" => crate::wire::AccessMode::FullLinuxRootV1,
                        _ => anyhow::bail!("invalid durable access mode"),
                    };
                    let grant_id: Uuid = grant.parse()?;
                    ensure!(
                        grant == grant_id.to_string(),
                        "noncanonical durable grant identity"
                    );
                    ensure!(
                        matches!(pending, 0 | 1),
                        "invalid durable wire pending marker"
                    );
                    Some(DeviceBinding::restored_mode(
                        client,
                        grant_id,
                        epoch.try_into()?,
                        pending == 1,
                        mode,
                        contract.as_deref(),
                    )?)
                }
                _ => anyhow::bail!("incomplete durable device binding"),
            };
            out.push(SavedDevice {
                id: id.parse()?,
                name,
                alias,
                hash: h
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid token hash"))?,
                revoked,
                binding,
                platform: platform.as_deref().and_then(DevicePlatform::parse),
            });
        }
        Ok(out)
    }

    // One account-scoped join for the MCP device-list projection; no group
    // name or membership is an authorization input.
    pub(crate) fn device_group_projection(
        &self,
        account: AccountId,
    ) -> Result<std::collections::HashMap<Uuid, (Uuid, String)>> {
        self.checked_tenant()?;
        let mut result = std::collections::HashMap::new();
        for row in self
            .conn
            .prepare(
                "SELECT m.device_id,g.id,g.name FROM device_group_members m
             JOIN device_groups g ON g.id=m.group_id AND g.account_id=m.account_id
             JOIN devices d ON d.id=m.device_id AND d.account_id=m.account_id AND d.revoked=0
             WHERE m.account_id=?1",
            )?
            .query_map([account.db()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
        {
            let (device, group, name) = row?;
            result.insert(Uuid::parse_str(&device)?, (Uuid::parse_str(&group)?, name));
        }
        Ok(result)
    }

    // Advisory owner scope inventory IDs only; never reads credentials.
    pub(crate) fn scope_draft_inventory(
        &self,
        account: AccountId,
    ) -> Result<crate::shared_scope_drafts::Inventory> {
        self.checked_tenant()?;
        let ids = self
            .conn
            .prepare("SELECT id FROM devices WHERE account_id=?1 AND revoked=0 ORDER BY id")?
            .query_map([account.db()], |r| {
                Ok(Uuid::parse_str(&r.get::<_, String>(0)?)?)
            })?
            .collect::<Result<Vec<_>>>()?;
        crate::shared_scope_drafts::Inventory::new(&self.device_groups(account)?, &ids)
    }

    pub(crate) fn device_groups(&self, account: AccountId) -> Result<crate::device_groups::Groups> {
        use crate::device_groups::{Group, Groups, Membership};
        self.checked_tenant()?;
        let tx = self.conn.unchecked_transaction()?;
        let mut groups = Vec::new();
        for row in tx
            .prepare("SELECT g.id,g.name,p.parent_id FROM device_groups g LEFT JOIN device_group_parents p ON p.group_id=g.id AND p.account_id=g.account_id WHERE g.account_id=?1 ORDER BY g.name_key,g.id")?
            .query_map([account.db()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
            })?
        {
            let (id, name, parent) = row?;
            groups.push(Group {
                id: Uuid::parse_str(&id)?,
                name,
                parent_id: parent.map(|v| Uuid::parse_str(&v)).transpose()?,
            });
        }
        let mut memberships = Vec::new();
        for row in tx.prepare("SELECT m.device_id,m.group_id FROM device_group_members m JOIN devices d ON d.id=m.device_id AND d.account_id=m.account_id AND d.revoked=0 WHERE m.account_id=?1 ORDER BY m.device_id")?
            .query_map([account.db()], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))? {
            let (device,group)=row?;
            memberships.push(Membership{device_id:Uuid::parse_str(&device)?,group_id:Uuid::parse_str(&group)?});
        }
        tx.commit()?;
        Ok(Groups {
            groups,
            memberships,
            tree_enabled: crate::device_groups::tree_enabled(),
        })
    }
    pub(crate) fn create_device_group(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        key: &str,
    ) -> Result<bool> {
        self.ensure_tenant_account(account)?;
        Ok(self.conn.execute("INSERT INTO device_groups(id,account_id,name,name_key) VALUES(?1,?2,?3,?4) ON CONFLICT(account_id,name_key) DO NOTHING",params![id.to_string(),account.db(),name,key])?==1)
    }
    // The old account-wide normalized name key remains intact for rolling compatibility.
    pub(crate) fn create_device_group_under(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        key: &str,
        parent: Uuid,
    ) -> Result<crate::device_groups::Change> {
        use crate::device_groups::Change;
        self.ensure_tenant_account(account)?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=?1 AND account_id=?2)",
            params![parent.to_string(), account.db()],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(Change::Missing);
        }
        if tx.execute("INSERT INTO device_groups(id,account_id,name,name_key) VALUES(?1,?2,?3,?4) ON CONFLICT(account_id,name_key) DO NOTHING", params![id.to_string(),account.db(),name,key])? != 1 { return Ok(Change::Duplicate); }
        tx.execute(
            "INSERT INTO device_group_parents(group_id,account_id,parent_id) VALUES(?1,?2,?3)",
            params![id.to_string(), account.db(), parent.to_string()],
        )?;
        tx.commit()?;
        Ok(Change::Updated)
    }
    pub(crate) fn move_device_group(
        &self,
        account: AccountId,
        id: Uuid,
        parent: Option<Uuid>,
    ) -> Result<crate::device_groups::Change> {
        use crate::device_groups::Change;
        self.checked_tenant()?;
        // SERIALIZABLE on PostgreSQL and BEGIN IMMEDIATE on SQLite: concurrent
        // inverse moves cannot each commit from stale ancestry snapshots.
        let tx = self.conn.unchecked_immediate_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=?1 AND account_id=?2)",
            params![id.to_string(), account.db()],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(Change::Missing);
        }
        if let Some(parent) = parent {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=?1 AND account_id=?2)",
                params![parent.to_string(), account.db()],
                |r| r.get(0),
            )?;
            if !exists {
                return Ok(Change::Missing);
            }
            let invalid: bool = tx.query_row("WITH RECURSIVE ancestors(id) AS (SELECT id FROM device_groups WHERE id=?1 AND account_id=?2 UNION SELECT p.parent_id FROM device_group_parents p JOIN ancestors a ON p.group_id=a.id WHERE p.account_id=?2) SELECT EXISTS(SELECT 1 FROM ancestors WHERE id=?3)",params![parent.to_string(),account.db(),id.to_string()],|r|r.get(0))?;
            if invalid {
                return Ok(Change::InvalidParent);
            }
            tx.execute("INSERT INTO device_group_parents(group_id,account_id,parent_id) VALUES(?1,?2,?3) ON CONFLICT(group_id) DO UPDATE SET parent_id=excluded.parent_id WHERE device_group_parents.account_id=excluded.account_id",params![id.to_string(),account.db(),parent.to_string()])?;
        } else {
            tx.execute(
                "DELETE FROM device_group_parents WHERE group_id=?1 AND account_id=?2",
                params![id.to_string(), account.db()],
            )?;
        }
        tx.commit()?;
        Ok(Change::Updated)
    }
    pub(crate) fn rename_device_group(
        &self,
        account: AccountId,
        id: Uuid,
        name: &str,
        key: &str,
    ) -> Result<crate::device_groups::Change> {
        use crate::device_groups::Change;
        self.checked_tenant()?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=?1 AND account_id=?2)",
            params![id.to_string(), account.db()],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(Change::Missing);
        }
        let duplicate:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM device_groups WHERE id<>?1 AND account_id=?2 AND name_key=?3)",params![id.to_string(),account.db(),key],|r|r.get(0))?;
        if duplicate {
            return Ok(Change::Duplicate);
        }
        ensure!(
            tx.execute(
                "UPDATE device_groups SET name=?3,name_key=?4 WHERE id=?1 AND account_id=?2",
                params![id.to_string(), account.db(), name, key]
            )? == 1,
            "device group vanished"
        );
        tx.commit()?;
        Ok(Change::Updated)
    }
    pub(crate) fn delete_device_group(&self, account: AccountId, id: Uuid) -> Result<bool> {
        self.checked_tenant()?;
        Ok(self.conn.execute(
            "DELETE FROM device_groups WHERE id=?1 AND account_id=?2 AND NOT EXISTS(SELECT 1 FROM device_group_parents WHERE parent_id=?1 AND account_id=?2)",
            params![id.to_string(), account.db()],
        )? == 1)
    }
    pub(crate) fn assign_device_group(
        &self,
        account: AccountId,
        device: Uuid,
        group: Option<Uuid>,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND account_id=?2 AND revoked=0)",
            params![device.to_string(), account.db()],
            |r| r.get(0),
        )?;
        if !active {
            return Ok(false);
        }
        if let Some(group) = group {
            let changed=tx.execute("INSERT INTO device_group_members(device_id,account_id,group_id) SELECT d.id,d.account_id,g.id FROM devices d JOIN device_groups g ON g.account_id=d.account_id WHERE d.id=?1 AND d.account_id=?2 AND d.revoked=0 AND g.id=?3 ON CONFLICT(device_id) DO UPDATE SET group_id=excluded.group_id WHERE device_group_members.account_id=excluded.account_id",params![device.to_string(),account.db(),group.to_string()])?;
            if changed != 1 {
                return Ok(false);
            }
        } else {
            tx.execute(
                "DELETE FROM device_group_members WHERE device_id=?1 AND account_id=?2",
                params![device.to_string(), account.db()],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn save_device_alias(
        &self,
        account: Option<AccountId>,
        id: Uuid,
        alias: Option<&str>,
    ) -> Result<bool> {
        let changed = match account {
            Some(account) => {
                self.checked_tenant()?;
                self.conn.execute(
                    "INSERT INTO device_aliases(device_id,alias) SELECT id,?1 FROM devices WHERE id=?2 AND account_id=?3 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET alias=excluded.alias",
                    params![alias, id.to_string(), account.db()],
                )?
            }
            None => {
                self.legacy_only()?;
                self.conn.execute(
                    "INSERT INTO device_aliases(device_id,alias) SELECT id,?1 FROM devices WHERE id=?2 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET alias=excluded.alias",
                    params![alias, id.to_string()],
                )?
            }
        };
        Ok(changed == 1)
    }

    pub(crate) fn save_device_platform(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        platform: DevicePlatform,
    ) -> Result<bool> {
        self.legacy_only()?;
        let changed = self.conn.execute(
            "INSERT INTO device_platforms(device_id,platform) SELECT ?1,?2 FROM devices WHERE id=?1 AND token_hash=?3 AND revoked=0 ON CONFLICT(device_id) DO UPDATE SET platform=excluded.platform",
            params![id.to_string(),platform.as_str(),token_hash.as_slice()],
        )?;
        Ok(changed == 1)
    }

    pub fn upsert(&self, id: Uuid, name: &str, hash: &[u8; 32], revoked: bool) -> Result<()> {
        self.legacy_only()?;
        self.conn.execute("INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=excluded.name, token_hash=excluded.token_hash, revoked=excluded.revoked",params![id.to_string(),name,hash.as_slice(),revoked])?;
        Ok(())
    }
    /// Full-mode enrollment atomically persists the new device, exact
    /// selected client binding and audit before issuing its credential.
    /// The pending marker cannot be cleared by this API.
    pub(crate) fn insert_full_pending(
        &self,
        id: Uuid,
        name: &str,
        hash: &[u8; 32],
        binding: &DeviceBinding,
        audit: &str,
    ) -> Result<()> {
        self.legacy_only()?;
        ensure!(
            binding.wire_pending(),
            "full pairing must remain wire pending"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO devices(id,name,token_hash,revoked) VALUES(?1,?2,?3,0)",
            params![id.to_string(), name, hash.as_slice()],
        )?;
        tx.execute("INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending,runtime_contract,access_mode) VALUES(?1,?2,?3,?4,1,?5,?6)", params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,binding.pending_contract(),binding.access_mode().as_str()])?;
        tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [audit])?;
        tx.commit()?;
        Ok(())
    }
    /// The exact same authenticated bound device and selected grant are
    /// committed after the typed native runtime ConfirmActive. A historical
    /// false pending marker without the explicit contract is not eligible.
    /// This records durable eligibility, never an online Connection.
    pub(crate) fn activate_full_runtime(
        &self,
        id: Uuid,
        token_hash: &[u8; 32],
        binding: &DeviceBinding,
        event: &str,
    ) -> Result<()> {
        self.legacy_only()?;
        ensure!(
            binding.wire_pending() || binding.runtime_activated(),
            "stale full runtime marker"
        );
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE device_bindings SET wire_pending=0, runtime_contract=?6 WHERE device_id=?1 AND client_id=?2 AND grant_id=?3 AND epoch=?4 AND access_mode=?7 AND ((wire_pending=1 AND runtime_contract IS ?8) OR (wire_pending=0 AND runtime_contract=?6)) AND EXISTS(SELECT 1 FROM devices d WHERE d.id=?1 AND d.token_hash=?5 AND d.revoked=0)",
            params![id.to_string(),binding.exact_client_id(),binding.grant_id().to_string(),i64::try_from(binding.epoch())?,token_hash.as_slice(),binding.runtime_contract(),binding.access_mode().as_str(),binding.pending_contract()],
        )?;
        ensure!(changed == 1, "durable full runtime authorization changed");
        tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        tx.commit()?;
        Ok(())
    }
    // Read the durable revocation state of the exact authenticated credential.
    // No update, token recovery, session or audit side effect.
    pub(crate) fn device_revoked(&self, id: Uuid, hash: &[u8; 32]) -> Result<Option<bool>> {
        self.legacy_only()?;
        use crate::storage::OptionalExtension;
        let revoked: Option<i64> = self
            .conn
            .query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2",
                params![id.to_string(), hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match revoked {
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            None => Ok(None),
            Some(_) => anyhow::bail!("invalid durable revocation marker"),
        }
    }

    /// A self-logout confirmation is issued only after durable revocation and
    /// its first audit record commit in the same transaction. A repeat with
    /// the exact original digest confirms the existing revoked row.
    pub(crate) fn revoke_self(&self, id: Uuid, hash: &[u8; 32], event: &str) -> Result<bool> {
        self.legacy_only()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE devices SET revoked=1 WHERE id=?1 AND token_hash=?2 AND revoked=0",
            params![id.to_string(), hash.as_slice()],
        )?;
        ensure!(changed <= 1, "unexpected self-revocation update count");
        if changed == 1 {
            tx.execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        } else {
            let revoked: bool = tx.query_row(
                "SELECT revoked FROM devices WHERE id=?1 AND token_hash=?2",
                params![id.to_string(), hash.as_slice()],
                |r| r.get(0),
            )?;
            ensure!(revoked, "self-revocation identity not confirmed in storage");
        }
        tx.commit()?;
        Ok(changed == 1)
    }
    pub fn append_audit(&self, event: &str) -> Result<()> {
        self.legacy_only()?;
        self.conn
            .execute("INSERT INTO audit(event_json) VALUES(?1)", [event])?;
        Ok(())
    }
    pub fn recent_audit(&self) -> Result<Vec<String>> {
        self.legacy_only()?;
        let mut q = self
            .conn
            .prepare("SELECT event_json FROM audit ORDER BY id DESC LIMIT 2048")?;
        let mut rows = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("load audit")?;
        rows.reverse();
        Ok(rows)
    }
    pub fn save_call(&self, c: &RecordedCall) -> Result<()> {
        self.legacy_only()?;
        let v = serde_json::to_string(c)?;
        ensure!(v.len() <= 2 * 1024 * 1024, "call record too large");
        self.conn.execute("INSERT INTO remote_calls(id,created,status,record_json) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET status=excluded.status,record_json=excluded.record_json",params![c.id.to_string(),c.created,c.status,v])?;
        Ok(())
    }
    pub fn calls(&self) -> Result<Vec<RecordedCall>> {
        self.legacy_only()?;
        let mut q = self
            .conn
            .prepare("SELECT record_json FROM remote_calls ORDER BY created DESC LIMIT 512")?;
        let rows = q.query_map([], |r| r.get::<_, String>(0))?;
        let mut v = vec![];
        for r in rows {
            v.push(serde_json::from_str(&r?)?);
        }
        Ok(v)
    }
    pub fn delete_call(&self, id: Uuid) -> Result<()> {
        self.legacy_only()?;
        self.conn
            .execute("DELETE FROM remote_calls WHERE id=?1", [id.to_string()])?;
        Ok(())
    }
    pub fn support_cases(&self) -> Result<Vec<Case>> {
        self.legacy_only()?;
        let mut q = self
            .conn
            .prepare("SELECT record_json FROM support_cases LIMIT 512")?;
        let mut out = vec![];
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }
    pub fn save_support_case(&self, c: &Case) -> Result<()> {
        self.legacy_only()?;
        self.conn.execute("INSERT INTO support_cases(id,record_json) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET record_json=excluded.record_json",params![c.id.to_string(),serde_json::to_string(c)?])?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod full_pending_transaction_tests {
    use super::*;
    #[test]
    fn full_pending_device_binding_audit_commit_atomically() {
        use std::os::unix::fs::DirBuilderExt;
        let temp = std::env::temp_dir().join(format!("aic-full-pair-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let db = Db::open(&temp.join("relay.sqlite")).unwrap();
        let binding = DeviceBinding::new("fixture-client".into(), Uuid::new_v4(), 1).unwrap();
        let id = Uuid::new_v4();
        let hash = [7_u8; 32];
        db.conn.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert!(
            db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
                .is_err()
        );
        assert!(db.devices().unwrap().is_empty());
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM device_bindings", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(db.recent_audit().unwrap().is_empty());
        db.conn.execute_batch("DROP TRIGGER fail_audit").unwrap();
        db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
            .unwrap();
        let rows = db.devices().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert!(rows[0].binding.as_ref().unwrap().wire_pending());
        assert_eq!(db.recent_audit().unwrap().len(), 1);
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn linux_root_binding_migration_mode_cas_and_old_marker_refusal() {
        use crate::wire::AccessMode;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let temp = std::env::temp_dir().join(format!("aic-root-binding-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let path = temp.join("relay.sqlite");
        let ordinary_id = Uuid::new_v4();
        let ordinary_grant = Uuid::new_v4();
        let hash = [7_u8; 32];
        {
            let old = Connection::open(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            old.execute_batch("CREATE TABLE devices(id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash BLOB NOT NULL CHECK(length(token_hash)=32), revoked INTEGER NOT NULL CHECK(revoked IN (0,1))); CREATE TABLE device_bindings(device_id TEXT PRIMARY KEY REFERENCES devices(id),client_id TEXT NOT NULL,grant_id TEXT NOT NULL UNIQUE,epoch INTEGER NOT NULL CHECK(epoch>0),wire_pending INTEGER NOT NULL DEFAULT 1 CHECK(wire_pending IN (0,1)),runtime_contract TEXT);").unwrap();
            old.execute(
                "INSERT INTO devices VALUES(?1,'old',?2,0)",
                params![ordinary_id.to_string(), hash.as_slice()],
            )
            .unwrap();
            old.execute("INSERT INTO device_bindings VALUES(?1,'fixture-old-client',?2,1,0,'os_user_native_v1')",params![ordinary_id.to_string(),ordinary_grant.to_string()]).unwrap();
        }
        let db = Db::open(&path).unwrap();
        let saved = db.devices().unwrap();
        let ordinary = saved[0].binding.clone().unwrap();
        assert_eq!(ordinary.access_mode(), AccessMode::FullCurrentAccountV1);
        assert!(ordinary.runtime_activated());
        assert_eq!(ordinary.grant_id(), ordinary_grant);
        let id = Uuid::new_v4();
        let grant = Uuid::new_v4();
        let root = DeviceBinding::new_mode(
            "fixture-client".into(),
            grant,
            1,
            AccessMode::FullLinuxRootV1,
        )
        .unwrap();
        db.insert_full_pending(id, "root-labelled", &hash, &root, "{}")
            .unwrap();
        let restore = || {
            db.devices()
                .unwrap()
                .into_iter()
                .find(|r| r.id == id)
                .unwrap()
                .binding
                .unwrap()
        };
        assert!(restore().wire_pending());
        assert_eq!(restore().access_grant(), root.access_grant());
        assert!(
            DeviceBinding::restored_runtime(
                "fixture-client".into(),
                grant,
                1,
                true,
                root.pending_contract()
            )
            .is_err()
        );
        let wrong = DeviceBinding::new("fixture-client".into(), grant, 1).unwrap();
        assert!(db.activate_full_runtime(id, &hash, &wrong, "{}").is_err());
        db.activate_full_runtime(id, &hash, &root, "{}").unwrap();
        assert!(restore().runtime_activated());
        assert_eq!(restore().runtime_contract(), "linux_root_native_v1");
        assert!(
            DeviceBinding::restored_runtime(
                "fixture-client".into(),
                grant,
                1,
                false,
                Some(root.runtime_contract())
            )
            .is_err()
        );
        assert!(db.activate_full_runtime(id, &hash, &wrong, "{}").is_err());
        drop(db);
        let db = Db::open(&path).unwrap();
        let restored = db
            .devices()
            .unwrap()
            .into_iter()
            .find(|r| r.id == id)
            .unwrap()
            .binding
            .unwrap();
        assert_eq!(restored.access_grant(), root.access_grant());
        assert!(restored.runtime_activated());
        db.upsert(id, "root-labelled", &hash, true).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &restored, "{}")
                .is_err()
        );
        db.conn.execute("UPDATE device_bindings SET runtime_contract='os_user_native_v1' WHERE device_id=?1",[id.to_string()]).unwrap();
        assert!(db.devices().is_err());
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn full_runtime_activation_exact_cas_and_audit_rollback() {
        use std::os::unix::fs::DirBuilderExt;
        let temp = std::env::temp_dir().join(format!("aic-full-runtime-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&temp)
            .unwrap();
        let db = Db::open(&temp.join("relay.sqlite")).unwrap();
        let grant = Uuid::new_v4();
        let binding = DeviceBinding::new("fixture-client".into(), grant, 1).unwrap();
        let id = Uuid::new_v4();
        let hash = [7_u8; 32];
        db.insert_full_pending(id, "fixture", &hash, &binding, "{}")
            .unwrap();
        assert!(
            db.activate_full_runtime(id, &[8; 32], &binding, "{}")
                .is_err()
        );
        let stale = DeviceBinding::new("fixture-client".into(), grant, 2).unwrap();
        assert!(db.activate_full_runtime(id, &hash, &stale, "{}").is_err());
        let wrong_client = DeviceBinding::new("fixture-other".into(), grant, 1).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &wrong_client, "{}")
                .is_err()
        );
        db.conn.execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        assert!(db.activate_full_runtime(id, &hash, &binding, "{}").is_err());
        assert!(
            db.devices().unwrap()[0]
                .binding
                .as_ref()
                .unwrap()
                .wire_pending()
        );
        assert!(
            !db.devices().unwrap()[0]
                .binding
                .as_ref()
                .unwrap()
                .runtime_activated()
        );
        assert_eq!(db.recent_audit().unwrap().len(), 1);
        db.conn.execute_batch("DROP TRIGGER fail_audit").unwrap();
        db.activate_full_runtime(id, &hash, &binding, "{}").unwrap();
        let restored = db.devices().unwrap()[0].binding.clone().unwrap();
        assert!(!restored.wire_pending() && restored.runtime_activated());
        db.activate_full_runtime(id, &hash, &restored, "{}")
            .unwrap();
        assert_eq!(db.recent_audit().unwrap().len(), 3);
        db.upsert(id, "fixture", &hash, true).unwrap();
        assert!(
            db.activate_full_runtime(id, &hash, &restored, "{}")
                .is_err()
        );
        assert_eq!(db.recent_audit().unwrap().len(), 3);
        db.conn
            .execute(
                "UPDATE device_bindings SET runtime_contract='fake' WHERE device_id=?1",
                [id.to_string()],
            )
            .unwrap();
        assert!(db.devices().is_err());
        db.conn
            .execute(
                "UPDATE device_bindings SET runtime_contract=NULL WHERE device_id=?1",
                [id.to_string()],
            )
            .unwrap();
        let historical = db.devices().unwrap()[0].binding.clone().unwrap();
        assert!(!historical.wire_pending() && !historical.runtime_activated());
        assert!(
            db.activate_full_runtime(id, &hash, &historical, "{}")
                .is_err()
        );
        drop(db);
        std::fs::remove_dir_all(temp).unwrap();
    }
}

#[cfg(test)]
mod shared_browser_metadata_tests {
    use super::*;
    use crate::{oauth_db::AuthDb, wire::AccessMode};
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn exact_durable_shared_metadata_is_public_only() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("aic-shared-browser-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let legacy = LegacyConfig {
            auth_identity: &[1; 32],
            relay_identity: &[2; 32],
            session_binding: &[3; 32],
            oidc_issuer: "https://oidc.example.invalid",
            oidc_subject: "owner",
            oauth_subject: "owner",
            static_client: "fixture-client",
            static_redirect: "http://127.0.0.1:7777/callback",
        };
        let (mut auth, prep) =
            AuthDb::open_tenant_prepare(&dir.join("auth.sqlite"), &legacy, 1000)?;
        let (mut db, marker) = Db::open_tenant_prepare(&dir.join("relay.sqlite"), &prep, &legacy)?;
        let ready = auth.finish_tenant(&db, &prep, &marker, &legacy)?;
        db.set_tenant_ready(&ready)?;
        let owner = ready.legacy_account();
        let foreign = AccountId::new();
        let id = Uuid::new_v4();
        let hash = [23; 32];
        let mut binding =
            DeviceBinding::new_account_mode(Uuid::new_v4(), 1, AccessMode::FullCurrentAccountV1)?;
        let grant = binding.access_grant().context("fixture grant missing")?;
        db.tenant_insert_full_pending(owner, id, "private-hostname", &hash, &binding, "{}")?;
        assert!(db.tenant_shared_public_device(owner, id, &grant)?.is_none());
        binding.mark_runtime_activated();
        db.tenant_activate_full_runtime(owner, id, &hash, &binding, "{}")?;
        assert!(db.tenant_save_device_platform(owner, id, &hash, DevicePlatform::Linux)?);
        db.save_device_alias(Some(owner), id, Some("Public alias"))?;
        assert_eq!(
            db.tenant_shared_public_device(owner, id, &grant)?,
            Some(("Public alias".into(), Some(DevicePlatform::Linux)))
        );
        assert!(
            db.tenant_shared_public_device(foreign, id, &grant)?
                .is_none()
        );
        assert!(
            db.tenant_shared_public_device(owner, Uuid::new_v4(), &grant)?
                .is_none()
        );
        let changed =
            DeviceBinding::new_account_mode(Uuid::new_v4(), 1, AccessMode::FullCurrentAccountV1)?
                .access_grant()
                .context("changed fixture grant missing")?;
        assert!(
            db.tenant_shared_public_device(owner, id, &changed)?
                .is_none()
        );
        assert_eq!(
            db.tenant_device_credential_status(id, &hash)?,
            Some((owner, false))
        );
        assert!(db.tenant_device_credential_status(id, &[99; 32])?.is_none());
        assert!(
            db.tenant_device_credential_status(Uuid::new_v4(), &hash)?
                .is_none()
        );
        assert!(db.tenant_revoke_self(owner, id, &hash, "{}")?);
        assert_eq!(
            db.tenant_device_credential_status(id, &hash)?,
            Some((owner, true))
        );
        assert!(!db.tenant_revoke_self(owner, id, &hash, "{}")?);
        assert!(db.tenant_shared_public_device(owner, id, &grant)?.is_none());
        Ok(())
    }
}
