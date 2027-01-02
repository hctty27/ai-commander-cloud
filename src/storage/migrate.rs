//! Offline-only transport of the two existing SQLite stores into an empty,
//! dedicated PostgreSQL database. Both schemas commit together or not at all.
//! No plaintext credential/token material is printed or exported to disk.
use super::pg::{Param, PostgresConfig, Schema, row_values};
use anyhow::{Context, Result, ensure};
use postgres::{Transaction, types::ToSql};
use rusqlite::{Connection, OpenFlags, types::Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

const AUTH: &[(&str, &[&str])] = &[
    ("auth_identity", &["id", "identity"]),
    ("account_credential_schema", &["id", "version"]),
    ("local_accounts", &["id", "created", "auth_version"]),
    ("operator_disabled_accounts", &["account_id", "disabled_at"]),
    (
        "operator_sessions",
        &["digest", "csrf", "generation", "expires"],
    ),
    ("operator_login_budget", &["id", "window_start", "attempts"]),
    (
        "operator_audit",
        &[
            "id",
            "created",
            "action",
            "account_id",
            "reason",
            "before_json",
            "after_json",
        ],
    ),
    ("auth_clients", &["id", "record_json"]),
    (
        "oauth_client_aliases",
        &[
            "account_id",
            "client_id",
            "family_selector",
            "alias",
            "expires",
        ],
    ),
    (
        "tenant_oidc_identities",
        &["issuer", "subject", "account_id"],
    ),
    ("tenant_oauth_subjects", &["subject", "account_id"]),
    (
        "tenant_auth_migration",
        &[
            "id",
            "version",
            "phase",
            "legacy_account",
            "config_digest",
            "old_identity",
            "legacy_session_binding",
            "legacy_oauth_subject",
            "static_client",
            "static_redirect",
        ],
    ),
    (
        "auth_tokens",
        &[
            "kind",
            "hash",
            "family",
            "expires",
            "client_id",
            "redirect_uri",
            "account_id",
            "oauth_subject",
        ],
    ),
    (
        "browser_sessions",
        &["hash", "binding", "csrf", "expires", "account_id"],
    ),
    (
        "local_account_mail",
        &["email", "account_id", "verified", "password_phc"],
    ),
    (
        "local_account_challenges",
        &[
            "id",
            "token_hash",
            "purpose",
            "email",
            "account_id",
            "auth_version",
            "created",
            "expires",
        ],
    ),
    (
        "local_account_sessions",
        &[
            "token_hash",
            "account_id",
            "auth_version",
            "csrf",
            "created",
            "expires",
        ],
    ),
    (
        "local_account_limits",
        &["bucket", "subject", "window", "n", "expires"],
    ),
    (
        "shared_spaces",
        &["id", "owner_account_id", "name", "created", "epoch"],
    ),
    (
        "shared_space_members",
        &["space_id", "account_id", "joined", "epoch"],
    ),
    (
        "shared_space_scope_drafts",
        &[
            "space_id",
            "target_account_id",
            "target_epoch",
            "revision",
            "rule_json",
            "updated",
        ],
    ),
    ("shared_space_scope_mode", &["id", "activated"]),
    (
        "shared_space_scoped_owner_slots",
        &["owner_account_id", "space_id"],
    ),
    (
        "shared_space_scoped_pool",
        &["space_id", "owner_account_id", "device_id", "share_epoch"],
    ),
    (
        "shared_space_scoped_instances",
        &[
            "instance_epoch",
            "space_id",
            "owner_account_id",
            "device_id",
            "share_epoch",
            "member_account_id",
            "membership_epoch",
            "receipt_json",
            "created",
            "revoked",
        ],
    ),
    (
        "shared_space_invites",
        &[
            "token_hash",
            "space_id",
            "email",
            "created",
            "expires",
            "consumed",
            "revoked",
        ],
    ),
    (
        "shared_space_device_requests",
        &[
            "space_id",
            "device_id",
            "owner_account_id",
            "share_epoch",
            "created",
            "revoked",
        ],
    ),
    (
        "shared_space_device_audit",
        &[
            "id",
            "space_id",
            "device_id",
            "actor_account_id",
            "share_epoch",
            "action",
            "created",
        ],
    ),
    (
        "shared_space_device_consents",
        &["share_epoch", "receipt_id", "receipt_json", "activated"],
    ),
    (
        "shared_space_consent_audit",
        &[
            "id",
            "space_id",
            "device_id",
            "actor_account_id",
            "share_epoch",
            "action",
            "created",
        ],
    ),
    (
        "shared_space_oidc_mail",
        &["issuer", "subject", "account_id", "email", "verified"],
    ),
    (
        "shared_space_member_revocations",
        &["space_id", "account_id", "revoked_revision"],
    ),
    ("shared_space_invitation_clock", &["space_id", "revision"]),
    (
        "shared_space_invitation_order",
        &["token_hash", "space_id", "revision"],
    ),
    (
        "shared_space_device_revocations",
        &[
            "share_epoch",
            "space_id",
            "device_id",
            "owner_account_id",
            "space_name",
            "receipt_json",
            "created",
        ],
    ),
    (
        "shared_space_member_runtime_revocations",
        &[
            "share_epoch",
            "space_id",
            "device_id",
            "owner_account_id",
            "member_account_id",
            "member_epoch",
            "receipt_json",
            "created",
        ],
    ),
    (
        "shared_space_revoked_consents",
        &[
            "share_epoch",
            "space_id",
            "device_id",
            "owner_account_id",
            "receipt_json",
            "revoked",
        ],
    ),
    (
        "shared_space_deletions",
        &["space_id", "actor_account_id", "deleted"],
    ),
    (
        "shared_space_lifecycle_audit",
        &[
            "id",
            "space_id",
            "actor_account_id",
            "action",
            "previous_name",
            "new_name",
            "created",
        ],
    ),
    (
        "shared_space_runtime_audit",
        &[
            "id",
            "space_id",
            "device_id",
            "actor_account_id",
            "share_epoch",
            "member_epoch",
            "lease_id",
            "call_id",
            "client_digest",
            "oauth_family_id",
            "tool",
            "outcome",
            "created",
        ],
    ),
    (
        "device_memory_context_windows",
        &["account_id", "family_id", "device_id", "expires"],
    ),
    (
        "device_memory_auto_windows",
        &["account_id", "device_id", "expires"],
    ),
    (
        "device_memory_auto_facts",
        &["account_id", "device_id", "path_digest"],
    ),
    (
        "device_memory_settings",
        &["account_id", "enabled", "entitled", "revision"],
    ),
    (
        "device_memory_collections",
        &["account_id", "device_id", "revision", "updated"],
    ),
    (
        "device_memory_entries",
        &[
            "account_id",
            "device_id",
            "id",
            "title",
            "content",
            "probe_json",
            "probe_path",
            "probe_client",
            "probe_family",
            "probe_space",
            "probe_due",
            "probe_claim",
            "check_state",
            "checked",
            "updated",
        ],
    ),
    (
        "shared_space_audit",
        &[
            "id",
            "space_id",
            "actor_account_id",
            "target_account_id",
            "action",
            "created",
        ],
    ),
];
const RELAY: &[(&str, &[&str])] = &[
    ("relay_identity", &["id", "identity"]),
    ("tenant_owners", &["account_id"]),
    (
        "tenant_relay_migration",
        &[
            "id",
            "version",
            "legacy_account",
            "config_digest",
            "old_identity",
        ],
    ),
    (
        "devices",
        &["id", "name", "token_hash", "revoked", "account_id"],
    ),
    (
        "device_bindings",
        &[
            "device_id",
            "client_id",
            "grant_id",
            "epoch",
            "wire_pending",
            "runtime_contract",
            "access_mode",
        ],
    ),
    ("device_platforms", &["device_id", "platform"]),
    ("device_aliases", &["device_id", "alias"]),
    ("device_groups", &["id", "account_id", "name", "name_key"]),
    (
        "device_group_parents",
        &["group_id", "account_id", "parent_id"],
    ),
    (
        "device_group_members",
        &["device_id", "account_id", "group_id"],
    ),
    (
        "remote_calls",
        &[
            "id",
            "created",
            "status",
            "record_json",
            "account_id",
            "device_id",
        ],
    ),
    ("audit", &["id", "event_json", "account_id"]),
    ("support_cases", &["id", "record_json", "account_id"]),
    ("tenant_system_audit", &["id", "event_json"]),
    (
        "operator_audit",
        &[
            "id",
            "created",
            "action",
            "account_id",
            "reason",
            "before_json",
            "after_json",
        ],
    ),
    (
        "abuse_accounts",
        &[
            "account_id",
            "suspended",
            "next_ms",
            "admitted",
            "throttled",
            "updated_at",
            "last_admitted",
        ],
    ),
    ("account_usage_limits", &["account_id", "monthly_limit"]),
    (
        "account_membership",
        &["account_id", "plan", "expires_at", "revision"],
    ),
    (
        "membership_config",
        &[
            "id",
            "active",
            "free_monthly_limit",
            "pro_price_display",
            "revision",
        ],
    ),
    (
        "account_usage_bonuses",
        &["account_id", "period_start", "bonus_calls"],
    ),
    (
        "account_usage_periods",
        &[
            "account_id",
            "period_start",
            "period_end",
            "used",
            "reserved",
        ],
    ),
    (
        "account_usage_reservations",
        &["id", "account_id", "period_start"],
    ),
];
fn locked_source(path: &Path) -> Result<(File, Connection)> {
    let parent = path.parent().context("SQLite source parent missing")?;
    let pm = std::fs::symlink_metadata(parent)?;
    ensure!(
        path.is_absolute()
            && parent.canonicalize()? == parent
            && pm.is_dir()
            && pm.uid() == unsafe { libc::geteuid() }
            && pm.permissions().mode() & 0o077 == 0,
        "SQLite source requires an exact private owner directory"
    );
    let before = std::fs::symlink_metadata(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.permissions().mode() & 0o077 == 0
            && meta.nlink() == 1
            && meta.dev() == before.dev()
            && meta.ino() == before.ino(),
        "SQLite source must be an exact private regular file"
    );
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "SQLite store still in use; stop Cloud before migration"
    );
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.execute_batch("PRAGMA query_only=ON; BEGIN;")?;
    ensure!(
        c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? == "ok",
        "SQLite integrity check failed"
    );
    ensure!(
        !c.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "SQLite foreign key check failed"
    );
    Ok((file, c))
}
fn marker(c: &Connection, auth: bool) -> Result<(String, Vec<u8>)> {
    let sql = if auth {
        "SELECT legacy_account,config_digest FROM tenant_auth_migration WHERE id=1 AND version=2 AND phase='ready'"
    } else {
        "SELECT legacy_account,config_digest FROM tenant_relay_migration WHERE id=1 AND version=2"
    };
    Ok(c.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?)
}
fn table_set(c: &Connection, tables: &[(&str, &[&str])], relay: bool) -> Result<()> {
    let mut actual=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    actual.sort();
    let mut expected: Vec<_> = tables.iter().map(|t| t.0.to_owned()).collect();
    expected.sort();
    if !actual.iter().any(|v| v.starts_with("operator_")) {
        expected.retain(|v| !v.starts_with("operator_"));
    }
    if !relay {
        for table in [
            "device_memory_context_windows",
            "device_memory_auto_windows",
            "device_memory_auto_facts",
        ] {
            if !actual.iter().any(|v| v == table) {
                expected.retain(|v| v != table);
            }
        }
    }
    if !relay && !actual.iter().any(|v| v.starts_with("device_memory_")) {
        expected.retain(|v| !v.starts_with("device_memory_"));
    }
    if !relay && !actual.iter().any(|v| v == "oauth_client_aliases") {
        expected.retain(|v| v != "oauth_client_aliases");
    }
    if relay
        && !actual
            .iter()
            .any(|v| v == "device_groups" || v == "device_group_members")
    {
        expected.retain(|v| v != "device_groups" && v != "device_group_members");
    }
    if relay && !actual.iter().any(|v| v == "device_group_parents") {
        expected.retain(|v| v != "device_group_parents");
    }
    if relay && !actual.iter().any(|v| v == "abuse_accounts") {
        expected.retain(|v| v != "abuse_accounts");
    }
    if relay
        && !actual.iter().any(|v| {
            matches!(
                v.as_str(),
                "account_membership" | "membership_config" | "account_usage_bonuses"
            )
        })
    {
        expected.retain(|v| {
            !matches!(
                v.as_str(),
                "account_membership" | "membership_config" | "account_usage_bonuses"
            )
        });
    }
    if relay && !actual.iter().any(|v| v.starts_with("account_usage_")) {
        expected.retain(|v| !v.starts_with("account_usage_"));
    }
    if !relay && !actual.iter().any(|v| v.starts_with("shared_space")) {
        expected.retain(|v| !v.starts_with("shared_space"));
    } else if !relay {
        for table in [
            "shared_space_scope_mode",
            "shared_space_scoped_owner_slots",
            "shared_space_scoped_pool",
            "shared_space_scoped_instances",
        ] {
            if !actual.iter().any(|v| v == table) {
                expected.retain(|v| v != table);
            }
        }
        if !actual.iter().any(|v| v == "shared_space_scope_drafts") {
            expected.retain(|v| v != "shared_space_scope_drafts");
        }
        if !actual.iter().any(|v| v == "shared_space_revoked_consents") {
            expected.retain(|v| v != "shared_space_revoked_consents");
        }
        if !actual.iter().any(|v| v == "shared_space_lifecycle_audit") {
            expected.retain(|v| v != "shared_space_lifecycle_audit");
        }
        if !actual.iter().any(|v| v == "shared_space_deletions") {
            expected.retain(|v| v != "shared_space_deletions");
        }
        if !actual
            .iter()
            .any(|v| v == "shared_space_member_runtime_revocations")
        {
            expected.retain(|v| v != "shared_space_member_runtime_revocations");
        }
        if !actual.iter().any(|v| v == "shared_space_runtime_audit") {
            expected.retain(|v| v != "shared_space_runtime_audit");
        }
        if !actual
            .iter()
            .any(|v| v == "shared_space_device_revocations")
        {
            expected.retain(|v| v != "shared_space_device_revocations");
        }
        if !actual.iter().any(|v| {
            matches!(
                v.as_str(),
                "shared_space_oidc_mail"
                    | "shared_space_member_revocations"
                    | "shared_space_invitation_clock"
                    | "shared_space_invitation_order"
            )
        }) {
            expected.retain(|v| {
                !matches!(
                    v.as_str(),
                    "shared_space_oidc_mail"
                        | "shared_space_member_revocations"
                        | "shared_space_invitation_clock"
                        | "shared_space_invitation_order"
                )
            });
        }
        if !actual.iter().any(|v| v.starts_with("shared_space_device_")) {
            expected.retain(|v| {
                !v.starts_with("shared_space_device_") && v != "shared_space_consent_audit"
            });
        } else if !actual
            .iter()
            .any(|v| v == "shared_space_device_consents" || v == "shared_space_consent_audit")
        {
            expected.retain(|v| {
                v != "shared_space_device_consents" && v != "shared_space_consent_audit"
            });
        }
    }
    ensure!(actual == expected, "unsupported/missing SQLite tables");
    if relay {
        let invalid:i64=c.query_row("SELECT count(*) FROM sqlite_sequence WHERE name NOT IN ('audit','tenant_system_audit')",[],|r|r.get(0))?;
        ensure!(invalid == 0, "unrecognized SQLite sequences");
    }
    Ok(())
}
fn owned_rows(c: &Connection, auth: bool) -> Result<()> {
    let checks: &[&str] = if auth {
        &[
            "SELECT count(*) FROM auth_tokens t LEFT JOIN tenant_oauth_subjects s ON t.oauth_subject=s.subject AND t.account_id=s.account_id WHERE t.account_id IS NULL OR s.subject IS NULL",
            "SELECT count(*) FROM browser_sessions b LEFT JOIN local_accounts a ON b.account_id=a.id WHERE a.id IS NULL",
        ]
    } else {
        &[
            "SELECT count(*) FROM devices d LEFT JOIN tenant_owners o ON d.account_id=o.account_id WHERE o.account_id IS NULL",
            "SELECT count(*) FROM remote_calls c LEFT JOIN devices d ON d.id=c.device_id AND d.account_id=c.account_id WHERE d.id IS NULL OR json_extract(c.record_json,'$.device') IS NOT c.device_id",
            "SELECT count(*) FROM audit a LEFT JOIN tenant_owners o ON a.account_id=o.account_id WHERE o.account_id IS NULL",
            "SELECT count(*) FROM support_cases c LEFT JOIN tenant_owners o ON c.account_id=o.account_id WHERE o.account_id IS NULL",
        ]
    };
    for q in checks {
        ensure!(
            c.query_row(q, [], |r| r.get::<_, i64>(0))? == 0,
            "unowned SQLite record"
        );
    }
    if auth
        && c.prepare(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='shared_space_oidc_mail'",
        )?
        .exists([])?
    {
        ensure!(
            c.query_row(
                "SELECT count(*) FROM shared_space_oidc_mail p
                 LEFT JOIN tenant_oidc_identities i ON i.issuer=p.issuer AND i.subject=p.subject AND i.account_id=p.account_id
                 WHERE i.account_id IS NULL OR p.verified<=0",
                [], |r| r.get::<_,i64>(0)
            )? == 0,
            "OIDC shared invitation proof account mismatch"
        );
    }
    Ok(())
}
fn row_hash(values: &[Value]) -> [u8; 32] {
    let mut h = Sha256::new();
    for v in values {
        match v {
            Value::Null => h.update([0]),
            Value::Integer(x) => {
                h.update([1]);
                h.update(x.to_be_bytes());
            }
            Value::Real(x) => {
                h.update([2]);
                h.update(x.to_bits().to_be_bytes());
            }
            Value::Text(x) => {
                h.update([3]);
                h.update((x.len() as u64).to_be_bytes());
                h.update(x.as_bytes());
            }
            Value::Blob(x) => {
                h.update([4]);
                h.update((x.len() as u64).to_be_bytes());
                h.update(x);
            }
        }
    }
    h.finalize().into()
}
fn transfer(
    tx: &mut Transaction<'_>,
    source: &Connection,
    table: &str,
    cols: &[&str],
) -> Result<usize> {
    let names = source
        .prepare(&format!("PRAGMA table_info(\"{table}\")"))?
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(
        names.len() == cols.len() && cols.iter().all(|x| names.iter().any(|n| n == x)),
        "unexpected columns in {table}"
    );
    let list = cols
        .iter()
        .map(|x| format!("\"{x}\""))
        .collect::<Vec<_>>()
        .join(",");
    let query = format!("SELECT {list} FROM \"{table}\"");
    let bind = (1..=cols.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(",");
    let insert = tx.prepare(&format!("INSERT INTO \"{table}\"({list}) VALUES({bind})"))?;
    let mut hashes = Vec::new();
    let mut st = source.prepare(&query)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let values = (0..cols.len())
            .map(|i| row.get::<_, Value>(i))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        hashes.push(row_hash(&values));
        let values: Vec<_> = values.into_iter().map(Param).collect();
        let args: Vec<&(dyn ToSql + Sync)> = values.iter().map(|v| v as _).collect();
        ensure!(
            tx.execute(&insert, &args)? == 1,
            "insert count mismatch in {table}"
        );
    }
    let mut actual: Vec<_> = tx
        .query(&query, &[])?
        .iter()
        .map(|r| row_values(r).map(|v| row_hash(&v)))
        .collect::<Result<_>>()?;
    hashes.sort_unstable();
    actual.sort_unstable();
    ensure!(
        actual == hashes,
        "row content verification failed in {table}"
    );
    Ok(hashes.len())
}
fn validate_family_selectors(source: &Connection) -> Result<()> {
    let mut stmt = source.prepare(
        "SELECT kind,family,family_selector FROM auth_tokens WHERE family_selector IS NOT NULL",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let kind: i64 = row.get(0)?;
        let family: String = row.get(1)?;
        let selector: String = row.get(2)?;
        ensure!(
            kind == 1
                && family
                    .parse::<uuid::Uuid>()
                    .ok()
                    .map(crate::oauth_db::sql_family_selector)
                    .as_ref()
                    == Some(&selector),
            "invalid derived OAuth family selector"
        );
    }
    Ok(())
}

#[cfg(test)]
mod selector_migration_tests {
    use super::*;

    #[test]
    fn legacy_usage_schema_without_membership_is_accepted_but_partial_is_denied() -> Result<()> {
        let source = Connection::open_in_memory()?;
        let tables = &[
            ("audit", &[][..]),
            ("account_usage_limits", &[][..]),
            ("account_membership", &[][..]),
            ("membership_config", &[][..]),
            ("account_usage_bonuses", &[][..]),
        ];
        source.execute_batch("CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT); CREATE TABLE account_usage_limits(x INTEGER)")?;
        table_set(&source, tables, true)?;
        source.execute_batch("CREATE TABLE account_membership(x INTEGER)")?;
        assert!(table_set(&source, tables, true).is_err());
        source.execute_batch("CREATE TABLE membership_config(x INTEGER); CREATE TABLE account_usage_bonuses(x INTEGER)")?;
        table_set(&source, tables, true)?;
        Ok(())
    }
    #[test]
    fn derived_selector_nullable_only_refresh_and_exact() -> Result<()> {
        let source = Connection::open_in_memory()?;
        source.execute_batch(
            "CREATE TABLE auth_tokens(kind INTEGER,family TEXT,family_selector TEXT)",
        )?;
        let family = uuid::Uuid::new_v4();
        let selector = crate::oauth_db::sql_family_selector(family);
        let family = family.to_string();
        for kind in 0..=2i64 {
            source.execute(
                "INSERT INTO auth_tokens VALUES(?1,?2,NULL)",
                rusqlite::params![kind, family],
            )?;
        }
        source.execute(
            "INSERT INTO auth_tokens VALUES(1,?1,?2)",
            rusqlite::params![family, selector],
        )?;
        validate_family_selectors(&source)?;
        for kind in [0i64, 2] {
            source.execute(
                "INSERT INTO auth_tokens VALUES(?1,?2,?3)",
                rusqlite::params![kind, family, selector],
            )?;
            assert!(validate_family_selectors(&source).is_err());
            source.execute(
                "DELETE FROM auth_tokens WHERE kind=?1 AND family_selector IS NOT NULL",
                [kind],
            )?;
        }
        source.execute("INSERT INTO auth_tokens VALUES(1,?1,'wrong')", [&family])?;
        assert!(validate_family_selectors(&source).is_err());
        Ok(())
    }
}

fn schema(tx: &mut Transaction<'_>, s: Schema, source: &Connection) -> Result<()> {
    tx.batch_execute(&format!(
        "CREATE SCHEMA {}; SET LOCAL search_path TO {}, pg_catalog;",
        s.name(),
        s.name()
    ))?;
    let (tables, ddl, triggers) = match s {
        Schema::Auth => (
            AUTH,
            vec![
                include_str!("sql/auth_base.sql"),
                include_str!("sql/auth_client_column.sql"),
                include_str!("sql/auth_redirect_column.sql"),
                include_str!("sql/auth_clients_sessions.sql"),
                include_str!("sql/tenant_account_base.sql"),
                include_str!("sql/tenant_auth_tables.sql"),
                include_str!("sql/account_schema.sql"),
                include_str!("sql/shared_spaces.sql"),
                include_str!("sql/shared_space_scope_drafts.sql"),
                include_str!("sql/shared_space_scope_mode.sql"),
                include_str!("sql/shared_space_scoped_static.sql"),
                include_str!("sql/oauth_client_aliases.sql"),
                crate::device_memory::SCHEMA,
                crate::operator_admin_store::AUTH_SCHEMA,
                crate::operator_admin_store::RELAY_SCHEMA,
                "DELETE FROM account_credential_schema;",
            ],
            include_str!("sql/tenant_auth_constraints.sql"),
        ),
        Schema::Relay => (
            RELAY,
            vec![
                include_str!("sql/relay_base.sql"),
                include_str!("sql/relay_identity.sql"),
                include_str!("sql/relay_bindings.sql"),
                include_str!("sql/device_platforms.sql"),
                include_str!("sql/device_aliases.sql"),
                include_str!("sql/tenant_relay_tables.sql"),
                include_str!("sql/device_groups.sql"),
                include_str!("sql/account_usage.sql"),
                crate::operator_admin_store::RELAY_SCHEMA,
                crate::membership::SCHEMA,
                crate::abuse::SCHEMA,
            ],
            include_str!("sql/tenant_relay_constraints.sql"),
        ),
    };
    for sql in ddl {
        tx.batch_execute(sql)?;
    }
    for (table, cols) in tables {
        if (matches!(
            *table,
            "device_groups" | "device_group_members" | "device_group_parents"
        ) || table.starts_with("account_usage_")
            || matches!(*table, "account_membership" | "membership_config")
            || *table == "abuse_accounts"
            || table.starts_with("shared_space")
            || table.starts_with("device_memory_")
            || table.starts_with("operator_")
            || *table == "oauth_client_aliases")
            && !source
                .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1")?
                .exists([*table])?
        {
            continue;
        }
        if *table == "membership_config" {
            tx.batch_execute("DELETE FROM membership_config")?;
        }
        let mut cols = cols.to_vec();
        if *table == "auth_tokens"
            && source
                .prepare(
                    "SELECT 1 FROM pragma_table_info('auth_tokens') WHERE name='family_selector'",
                )?
                .exists([])?
        {
            validate_family_selectors(source)?;
            tx.batch_execute("ALTER TABLE auth_tokens ADD COLUMN family_selector TEXT")?;
            cols.push("family_selector");
        }
        if *table == "operator_login_budget" {
            tx.batch_execute("DELETE FROM operator_login_budget")?;
        }
        let n = transfer(tx, source, table, &cols)?;
        println!("Verified {}.{}: {} rows", s.name(), table, n);
    }
    if matches!(s, Schema::Relay) {
        for table in ["audit", "tenant_system_audit"] {
            let seq: Option<i64> = source.query_row(
                "SELECT max(seq) FROM sqlite_sequence WHERE name=?1",
                [table],
                |r| r.get(0),
            )?;
            let max: i64 = source.query_row(
                &format!("SELECT coalesce(max(id),0) FROM {table}"),
                [],
                |r| r.get(0),
            )?;
            let seq = seq.unwrap_or(0);
            ensure!(seq >= max && seq >= 0, "invalid SQLite sequence in {table}");
            tx.query_one(
                "SELECT setval(pg_get_serial_sequence($1,'id'),$2,$3)",
                &[&table, &seq.max(1), &(seq > 0)],
            )?;
        }
    }
    // Install guards only after transfer. Historical legacy client fields may
    // validly be NULL; future inserts/ownership changes are never exempt.
    tx.batch_execute(triggers)?;
    Ok(())
}
/// The command must be run on a stopped Cloud deployment, under its own
/// service account, with a fresh dedicated target database and exact paths.
pub fn run(relay_path: &Path, auth_path: &Path) -> Result<()> {
    run_inner(relay_path, auth_path).map_err(super::pg::redact_error)
}
fn run_inner(relay_path: &Path, auth_path: &Path) -> Result<()> {
    let config = PostgresConfig::from_env()?;
    let (relay_lock, relay) = locked_source(relay_path)?;
    let (auth_lock, auth) = locked_source(auth_path)?;
    ensure!(
        relay_lock.metadata()?.ino() != auth_lock.metadata()?.ino()
            || relay_lock.metadata()?.dev() != auth_lock.metadata()?.dev(),
        "source stores must be distinct"
    );
    ensure!(
        marker(&auth, true)? == marker(&relay, false)?,
        "source migration markers do not match"
    );
    owned_rows(&auth, true)?;
    owned_rows(&relay, false)?;
    table_set(&auth, AUTH, false)?;
    table_set(&relay, RELAY, true)?;
    if relay
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_groups'")?
        .exists([])?
    {
        let mut statement = relay.prepare("SELECT id,name,name_key FROM device_groups")?;
        for row in statement.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (id, name, key) = row?;
            ensure!(
                uuid::Uuid::parse_str(&id).is_ok()
                    && crate::device_groups::checked_name(&name) == Some((name.clone(), key)),
                "invalid device group row"
            );
        }
        ensure!(relay.query_row("SELECT count(*) FROM device_group_members m LEFT JOIN devices d ON d.id=m.device_id AND d.account_id=m.account_id AND d.revoked=0 LEFT JOIN device_groups g ON g.id=m.group_id AND g.account_id=m.account_id WHERE d.id IS NULL OR g.id IS NULL",[],|r|r.get::<_,i64>(0))?==0,"invalid device group membership");
    }
    if relay
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_group_parents'")?
        .exists([])?
    {
        let cycles:i64=relay.query_row("WITH RECURSIVE ancestry(group_id,account_id,ancestor) AS (SELECT group_id,account_id,parent_id FROM device_group_parents UNION SELECT a.group_id,a.account_id,p.parent_id FROM ancestry a JOIN device_group_parents p ON p.group_id=a.ancestor AND p.account_id=a.account_id) SELECT count(*) FROM ancestry WHERE group_id=ancestor",[],|r| r.get(0))?;
        ensure!(cycles == 0, "cyclic device directory ancestry");
    }
    let mut pg = config.connect()?;
    for s in [Schema::Auth, Schema::Relay] {
        ensure!(
            pg.query_one("SELECT pg_try_advisory_lock($1)", &[&s.lock()])?
                .try_get::<_, bool>(0)?,
            "target store already in use"
        );
        ensure!(
            !pg.query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)",
                &[&s.name()]
            )?
            .try_get::<_, bool>(0)?,
            "target schema already exists; refusing to overwrite"
        );
    }
    let mut tx = pg.transaction()?;
    schema(&mut tx, Schema::Auth, &auth)?;
    schema(&mut tx, Schema::Relay, &relay)?;
    tx.commit()?;
    println!("Both PostgreSQL schemas committed and verified; SQLite sources unchanged.");
    Ok(())
}
