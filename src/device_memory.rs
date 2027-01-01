//! Private knowledge, independent of device identity and executable authority.
//! API callers must authenticate current account/device access BEFORE entering
//! this store and hold its transaction through result assembly.
use crate::{
    account_auth::AccountId,
    storage::{Connection, OptionalExtension, params},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

pub(crate) const SCHEMA: &str = include_str!("storage/sql/device_memory.sql");
const PAGE: i64 = 32;
const SUMMARY_CHARS: usize = 1600;
const PREVIEW_CHARS: usize = 160;
const SEARCH_BUDGET_BYTES: usize = 16 * 1024;
const PROBE_INTERVAL: i64 = 1800;
pub(crate) const CONTEXT_WINDOW: i64 = 15 * 60;
pub(crate) const AUTO_WINDOW: i64 = 60 * 60;
const AUTO_FACT_LIMIT: i64 = 8;

#[derive(Clone, Copy)]
pub(crate) struct AutoClaim {
    settings_revision: i64,
    membership_revision: i64,
    collection_revision: i64,
}

fn path_digest(path: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(path.as_bytes()))
}

/// Only explicit native directory operations are candidates. Independently
/// typed metadata must confirm this directory. Omit temp, hidden, system
/// and credential-like paths; never infer application/project semantics.
pub(crate) fn auto_directory_path(path: &str) -> bool {
    if !valid_probe_path(path) || path.len() > 512 || path.contains("//") {
        return false;
    }
    let unix = path.starts_with('/');
    let parts: Vec<_> = if unix {
        path.split('/').filter(|p| !p.is_empty()).collect()
    } else {
        path[3..]
            .split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .collect()
    };
    if parts.len() < 2
        || parts.iter().any(|p| {
            let lower = p.to_ascii_lowercase();
            p.starts_with('.')
                || p.len() > 64
                || !p
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
                || matches!(
                    lower.as_str(),
                    "tmp"
                        | "temp"
                        | "run"
                        | "proc"
                        | "sys"
                        | "dev"
                        | "windows"
                        | "appdata"
                        | "downloads"
                        | "cache"
                        | "etc"
                        | "root"
                        | "system32"
                        | "programdata"
                )
                || [
                    "secret",
                    "password",
                    "credential",
                    "token",
                    "private_key",
                    "private-key",
                    "ssh",
                    "keyring",
                ]
                .iter()
                .any(|v| lower.contains(v))
        })
    {
        return false;
    }
    if unix && parts[0] == "home" && parts.len() < 3 {
        return false;
    }
    !unix
        || matches!(
            parts[0],
            "home" | "opt" | "srv" | "data" | "workspace" | "var"
        ) && (parts[0] != "var" || parts[1] == "www")
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Settings {
    pub enabled: bool,
    pub entitled: bool,
    pub revision: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            entitled: true,
            revision: 0,
        }
    }
}
impl Settings {
    pub(crate) fn active(&self) -> bool {
        self.enabled && self.entitled
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Entry {
    pub id: Uuid,
    pub title: String,
    pub content: String,
    pub check_state: String,
    pub probe_path: Option<String>,
    pub checked: Option<i64>,
    pub updated: i64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    /// Omit for a new entry; an explicit ID must already belong to this collection.
    pub id: Option<Uuid>,
    pub title: String,
    pub content: String,
    pub probe_path: Option<String>,
}
impl Edit {
    fn valid(&self) -> bool {
        let title = self.title.trim();
        // Transport bounds, not a cap on collection size or retention. Reject
        // malformed text rather than silently truncating the stored content.
        !title.is_empty()
            && !title.chars().any(char::is_control)
            && title.len() <= 512
            && !self.content.trim().is_empty()
            && !self.content.contains('\0')
            && self.content.len() <= 64 * 1024
            && self.id.is_none_or(|id| !id.is_nil())
            && self.probe_path.as_deref().is_none_or(valid_probe_path)
    }
}

/// Only an absolute local filesystem object. No glob, URL, UNC/network
/// share, command or parent traversal is accepted for unattended probing.
pub(crate) fn valid_probe_path(path: &str) -> bool {
    let b = path.as_bytes();
    let unix = path.starts_with('/') && !path.starts_with("//");
    let windows =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    (unix || windows)
        && path.len() <= 4096
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?'))
        && !path.split(['/', '\\']).any(|part| part == "..")
}
#[derive(Clone, Debug)]
pub(crate) struct DueProbe {
    pub account: AccountId,
    pub device: Uuid,
    pub id: Uuid,
    pub path: String,
    pub client: String,
    pub family: Uuid,
    pub space: Option<Uuid>,
    pub settings_revision: i64,
    pub membership_revision: i64,
    pub due: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    schema: String,
    state: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    modified: Option<String>,
}
impl Metadata {
    pub(crate) fn parse(value: Value) -> Option<Self> {
        let m: Self = serde_json::from_value(value).ok()?;
        let valid = m.schema == "memory_metadata_v1"
            && match m.state.as_str() {
                "missing" => m.kind.is_none() && m.size.is_none() && m.modified.is_none(),
                "present" => {
                    matches!(m.kind.as_deref(), Some("file" | "directory" | "other"))
                        && (m.kind.as_deref() == Some("file")) == m.size.is_some()
                        && m.modified.as_ref().is_some_and(|stamp| {
                            stamp.len() < 64 && chrono::DateTime::parse_from_rfc3339(stamp).is_ok()
                        })
                }
                _ => false,
            };
        valid.then_some(m)
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct View {
    pub revision: i64,
    pub settings: Settings,
    pub summary: String,
    pub entries: Vec<Entry>,
    pub next_offset: Option<i64>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Change {
    Updated { revision: i64 },
    Conflict,
    Disabled,
    Missing,
}

pub(crate) struct Store<'a> {
    conn: &'a Connection,
}
impl<'a> Store<'a> {
    pub(crate) fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    /// Claim one short context receipt cluster-wide. None means inactive,
    /// Some(false) means already delivered. A family is NOT a conversation ID.
    pub(crate) fn claim_context(
        &self,
        account: AccountId,
        device: Uuid,
        family: Uuid,
        now: i64,
    ) -> Result<Option<bool>> {
        if !self.settings(account)?.active() {
            return Ok(None);
        }
        self.conn.execute(
            "DELETE FROM device_memory_context_windows WHERE expires<=?1",
            [now],
        )?;
        Ok(Some(
            self.conn.execute(
                "INSERT INTO device_memory_context_windows(account_id,family_id,device_id,expires)
             VALUES(?1,?2,?3,?4) ON CONFLICT(account_id,family_id,device_id) DO NOTHING",
                params![
                    account.db(),
                    family.to_string(),
                    device.to_string(),
                    now + CONTEXT_WINDOW
                ],
            )? == 1,
        ))
    }

    pub(crate) fn claim_auto(
        &self,
        account: AccountId,
        device: Uuid,
        path: &str,
        now: i64,
    ) -> Result<Option<AutoClaim>> {
        if !auto_directory_path(path) {
            return Ok(None);
        }
        let settings = self.settings(account)?;
        if !settings.active() {
            return Ok(None);
        }
        let (active, membership_revision) =
            crate::membership::memory_state(self.conn, account, now)?;
        if active == Some(false) {
            return Ok(None);
        }
        let revision = self.revision(account, device)?;
        if self.auto_seen(account, device, path)? {
            return Ok(None);
        }
        self.conn.execute(
            "DELETE FROM device_memory_auto_windows WHERE expires<=?1",
            [now],
        )?;
        let claimed=self.conn.execute(
            "INSERT INTO device_memory_auto_windows(account_id,device_id,expires) VALUES(?1,?2,?3) ON CONFLICT(account_id,device_id) DO NOTHING",
            params![account.db(),device.to_string(),now+AUTO_WINDOW],
        )?==1;
        Ok(claimed.then_some(AutoClaim {
            settings_revision: settings.revision,
            membership_revision,
            collection_revision: revision,
        }))
    }
    fn auto_seen(&self, account: AccountId, device: Uuid, path: &str) -> Result<bool> {
        let digest = path_digest(path);
        let seen=self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_memory_entries WHERE account_id=?1 AND device_id=?2 AND probe_path=?3) OR EXISTS(SELECT 1 FROM device_memory_auto_facts WHERE account_id=?1 AND device_id=?2 AND path_digest=?4)",
            params![account.db(),device.to_string(),path,digest],|r|r.get::<_,bool>(0))?;
        let count = self.conn.query_row(
            "SELECT count(*) FROM device_memory_auto_facts WHERE account_id=?1 AND device_id=?2",
            params![account.db(), device.to_string()],
            |r| r.get::<_, i64>(0),
        )?;
        Ok(seen || count >= AUTO_FACT_LIMIT)
    }
    pub(crate) fn auto_current(
        &self,
        account: AccountId,
        device: Uuid,
        claim: AutoClaim,
        now: i64,
    ) -> Result<bool> {
        let settings = self.settings(account)?;
        let (active, epoch) = crate::membership::memory_state(self.conn, account, now)?;
        Ok(settings.active()
            && settings.revision == claim.settings_revision
            && active != Some(false)
            && epoch == claim.membership_revision
            && self.revision(account, device)? == claim.collection_revision)
    }
    /// Create an objectively verified directory fact only. No updating or
    /// overwriting user-authored entries; revision changes invalidate claims.
    pub(crate) fn finish_auto(
        &self,
        account: AccountId,
        device: Uuid,
        path: &str,
        grant: &crate::oauth_issuer::TransferGrant,
        space: Option<Uuid>,
        claim: AutoClaim,
        metadata: Metadata,
        now: i64,
    ) -> Result<bool> {
        if grant.account != account
            || !auto_directory_path(path)
            || metadata.state != "present"
            || metadata.kind.as_deref() != Some("directory")
            || !self.auto_current(account, device, claim, now)?
            || self.auto_seen(account, device, path)?
        {
            return Ok(false);
        }
        if !self.advance(account, device, claim.collection_revision, now)? {
            return Ok(false);
        }
        let id = Uuid::new_v4();
        let baseline = serde_json::to_string(&metadata)?;
        let digest = path_digest(path);
        ensure!(self.conn.execute("INSERT INTO device_memory_auto_facts(account_id,device_id,path_digest) VALUES(?1,?2,?3)",
            params![account.db(),device.to_string(),digest])?==1,"automatic memory receipt lost");
        ensure!(self.conn.execute(
            "INSERT INTO device_memory_entries(account_id,device_id,id,title,content,probe_json,probe_path,probe_client,probe_family,probe_space,probe_due,check_state,checked,updated)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'verified',?12,?12)",
            params![account.db(),device.to_string(),id.to_string(),"Verified directory (automatic)",format!("Directory exists: {path}. Metadata-only verification; purpose not inferred."),baseline,path,grant.client_id,grant.family.to_string(),space.map(|id|id.to_string()),now+PROBE_INTERVAL,now])?==1,"automatic memory insert lost");
        Ok(true)
    }

    pub(crate) fn settings(&self, account: AccountId) -> Result<Settings> {
        // In PG the caller's transaction holds this lock until the exact
        // read or mutation has committed; a toggle cannot pass it mid-call.
        let sql = if self.conn.is_postgres() {
            "SELECT enabled,entitled,revision FROM device_memory_settings WHERE account_id=?1 FOR SHARE"
        } else {
            "SELECT enabled,entitled,revision FROM device_memory_settings WHERE account_id=?1"
        };
        let (entitled, _) =
            crate::membership::memory_state(self.conn, account, chrono::Utc::now().timestamp())?;
        let mut settings = self
            .conn
            .query_row(sql, [account.db()], |r| {
                Ok(Settings {
                    enabled: r.get::<_, i64>(0)? == 1,
                    entitled: r.get::<_, i64>(1)? == 1,
                    revision: r.get(2)?,
                })
            })
            .optional()?
            .unwrap_or_default();
        if let Some(entitled) = entitled {
            settings.entitled = entitled;
        }
        Ok(settings)
    }

    /// Browser account setting, never an MCP route and never accepts an
    /// entitlement input. Revision changes even on a deliberate re-toggle.
    pub(crate) fn set_enabled(
        &self,
        account: AccountId,
        expected: i64,
        enabled: bool,
    ) -> Result<Change> {
        ensure!(
            expected >= 0 && expected < i64::MAX,
            "invalid settings revision"
        );
        if enabled && !self.settings(account)?.entitled {
            return Ok(Change::Disabled);
        }
        if expected == 0
            && self.conn.execute(
                "INSERT INTO device_memory_settings(account_id,enabled,entitled,revision)
             VALUES(?1,?2,1,1) ON CONFLICT(account_id) DO NOTHING",
                params![account.db(), i64::from(enabled)],
            )? == 1
        {
            return Ok(Change::Updated { revision: 1 });
        }
        let n = self.conn.execute(
            "UPDATE device_memory_settings SET enabled=?2,revision=revision+1 WHERE account_id=?1 AND revision=?3",
            params![account.db(), i64::from(enabled), expected],
        )?;
        Ok(if n == 1 {
            Change::Updated {
                revision: expected + 1,
            }
        } else {
            Change::Conflict
        })
    }

    // Account-private management index, including removed devices. Return no
    // device or peer metadata: the label is the actor's own saved entry.
    pub(crate) fn collections(
        &self,
        account: AccountId,
        after: Option<Uuid>,
    ) -> Result<Vec<(Uuid, String)>> {
        let mut statement=self.conn.prepare(
            "SELECT c.device_id, (SELECT e.title FROM device_memory_entries e WHERE e.account_id=c.account_id AND e.device_id=c.device_id ORDER BY e.updated DESC,e.id LIMIT 1)
             FROM device_memory_collections c WHERE c.account_id=?1 AND (CAST(?2 AS TEXT) IS NULL OR c.device_id>?2) AND EXISTS(SELECT 1 FROM device_memory_entries e WHERE e.account_id=c.account_id AND e.device_id=c.device_id) ORDER BY c.device_id LIMIT 33")?;
        statement
            .query_map(params![account.db(), after.map(|id| id.to_string())], |r| {
                Ok((Uuid::parse_str(&r.get::<_, String>(0)?)?, r.get(1)?))
            })?
            .collect()
    }

    pub(crate) fn has_collection(&self, account: AccountId, device: Uuid) -> Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_memory_collections WHERE account_id=?1 AND device_id=?2)",
            params![account.db(),device.to_string()], |r| r.get(0))
    }

    fn revision(&self, account: AccountId, device: Uuid) -> Result<i64> {
        let sql = if self.conn.is_postgres() {
            "SELECT revision FROM device_memory_collections WHERE account_id=?1 AND device_id=?2 FOR SHARE"
        } else {
            "SELECT revision FROM device_memory_collections WHERE account_id=?1 AND device_id=?2"
        };
        Ok(self
            .conn
            .query_row(sql, params![account.db(), device.to_string()], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    fn entries(
        &self,
        account: AccountId,
        device: Uuid,
        query: &str,
        offset: i64,
        limit: i64,
        preview: bool,
    ) -> Result<Vec<Entry>> {
        let pattern = format!(
            "%{}%",
            query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        // The search predicate still matches the complete note, but the
        // preview projection never returns the entire note from the database.
        let content = if preview {
            "SUBSTR(content,1,161)"
        } else {
            "content"
        };
        let sql = format!(
            "SELECT id,title,{content},check_state,checked,updated,probe_path FROM device_memory_entries
             WHERE account_id=?1 AND device_id=?2
             AND (LOWER(title) LIKE LOWER(?3) ESCAPE '\\' OR LOWER(content) LIKE LOWER(?3) ESCAPE '\\')
             ORDER BY updated DESC,id LIMIT ?4 OFFSET ?5"
        );
        let mut statement = self.conn.prepare(&sql)?;
        statement
            .query_map(
                params![account.db(), device.to_string(), pattern, limit, offset],
                |r| {
                    Ok(Entry {
                        id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                        title: r.get(1)?,
                        content: r.get(2)?,
                        check_state: r.get(3)?,
                        checked: r.get(4)?,
                        updated: r.get(5)?,
                        probe_path: r.get(6)?,
                    })
                },
            )?
            .collect()
    }

    fn entry(&self, account: AccountId, device: Uuid, id: Uuid) -> Result<Option<Entry>> {
        Ok(self.conn.query_row(
            "SELECT id,title,content,check_state,checked,updated,probe_path FROM device_memory_entries
             WHERE account_id=?1 AND device_id=?2 AND id=?3",
            params![account.db(), device.to_string(), id.to_string()],
            |r| Ok(Entry {
                id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                title: r.get(1)?,
                content: r.get(2)?,
                check_state: r.get(3)?,
                checked: r.get(4)?,
                updated: r.get(5)?,
                probe_path: r.get(6)?,
            }),
        ).optional()?)
    }

    /// MCP-only projection. Browser editing/export retains the full view.
    /// Exact IDs are scoped to the same authenticated account AND device.
    pub(crate) fn mcp_view(
        &self,
        account: AccountId,
        device: Uuid,
        query: Option<&str>,
        offset: i64,
        entry_id: Option<Uuid>,
        include_content: bool,
    ) -> Result<Option<Value>> {
        ensure!(
            offset >= 0 && offset <= i64::MAX - PAGE,
            "invalid page offset"
        );
        ensure!(
            entry_id.is_none_or(|id| !id.is_nil())
                && (entry_id.is_none() || (query.is_none() && offset == 0 && !include_content))
                && (!include_content || query.is_some()),
            "ambiguous memory read"
        );
        if let Some(id) = entry_id {
            let settings = self.settings(account)?;
            if !settings.active() {
                return Ok(None);
            }
            let revision = self.revision(account, device)?;
            let Some(mut entry) = self.entry(account, device, id)? else {
                return Ok(None);
            };
            project_staleness(&mut entry);
            return Ok(Some(serde_json::json!({
                "revision": revision, "settings": settings, "summary": "",
                "entries": [entry], "next_offset": null, "mode": "detail"
            })));
        }
        if include_content || query.is_none() {
            let Some(view) = self.view(account, device, query, offset, false)? else {
                return Ok(None);
            };
            let mut value = serde_json::to_value(view)?;
            value["mode"] = serde_json::json!(if include_content { "full" } else { "brief" });
            return Ok(Some(value));
        }
        let Some(view) = self.view(account, device, None, 0, false)? else {
            return Ok(None);
        };
        let rows = self.entries(account, device, query.unwrap_or(""), offset, PAGE + 1, true)?;
        let n = rows.len();
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        for mut row in rows.into_iter().take(PAGE as usize) {
            project_staleness(&mut row);
            let changed = row.check_state == "changed";
            let truncated = changed || row.content.chars().count() > PREVIEW_CHARS;
            let preview: String = if changed {
                "[linked object changed; verify before using this note]".into()
            } else {
                row.content.chars().take(PREVIEW_CHARS).collect()
            };
            let entry = serde_json::json!({
                "id": row.id, "title": row.title, "preview": preview,
                "truncated": truncated, "check_state": row.check_state,
                "checked": row.checked, "updated": row.updated,
            });
            // Use the actual encoded size, including escaped characters.
            bytes += serde_json::to_vec(&entry)?.len() + 1;
            if bytes > SEARCH_BUDGET_BYTES {
                break;
            }
            entries.push(entry);
        }
        let next_offset = (entries.len() < n).then_some(offset + entries.len() as i64);
        Ok(Some(serde_json::json!({
            "revision": view.revision, "settings": view.settings, "summary": view.summary,
            "entries": entries, "next_offset": next_offset, "mode": "search"
        })))
    }

    pub(crate) fn view(
        &self,
        account: AccountId,
        device: Uuid,
        query: Option<&str>,
        offset: i64,
        browser: bool,
    ) -> Result<Option<View>> {
        ensure!(
            offset >= 0 && offset <= i64::MAX - PAGE,
            "invalid page offset"
        );
        let settings = self.settings(account)?;
        if !browser && !settings.active() {
            return Ok(None);
        }
        let revision = self.revision(account, device)?;
        let mut recent = self.entries(account, device, "", 0, 8, true)?;
        for entry in &mut recent {
            project_staleness(entry);
        }
        let mut summary = String::new();
        for entry in &recent {
            // This is a knowledge index, not evidence that a fact is current.
            let detail = if entry.check_state == "changed" {
                "[linked object changed; verify before using this note]".to_owned()
            } else {
                entry
                    .content
                    .replace('\n', " ")
                    .chars()
                    .take(PREVIEW_CHARS)
                    .collect::<String>()
            };
            let line = format!(
                "{} [object: {}]: {}\n",
                entry.title, entry.check_state, detail
            );
            let remaining = SUMMARY_CHARS.saturating_sub(summary.chars().count());
            if remaining == 0 {
                break;
            }
            summary.extend(line.chars().take(remaining));
        }
        let mut entries = if browser || query.is_some() {
            self.entries(
                account,
                device,
                query.unwrap_or(""),
                offset,
                PAGE + 1,
                false,
            )?
        } else {
            vec![]
        };
        for entry in &mut entries {
            project_staleness(entry);
        }
        let n = entries.len();
        let mut bytes = 0usize;
        let emitted = entries
            .iter()
            .take(PAGE as usize)
            .take_while(|e| {
                bytes += e.title.len() + e.content.len() + 256;
                bytes <= 256 * 1024
            })
            .count();
        let next_offset = (emitted < n).then_some(offset + emitted as i64);
        entries.truncate(emitted);
        Ok(Some(View {
            revision,
            settings,
            summary,
            entries,
            next_offset,
        }))
    }

    fn advance(&self, account: AccountId, device: Uuid, expected: i64, now: i64) -> Result<bool> {
        ensure!(
            expected >= 0 && expected < i64::MAX,
            "invalid collection revision"
        );
        if expected == 0 {
            Ok(self.conn.execute(
                "INSERT INTO device_memory_collections(account_id,device_id,revision,updated) VALUES(?1,?2,1,?3) ON CONFLICT(account_id,device_id) DO NOTHING",
                params![account.db(),device.to_string(),now])?==1)
        } else {
            Ok(self.conn.execute(
                "UPDATE device_memory_collections SET revision=revision+1,updated=?3 WHERE account_id=?1 AND device_id=?2 AND revision=?4",
                params![account.db(),device.to_string(),now,expected])?==1)
        }
    }

    fn permit(&self, account: AccountId, expected: i64, browser: bool) -> Result<Option<Change>> {
        if browser {
            self.conn.execute(
                "INSERT INTO device_memory_settings(account_id,enabled,entitled,revision) VALUES(?1,0,1,0) ON CONFLICT(account_id) DO NOTHING",
                [account.db()])?;
        }
        let settings = self.settings(account)?;
        if !browser && !settings.active() {
            return Ok(Some(Change::Disabled));
        }
        Ok((settings.revision != expected).then_some(Change::Conflict))
    }

    pub(crate) fn update(
        &self,
        account: AccountId,
        device: Uuid,
        settings: i64,
        expected: i64,
        edits: &[Edit],
        browser: bool,
        now: i64,
    ) -> Result<Change> {
        ensure!(
            !device.is_nil()
                && !edits.is_empty()
                && edits.len() <= 32
                && edits.iter().all(Edit::valid),
            "invalid memory edit"
        );
        let mut ids = std::collections::HashSet::new();
        ensure!(
            edits.iter().filter_map(|e| e.id).all(|id| ids.insert(id)),
            "duplicate memory item"
        );
        if let Some(failure) = self.permit(account, settings, browser)? {
            return Ok(failure);
        }
        if browser && !self.settings(account)?.entitled && edits.iter().any(|e| e.id.is_none()) {
            return Ok(Change::Disabled);
        }
        // Validate all edits before advancing CAS. Callers must use a single
        // transaction; an error rolls back the full batch.
        for id in ids {
            if !self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM device_memory_entries WHERE account_id=?1 AND device_id=?2 AND id=?3)",
                params![account.db(),device.to_string(),id.to_string()],|r|r.get::<_,bool>(0))? {
                return Ok(Change::Missing);
            }
        }
        if !self.advance(account, device, expected, now)? {
            return Ok(Change::Conflict);
        }
        for entry in edits {
            if let Some(id) = entry.id {
                ensure!(self.conn.execute(
                     "UPDATE device_memory_entries SET title=?4,content=?5,probe_json=NULL,
                       probe_client=CASE WHEN probe_path=?7 THEN probe_client ELSE NULL END,
                       probe_family=CASE WHEN probe_path=?7 THEN probe_family ELSE NULL END,
                       probe_space=CASE WHEN probe_path=?7 THEN probe_space ELSE NULL END,
                       probe_path=?7,probe_due=?6,probe_claim=NULL,check_state='unverified',checked=NULL,updated=?6 WHERE account_id=?1 AND device_id=?2 AND id=?3",
                    params![account.db(),device.to_string(),id.to_string(),entry.title.trim(),entry.content,now,entry.probe_path])?==1,
                    "memory edit lost exact row");
            } else {
                ensure!(self.conn.execute(
                     "INSERT INTO device_memory_entries(account_id,device_id,id,title,content,updated,probe_path,probe_due) VALUES(?1,?2,?3,?4,?5,?6,?7,?6)",
                    params![account.db(),device.to_string(),Uuid::new_v4().to_string(),entry.title.trim(),entry.content,now,entry.probe_path])?==1,
                    "memory insert failed");
            }
        }
        Ok(Change::Updated {
            revision: expected + 1,
        })
    }

    // A background check always uses a real, currently authorized caller;
    // the tuple is not a credential and cannot create/renew authorization.
    // A new authorized AI reading memory can adopt registered probe entries.
    pub(crate) fn bind_probes(
        &self,
        account: AccountId,
        device: Uuid,
        grant: &crate::oauth_issuer::TransferGrant,
        space: Option<Uuid>,
        now: i64,
    ) -> Result<()> {
        if !self.settings(account)?.active() {
            return Ok(());
        }
        ensure!(account == grant.account, "probe account mismatch");
        // Lock order matches view/edit (settings, collection, entry), so
        // moving between AI clients cannot invert PG row locks.
        self.revision(account, device)?;
        self.conn.execute(
            "UPDATE device_memory_entries SET probe_client=?3,probe_family=?4,probe_space=?5,probe_due=COALESCE(probe_due,?6),probe_claim=NULL
             WHERE account_id=?1 AND device_id=?2 AND probe_path IS NOT NULL
               AND (probe_claim IS NULL OR probe_due<=?6)
               AND (COALESCE(probe_client,'')<>?3 OR COALESCE(probe_family,'')<>?4
                   OR COALESCE(probe_space,'')<>COALESCE(CAST(?5 AS TEXT),''))",
            params![account.db(),device.to_string(),grant.client_id,grant.family.to_string(),space.map(|id|id.to_string()),now])?;
        Ok(())
    }
    // Only server maintenance calls this; no user-facing query reads other
    // accounts or note contents. An actual probe must separately validate
    // exact actor and device authority, and claim its current settings epoch.
    pub(crate) fn due(&self, device: Uuid, now: i64) -> Result<Vec<DueProbe>> {
        let expiry_clock = if self.conn.is_postgres() {
            "floor(extract(epoch from clock_timestamp()))"
        } else {
            "?2"
        };
        let mut q=self.conn.prepare(&format!(
            "SELECT e.account_id,e.id,e.probe_path,e.probe_client,e.probe_family,e.probe_space,s.revision,e.probe_due,CASE WHEN c.active=1 THEN m.revision ELSE 0 END
               FROM device_memory_entries e JOIN device_memory_settings s ON s.account_id=e.account_id CROSS JOIN aic_relay.membership_config c LEFT JOIN aic_relay.account_membership m ON m.account_id=e.account_id
               WHERE e.device_id=?1 AND e.probe_path IS NOT NULL AND e.probe_client IS NOT NULL AND e.probe_family IS NOT NULL AND e.probe_due<=?2
                 AND s.enabled=1 AND ((c.active=0 AND s.entitled=1) OR (c.active=1 AND m.plan='pro' AND m.expires_at>{expiry_clock})) ORDER BY e.probe_due,e.account_id,e.id LIMIT 8"))?;
        q.query_map(params![device.to_string(), now], |r| {
            let path: String = r.get(2)?;
            ensure!(valid_probe_path(&path), "invalid registered path");
            Ok(DueProbe {
                account: AccountId::from_db(&r.get::<_, String>(0)?)?,
                device,
                id: Uuid::parse_str(&r.get::<_, String>(1)?)?,
                path,
                client: r.get(3)?,
                family: Uuid::parse_str(&r.get::<_, String>(4)?)?,
                space: r
                    .get::<_, Option<String>>(5)?
                    .map(|s| Uuid::parse_str(&s))
                    .transpose()?,
                settings_revision: r.get(6)?,
                membership_revision: r.get(8)?,
                due: r.get(7)?,
            })
        })?
        .collect()
    }
    pub(crate) fn claim(&self, p: &DueProbe, now: i64) -> Result<Option<Uuid>> {
        let (active, epoch) = crate::membership::memory_state(self.conn, p.account, now)?;
        if active == Some(false) || epoch != p.membership_revision {
            return Ok(None);
        }

        if self
            .permit(p.account, p.settings_revision, false)?
            .is_some()
        {
            return Ok(None);
        }
        let id = Uuid::new_v4();
        let n=self.conn.execute(
            "UPDATE device_memory_entries SET probe_claim=?4,probe_due=?5 WHERE account_id=?1 AND device_id=?2 AND id=?3
               AND probe_path=?6 AND probe_client=?7 AND probe_family=?8 AND probe_due=?9
               AND (probe_space=?10 OR (probe_space IS NULL AND CAST(?10 AS TEXT) IS NULL))",
            params![p.account.db(),p.device.to_string(),p.id.to_string(),id.to_string(),now+PROBE_INTERVAL,p.path,p.client,p.family.to_string(),p.due,p.space.map(|id|id.to_string())])?;
        Ok((n == 1).then_some(id))
    }
    pub(crate) fn finish_probe(
        &self,
        p: &DueProbe,
        claim: Uuid,
        observation: Option<Metadata>,
        now: i64,
    ) -> Result<bool> {
        let (active, epoch) = crate::membership::memory_state(self.conn, p.account, now)?;
        if active == Some(false) || epoch != p.membership_revision {
            return Ok(false);
        }

        if self
            .permit(p.account, p.settings_revision, false)?
            .is_some()
        {
            return Ok(false);
        }
        // Hold collection before entry, matching edit/delete order.
        let revision = self.revision(p.account, p.device)?;
        let previous=self.conn.query_row(
            "SELECT probe_json,check_state FROM device_memory_entries WHERE account_id=?1 AND device_id=?2 AND id=?3 AND probe_claim=?4",
            params![p.account.db(),p.device.to_string(),p.id.to_string(),claim.to_string()],
            |r|Ok((r.get::<_,Option<String>>(0)?,r.get::<_,String>(1)?))).optional()?;
        let Some((baseline, state)) = previous else {
            return Ok(false);
        };
        let (baseline_new, next_state) = match observation {
            None => (baseline.clone(), "unknown"),
            Some(meta) if meta.state == "missing" => (baseline.clone(), "changed"),
            Some(meta) => {
                let current = serde_json::to_string(&meta)?;
                match &baseline {
                    None => (Some(current), "verified"),
                    Some(old) if old == &current => (baseline.clone(), "verified"),
                    _ => (baseline.clone(), "changed"),
                }
            }
        };
        // Expose only object verification status, not nested file content or
        // arbitrary result fields. Failed check does not replace baseline.
        if state != next_state || baseline != baseline_new {
            if !self.advance(p.account, p.device, revision, now)? {
                return Ok(false);
            }
        }
        Ok(self.conn.execute("UPDATE device_memory_entries SET probe_json=?5,check_state=?6,checked=?7,probe_claim=NULL
          WHERE account_id=?1 AND device_id=?2 AND id=?3 AND probe_claim=?4",
          params![p.account.db(),p.device.to_string(),p.id.to_string(),claim.to_string(),baseline_new,next_state,now])?==1)
    }
    pub(crate) fn reschedule(
        &self,
        account: AccountId,
        device: Uuid,
        expected: i64,
        now: i64,
    ) -> Result<bool> {
        if self.permit(account, expected, false)?.is_some() {
            return Ok(false);
        }
        let cooldown = if cfg!(debug_assertions)
            && std::env::var("AIC_NAMED_HTTPS_MODE").as_deref() == Ok("fixture")
            && std::env::var("AIC_TEST_DEVICE_MEMORY").as_deref() == Ok("1")
        {
            0
        } else {
            60
        };
        self.conn.execute("UPDATE device_memory_entries SET probe_due=?3 WHERE account_id=?1 AND device_id=?2 AND probe_path IS NOT NULL AND probe_claim IS NULL AND (checked IS NULL OR checked<=?4)",
        params![account.db(),device.to_string(),now,now-cooldown])?;
        Ok(true)
    }
    pub(crate) fn defer_unavailable(&self, p: &DueProbe, now: i64) -> Result<()> {
        let (active, epoch) = crate::membership::memory_state(self.conn, p.account, now)?;
        if active == Some(false) || epoch != p.membership_revision {
            return Ok(());
        }

        // Rejected grant/route: no device I/O, no memory disclosure. Postpone
        // this exact due record so an offline/revoked entry cannot starve
        // other authorized accounts or paths. No status or content mutation.
        self.conn.execute("UPDATE device_memory_entries SET probe_due=?4,probe_claim=NULL WHERE account_id=?1 AND device_id=?2 AND id=?3 AND probe_due=?5
              AND probe_path=?6 AND probe_client=?7 AND probe_family=?8
              AND EXISTS(SELECT 1 FROM device_memory_settings s WHERE s.account_id=?1 AND s.enabled=1 AND s.revision=?9)",
            params![p.account.db(),p.device.to_string(),p.id.to_string(),now+PROBE_INTERVAL,p.due,p.path,p.client,p.family.to_string(),p.settings_revision])?;
        Ok(())
    }

    /// Clear is deliberate and keeps the revision row; no stale resurrection.
    pub(crate) fn delete(
        &self,
        account: AccountId,
        device: Uuid,
        settings: i64,
        expected: i64,
        id: Option<Uuid>,
        browser: bool,
        now: i64,
    ) -> Result<Change> {
        if let Some(failure) = self.permit(account, settings, browser)? {
            return Ok(failure);
        }
        if let Some(id) = id {
            if !self.conn.query_row("SELECT EXISTS(SELECT 1 FROM device_memory_entries WHERE account_id=?1 AND device_id=?2 AND id=?3)",
                params![account.db(),device.to_string(),id.to_string()],|r|r.get::<_,bool>(0))? {return Ok(Change::Missing);}
        }
        if !self.advance(account, device, expected, now)? {
            return Ok(Change::Conflict);
        }
        self.conn.execute(
            "DELETE FROM device_memory_entries WHERE account_id=?1 AND device_id=?2 AND (CAST(?3 AS TEXT) IS NULL OR id=?3)",
            params![account.db(),device.to_string(),id.map(|id|id.to_string())])?;
        Ok(Change::Updated {
            revision: expected + 1,
        })
    }
}

fn project_staleness(entry: &mut Entry) {
    if entry.check_state == "verified"
        && entry.checked.is_none_or(|checked| {
            chrono::Utc::now().timestamp().saturating_sub(checked) > 2 * PROBE_INTERVAL
        })
    {
        entry.check_state = "unknown".into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn context_receipts_and_verified_auto_facts_keep_exact_scope() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY)")?;
        db.execute_batch(SCHEMA)?;
        db.execute("ATTACH DATABASE ':memory:' AS aic_relay", [])?;
        db.execute_batch("CREATE TABLE aic_relay.account_membership(account_id TEXT PRIMARY KEY,plan TEXT,expires_at BIGINT,revision BIGINT); CREATE TABLE aic_relay.membership_config(id BIGINT PRIMARY KEY,active BIGINT); INSERT INTO aic_relay.membership_config VALUES(1,1)")?;
        let a = AccountId::new();
        let b = AccountId::new();
        let d = Uuid::new_v4();
        let other = Uuid::new_v4();
        let family = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();
        for account in [a, b] {
            db.execute("INSERT INTO local_accounts VALUES(?1)", [account.db()])?;
            db.execute(
                "INSERT INTO aic_relay.account_membership VALUES(?1,'pro',9223372036854775807,1)",
                [account.db()],
            )?;
        }
        let store = Store::new(&db);
        assert_eq!(store.claim_context(a, d, family, now)?, None);
        assert!(store.claim_auto(a, d, "/srv/game-a/app", now)?.is_none());
        store.set_enabled(a, 0, true)?;
        store.set_enabled(b, 0, true)?;
        assert_eq!(store.claim_context(a, d, family, now)?, Some(true));
        assert_eq!(store.claim_context(a, d, family, now)?, Some(false));
        assert_eq!(store.claim_context(a, other, family, now)?, Some(true));
        assert_eq!(store.claim_context(a, d, Uuid::new_v4(), now)?, Some(true));
        assert_eq!(store.claim_context(b, d, family, now)?, Some(true));
        assert_eq!(
            store.claim_context(a, d, family, now + CONTEXT_WINDOW)?,
            Some(true)
        );
        let grant = crate::oauth_issuer::TransferGrant {
            account: a,
            client_id: "fixture".into(),
            family,
        };
        let path = "/srv/game-a/app";
        let metadata=Metadata::parse(serde_json::json!({"schema":"memory_metadata_v1","state":"present","kind":"directory","modified":"2026-01-01T00:00:00Z"})).unwrap();
        let claim = store.claim_auto(a, d, path, now)?.unwrap();
        assert!(store.claim_auto(a, d, "/srv/game-b/app", now)?.is_none());
        assert!(store.finish_auto(a, d, path, &grant, None, claim, metadata.clone(), now)?);
        let view = store.view(a, d, Some(""), 0, false)?.unwrap();
        assert_eq!(view.entries.len(), 1);
        assert_eq!(view.entries[0].check_state, "verified");
        assert!(view.entries[0].content.contains(path));
        assert!(
            store
                .view(b, d, Some(""), 0, false)?
                .unwrap()
                .entries
                .is_empty()
        );
        assert!(store.claim_auto(a, d, path, now + AUTO_WINDOW)?.is_none());
        let id = view.entries[0].id;
        assert_eq!(
            store.delete(
                a,
                d,
                view.settings.revision,
                view.revision,
                Some(id),
                false,
                now
            )?,
            Change::Updated { revision: 2 }
        );
        assert!(store.claim_auto(a, d, path, now + AUTO_WINDOW)?.is_none());
        let stale = store
            .claim_auto(a, d, "/srv/game-b/app", now + AUTO_WINDOW)?
            .unwrap();
        assert_eq!(
            store.set_enabled(a, 1, false)?,
            Change::Updated { revision: 2 }
        );
        assert!(!store.finish_auto(
            a,
            d,
            "/srv/game-b/app",
            &grant,
            None,
            stale,
            metadata.clone(),
            now
        )?);
        assert_eq!(store.claim_context(a, d, Uuid::new_v4(), now)?, None);
        assert_eq!(
            store.set_enabled(a, 2, true)?,
            Change::Updated { revision: 3 }
        );
        db.execute(
            "UPDATE aic_relay.account_membership SET revision=2 WHERE account_id=?1",
            [a.db()],
        )?;
        assert!(!store.finish_auto(a, d, "/srv/game-b/app", &grant, None, stale, metadata, now)?);
        assert!(
            store
                .view(a, d, Some(""), 0, false)?
                .unwrap()
                .entries
                .is_empty()
        );
        let epoch_claim = store
            .claim_auto(a, d, "/srv/game-c/app", now + 2 * AUTO_WINDOW)?
            .unwrap();
        db.execute(
            "UPDATE aic_relay.account_membership SET revision=3 WHERE account_id=?1",
            [a.db()],
        )?;
        let metadata=Metadata::parse(serde_json::json!({"schema":"memory_metadata_v1","state":"present","kind":"directory","modified":"2026-01-01T00:00:00Z"})).unwrap();
        assert!(!store.finish_auto(
            a,
            d,
            "/srv/game-c/app",
            &grant,
            None,
            epoch_claim,
            metadata,
            now
        )?);
        db.execute(
            "UPDATE aic_relay.account_membership SET expires_at=1,revision=3 WHERE account_id=?1",
            [a.db()],
        )?;
        assert_eq!(store.claim_context(a, d, Uuid::new_v4(), now)?, None);
        assert!(
            store
                .claim_auto(a, d, "/srv/game-d/app", now + 3 * AUTO_WINDOW)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn compact_mcp_search_and_exact_read_preserve_private_content() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY);")?;
        db.execute_batch(SCHEMA)?;
        db.execute("ATTACH DATABASE ':memory:' AS aic_relay", [])?;
        db.execute_batch("CREATE TABLE aic_relay.account_membership(account_id TEXT PRIMARY KEY,plan TEXT,expires_at BIGINT,revision BIGINT); CREATE TABLE aic_relay.membership_config(id BIGINT PRIMARY KEY,active BIGINT); INSERT INTO aic_relay.membership_config VALUES(1,1)")?;
        let account = AccountId::new();
        let other = AccountId::new();
        let device = Uuid::new_v4();
        for a in [account, other] {
            db.execute("INSERT INTO local_accounts(id) VALUES(?1)", [a.db()])?;
            db.execute(
                "INSERT INTO aic_relay.account_membership VALUES(?1,'pro',9223372036854775807,1)",
                [a.db()],
            )?;
        }
        let store = Store::new(&db);
        store.set_enabled(account, 0, true)?;
        store.set_enabled(other, 0, true)?;
        let content = format!("{}-tail-%_keyword", "设备🙂\n".repeat(1280));
        let new_entries = |start: usize, end: usize| {
            (start..end)
                .map(|i| Edit {
                    id: None,
                    title: format!("note {i}"),
                    content: content.clone(),
                    probe_path: None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            store.update(account, device, 1, 0, &new_entries(0, 25), false, 1)?,
            Change::Updated { revision: 1 }
        );
        assert_eq!(
            store.update(account, device, 1, 1, &new_entries(25, 40), false, 2)?,
            Change::Updated { revision: 2 }
        );
        let brief = store
            .mcp_view(account, device, None, 0, None, false)?
            .unwrap();
        assert_eq!(brief["mode"], "brief");
        assert_eq!(brief["entries"], serde_json::json!([]));
        let mut ids = std::collections::HashSet::new();
        let mut offset = 0;
        let mut first = None;
        loop {
            // The literal match is beyond the preview and includes SQL wildcard characters.
            let page = store
                .mcp_view(account, device, Some("%_keyword"), offset, None, false)?
                .unwrap();
            assert_eq!(page["mode"], "search");
            let rows = page["entries"].as_array().unwrap();
            assert!(!rows.is_empty() && rows.len() <= PAGE as usize);
            assert!(serde_json::to_vec(rows)?.len() <= SEARCH_BUDGET_BYTES + 2);
            for row in rows {
                let id = Uuid::parse_str(row["id"].as_str().unwrap())?;
                assert!(ids.insert(id));
                first.get_or_insert(id);
                assert!(row.get("content").is_none());
                assert!(row["preview"].as_str().unwrap().chars().count() <= PREVIEW_CHARS);
                assert_eq!(row["truncated"], true);
            }
            let Some(next) = page["next_offset"].as_i64() else {
                break;
            };
            assert_eq!(next, offset + rows.len() as i64);
            offset = next;
        }
        assert_eq!(ids.len(), 40);
        let id = first.unwrap();
        let exact = store
            .mcp_view(account, device, None, 0, Some(id), false)?
            .unwrap();
        assert_eq!(exact["mode"], "detail");
        assert_eq!(
            exact["entries"][0]["content"].as_str(),
            Some(content.as_str())
        );
        assert!(
            store
                .mcp_view(other, device, None, 0, Some(id), false)?
                .is_none()
        );
        assert!(
            store
                .mcp_view(account, Uuid::new_v4(), None, 0, Some(id), false)?
                .is_none()
        );
        assert!(
            store
                .mcp_view(account, device, Some("note"), 0, Some(id), false)
                .is_err()
        );
        let legacy = store
            .mcp_view(account, device, Some("%_keyword"), 0, None, true)?
            .unwrap();
        assert_eq!(
            legacy["entries"][0]["content"].as_str(),
            Some(content.as_str())
        );
        let preview = store
            .mcp_view(account, device, Some("%_keyword"), 0, None, false)?
            .unwrap();
        let compact_bytes = serde_json::to_vec(&preview)?.len();
        let full_bytes = serde_json::to_vec(&legacy)?.len();
        eprintln!(
            "synthetic memory search first page: compact={compact_bytes} bytes, full={full_bytes} bytes"
        );
        assert!(compact_bytes < full_bytes / 5);
        assert_eq!(
            store.view(account, device, None, 0, true)?.unwrap().entries[0].content,
            content
        );
        store.set_enabled(account, 1, false)?;
        assert!(
            store
                .mcp_view(account, device, Some("note"), 0, None, false)?
                .is_none()
        );
        assert!(
            store
                .mcp_view(account, device, None, 0, Some(id), false)?
                .is_none()
        );
        Ok(())
    }
    #[test]
    fn metadata_probe_epoch_and_changes_are_fenced() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY);")?;
        db.execute_batch(SCHEMA)?;
        db.execute("ATTACH DATABASE ':memory:' AS aic_relay", [])?;
        db.execute_batch("CREATE TABLE aic_relay.account_membership(account_id TEXT PRIMARY KEY,plan TEXT,expires_at BIGINT,revision BIGINT); CREATE TABLE aic_relay.membership_config(id BIGINT PRIMARY KEY,active BIGINT); INSERT INTO aic_relay.membership_config VALUES(1,1)")?;
        let account = AccountId::new();
        let other = AccountId::new();
        let device = Uuid::new_v4();
        for a in [account, other] {
            db.execute("INSERT INTO local_accounts(id) VALUES(?1)", [a.db()])?;
            db.execute(
                "INSERT INTO aic_relay.account_membership VALUES(?1,'pro',9223372036854775807,1)",
                [a.db()],
            )?;
        }
        let store = Store::new(&db);
        let now = chrono::Utc::now().timestamp();
        store.set_enabled(account, 0, true)?;
        store.set_enabled(other, 0, true)?;
        let edits = [Edit {
            id: None,
            title: "project".into(),
            content: "server path".into(),
            probe_path: Some("/srv/project".into()),
        }];
        assert_eq!(
            store.update(account, device, 1, 0, &edits, false, now)?,
            Change::Updated { revision: 1 }
        );
        let grant = crate::oauth_issuer::TransferGrant {
            account,
            client_id: "test-client".into(),
            family: Uuid::new_v4(),
        };
        store.bind_probes(account, device, &grant, None, now)?;
        let due = store.due(device, now)?;
        assert_eq!(due.len(), 1);
        let p = &due[0];
        assert_eq!(p.account, account);
        let claim = store.claim(p, now)?.unwrap();
        assert!(store.claim(p, now)?.is_none());
        let present=Metadata::parse(serde_json::json!({"schema":"memory_metadata_v1","state":"present","kind":"directory","size":null,"modified":"2026-12-31T00:00:00Z"})).unwrap();
        assert!(store.finish_probe(p, claim, Some(present.clone()), now)?);
        let v = store
            .view(account, device, Some("project"), 0, false)?
            .unwrap();
        assert_eq!(v.entries[0].check_state, "verified");
        assert!(
            store
                .view(other, device, Some("project"), 0, false)?
                .unwrap()
                .entries
                .is_empty()
        );
        let next = store.due(device, now + PROBE_INTERVAL)?;
        let p = &next[0];
        let claim = store.claim(p, now + PROBE_INTERVAL)?.unwrap();
        assert!(store.finish_probe(p, claim, None, now + PROBE_INTERVAL)?);
        let v = store
            .view(account, device, Some("project"), 0, false)?
            .unwrap();
        assert_eq!(v.entries[0].check_state, "unknown");
        let next = store.due(device, now + 2 * PROBE_INTERVAL)?;
        let p = &next[0];
        let claim = store.claim(p, now + 2 * PROBE_INTERVAL)?.unwrap();
        let missing =
            Metadata::parse(serde_json::json!({"schema":"memory_metadata_v1","state":"missing"}))
                .unwrap();
        assert!(store.finish_probe(p, claim, Some(missing), now + 2 * PROBE_INTERVAL)?);
        let v = store
            .view(account, device, Some("project"), 0, false)?
            .unwrap();
        assert_eq!(v.entries[0].check_state, "changed");
        assert!(!v.summary.contains("server path"));
        let next = store.due(device, now + 3 * PROBE_INTERVAL)?;
        let p = &next[0];
        let claim = store.claim(p, now + 3 * PROBE_INTERVAL)?.unwrap();
        store.set_enabled(account, 1, false)?;
        assert!(store.due(device, now + 4 * PROBE_INTERVAL)?.is_empty());
        assert!(!store.finish_probe(p, claim, Some(present.clone()), now + 3 * PROBE_INTERVAL)?);
        store.set_enabled(account, 2, true)?;
        assert!(!store.finish_probe(p, claim, Some(present), now + 3 * PROBE_INTERVAL)?);
        let v = store
            .view(account, device, Some("project"), 0, false)?
            .unwrap();
        store.delete(
            account,
            device,
            3,
            v.revision,
            None,
            true,
            now + 3 * PROBE_INTERVAL,
        )?;
        assert!(store.due(device, now + 10 * PROBE_INTERVAL)?.is_empty());
        for invalid in [
            "./x",
            "https://example.org",
            "/x/../y",
            "//server/path",
            "C:relative",
            "/wild*",
        ] {
            assert!(!valid_probe_path(invalid));
        }
        for valid in ["/srv/project", "C:\\Users\\Me\\project"] {
            assert!(valid_probe_path(valid));
        }
        Ok(())
    }

    #[test]
    fn private_memory_switch_revision_and_deletion() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.enable_foreign_keys()?;
        db.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY);")?;
        db.execute_batch(SCHEMA)?;
        db.execute("ATTACH DATABASE ':memory:' AS aic_relay", [])?;
        db.execute_batch("CREATE TABLE aic_relay.account_membership(account_id TEXT PRIMARY KEY,plan TEXT,expires_at BIGINT,revision BIGINT); CREATE TABLE aic_relay.membership_config(id BIGINT PRIMARY KEY,active BIGINT); INSERT INTO aic_relay.membership_config VALUES(1,1)")?;
        let a = AccountId::new();
        let b = AccountId::new();
        let d = Uuid::new_v4();
        for account in [a, b] {
            db.execute("INSERT INTO local_accounts(id) VALUES(?1)", [account.db()])?;
            db.execute(
                "INSERT INTO aic_relay.account_membership VALUES(?1,'pro',9223372036854775807,1)",
                [account.db()],
            )?;
        }
        let store = Store::new(&db);
        assert!(store.view(a, d, None, 0, false)?.is_none());
        assert_eq!(
            store.set_enabled(a, 0, true)?,
            Change::Updated { revision: 1 }
        );
        let edits = [Edit {
            id: None,
            title: "项目地址".into(),
            content: "/srv/app".into(),
            probe_path: None,
        }];
        assert_eq!(
            store.update(a, d, 1, 0, &edits, false, 1)?,
            Change::Updated { revision: 1 }
        );
        assert_eq!(
            store.update(a, d, 1, 0, &edits, false, 2)?,
            Change::Conflict
        );
        let v = store.view(a, d, Some("项目"), 0, false)?.unwrap();
        assert_eq!(v.entries.len(), 1);
        assert!(v.summary.contains("/srv/app"));
        assert_eq!(store.view(b, d, None, 0, true)?.unwrap().revision, 0);
        assert!(store.view(b, d, None, 0, false)?.is_none());
        assert_eq!(
            store.set_enabled(a, 1, false)?,
            Change::Updated { revision: 2 }
        );
        assert_eq!(
            store.update(a, d, 1, 1, &edits, false, 3)?,
            Change::Disabled
        );
        assert_eq!(store.view(a, d, None, 0, true)?.unwrap().entries.len(), 1);
        assert_eq!(
            store.set_enabled(a, 2, true)?,
            Change::Updated { revision: 3 }
        );
        assert_eq!(
            store.update(a, d, 1, 1, &edits, false, 4)?,
            Change::Conflict
        );
        assert_eq!(
            store.delete(a, d, 3, 1, None, true, 5)?,
            Change::Updated { revision: 2 }
        );
        assert_eq!(
            store.update(a, d, 3, 1, &edits, false, 6)?,
            Change::Conflict
        );
        assert!(store.view(a, d, None, 0, true)?.unwrap().entries.is_empty());
        Ok(())
    }
}
