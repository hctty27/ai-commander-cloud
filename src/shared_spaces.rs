//! Dormant shared-space storage. Never use membership alone to authorize a
//! native device. The authenticated device owner and local grants are separate.
use crate::{
    account_auth::{AccountId, EmailAddress},
    storage::{Connection, OptionalExtension, params},
    wire::{digest, secret},
};
use ai_commander_protocol::{
    runtime_family::FamilyStamp,
    shared_space::{SharedDeviceConsent, SharedSpaceConsentDecision, SharedSpaceConsentRequest},
};
use anyhow::{Result, ensure};
use uuid::Uuid;

#[cfg(any(test, feature = "scope-fixture"))]
pub(crate) mod dynamic_candidate;

const INVITE_SECONDS: i64 = 900;

pub(crate) fn checked_name(raw: &str) -> Option<&str> {
    let name = raw.trim();
    (!name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control))
        .then_some(name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Role {
    Owner,
    Member,
}

#[derive(serde::Serialize)]
pub(crate) struct SpaceSummary {
    id: Uuid,
    name: String,
    role: Role,
}

#[derive(serde::Serialize)]
pub(crate) struct MemberSummary {
    account_id: Uuid,
    email: Option<String>,
    joined: i64,
}

#[derive(serde::Serialize)]
pub(crate) struct DeviceShareRequest {
    device_id: Uuid,
    share_epoch: Uuid,
    created: i64,
    state: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct SharedSpaceLabel {
    pub id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MemberDeviceAccess {
    pub space: SharedSpaceLabel,
    pub owner: AccountId,
    pub member_epoch: Uuid,
    pub consent: SharedDeviceConsent,
}

/// Build one record per authorized shared device. Owner-private groups are
/// absent by construction. The caller must supply only candidates already
/// checked against the live exact device owner/native consent and grant.
pub(crate) fn shared_projection(
    candidates: impl IntoIterator<Item = MemberDeviceAccess>,
    filter_space_name: Option<&str>,
) -> std::collections::BTreeMap<Uuid, Vec<SharedSpaceLabel>> {
    let mut devices: std::collections::BTreeMap<Uuid, Vec<SharedSpaceLabel>> =
        std::collections::BTreeMap::new();
    for candidate in candidates {
        if filter_space_name.is_some_and(|name| candidate.space.name != name.trim()) {
            continue;
        }
        let spaces = devices.entry(candidate.consent.device_id).or_default();
        if !spaces.iter().any(|s| s.id == candidate.space.id) {
            spaces.push(candidate.space);
        }
    }
    for spaces in devices.values_mut() {
        spaces.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
    }
    devices
}

#[derive(serde::Serialize)]
pub(crate) struct RuntimeAuditSummary {
    id: Uuid,
    actor_account_id: Uuid,
    device_id: Uuid,
    tool: String,
    outcome: String,
    created: i64,
}

pub(crate) struct NativeMemberRevoke {
    pub consent: SharedDeviceConsent,
    pub member_account: Uuid,
    pub member_epoch: Uuid,
}

pub(crate) struct NativeConsentRevoke {
    pub request: SharedSpaceConsentRequest,
    pub expected: Option<SharedDeviceConsent>,
}

pub(crate) struct NativeConsentProbe {
    pub request: SharedSpaceConsentRequest,
    pub expected: Option<SharedDeviceConsent>,
}

pub(crate) struct SharedSpaces<'a> {
    conn: &'a Connection,
    native_route: Option<crate::storage::ClusterRoute>,
}

fn token_hash(raw: &str) -> String {
    digest(&format!("aic:shared-space-invite:v1:{raw}"))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl<'a> SharedSpaces<'a> {
    pub(crate) fn new(conn: &'a Connection) -> Result<Self> {
        conn.execute_batch(include_str!("storage/sql/shared_spaces.sql"))?;
        conn.execute_batch(include_str!("storage/sql/shared_space_scope_drafts.sql"))?;
        conn.execute_batch(include_str!("storage/sql/shared_space_scope_mode.sql"))?;
        conn.execute_batch(include_str!("storage/sql/shared_space_scoped_static.sql"))?;
        #[cfg(feature = "scope-fixture")]
        if crate::shared_scope_drafts::dynamic_fixture_enabled() {
            dynamic_candidate::initialize(conn)?;
        }
        conn.execute_schema(
            include_str!("storage/sql/shared_space_deletion_guards_sqlite.sql"),
            include_str!("storage/sql/shared_space_deletion_guards_pg.sql"),
        )?;
        Ok(Self {
            conn,
            native_route: None,
        })
    }

    pub(crate) fn initialized(conn: &'a Connection) -> Self {
        Self {
            conn,
            native_route: None,
        }
    }

    // Exact owner + target membership identity; draft metadata only.
    fn scope_draft_epoch(
        conn: &Connection,
        space: Uuid,
        actor: AccountId,
        target: AccountId,
        lock: bool,
    ) -> Result<Option<String>> {
        // Verify owner before even looking up a target membership.
        if !Self::owner(conn, space, actor)? {
            return Ok(None);
        }
        // Match existing membership -> space lock order for mutations.
        let member = if target != actor {
            let sql = if conn.is_shared_cluster() {
                if lock {
                    "SELECT epoch FROM shared_space_members WHERE space_id=?1 AND account_id=?2 FOR UPDATE"
                } else {
                    "SELECT epoch FROM shared_space_members WHERE space_id=?1 AND account_id=?2 FOR SHARE"
                }
            } else {
                "SELECT epoch FROM shared_space_members WHERE space_id=?1 AND account_id=?2"
            };
            let row = conn
                .query_row(sql, params![space.to_string(), target.db()], |r| {
                    r.get::<_, String>(0)
                })
                .optional()?;
            let Some(epoch) = row else { return Ok(None) };
            Some(epoch)
        } else {
            None
        };
        let sql = if conn.is_shared_cluster() {
            if lock {
                "SELECT epoch FROM shared_spaces s WHERE id=?1 AND owner_account_id=?2 AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id) FOR UPDATE"
            } else {
                "SELECT epoch FROM shared_spaces s WHERE id=?1 AND owner_account_id=?2 AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id) FOR SHARE"
            }
        } else {
            "SELECT epoch FROM shared_spaces s WHERE id=?1 AND owner_account_id=?2 AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)"
        };
        let owned = conn
            .query_row(sql, params![space.to_string(), actor.db()], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(owned.map(|epoch| member.unwrap_or(epoch)))
    }

    pub(crate) fn scope_draft(
        &self,
        space: Uuid,
        actor: AccountId,
        target: AccountId,
    ) -> Result<Option<crate::shared_scope_drafts::Draft>> {
        use crate::shared_scope_drafts::{Draft, Rule};
        let Some(epoch) = Self::scope_draft_epoch(self.conn, space, actor, target, false)? else {
            return Ok(None);
        };
        let found=self.conn.query_row("SELECT revision,rule_json FROM shared_space_scope_drafts WHERE space_id=?1 AND target_account_id=?2 AND target_epoch=?3",params![space.to_string(),target.db(),&epoch],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).optional()?;
        let target_epoch = Uuid::parse_str(&epoch)?;
        match found {
            None => Ok(Some(Draft {
                target_epoch,
                revision: 0,
                rule: Rule::default(),
            })),
            Some((revision, raw)) => {
                let rule: Rule = serde_json::from_str(&raw)?;
                ensure!(revision > 0 && rule.well_formed(), "invalid scope draft");
                Ok(Some(Draft {
                    target_epoch,
                    revision,
                    rule,
                }))
            }
        }
    }

    pub(crate) fn save_scope_draft(
        &self,
        space: Uuid,
        actor: AccountId,
        target: AccountId,
        expected_epoch: Uuid,
        expected: i64,
        rule: &crate::shared_scope_drafts::Rule,
        now: i64,
    ) -> Result<Option<bool>> {
        ensure!(
            expected >= 0 && expected < i64::MAX && rule.well_formed(),
            "invalid scope draft"
        );
        let tx = self.conn.unchecked_immediate_transaction()?;
        let Some(epoch) = Self::scope_draft_epoch(&tx, space, actor, target, true)? else {
            return Ok(None);
        };
        if epoch != expected_epoch.to_string() {
            return Ok(Some(false));
        }
        let raw = serde_json::to_string(rule)?;
        let changed = if expected == 0 {
            tx.execute("INSERT INTO shared_space_scope_drafts(space_id,target_account_id,target_epoch,revision,rule_json,updated) VALUES(?1,?2,?3,1,?4,?5) ON CONFLICT(space_id,target_account_id,target_epoch) DO NOTHING",params![space.to_string(),target.db(),epoch,raw,now])?
        } else {
            tx.execute("UPDATE shared_space_scope_drafts SET revision=revision+1,rule_json=?1,updated=?2 WHERE space_id=?3 AND target_account_id=?4 AND target_epoch=?5 AND revision=?6",params![raw,now,space.to_string(),target.db(),epoch,expected])?
        };
        tx.commit()?;
        Ok(Some(changed == 1))
    }

    // The database marker is permanent once activated; env flags cannot
    // restore unrestricted legacy scope. A mismatch is an error, not legacy.
    fn scoped_static_active(conn: &Connection) -> Result<bool> {
        let version = conn.query_row(
            "SELECT version FROM account_credential_schema WHERE id=1",
            [],
            |r| r.get::<_, i64>(0),
        )?;
        let active = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_scope_mode WHERE id=1)",
            [],
            |r| r.get::<_, bool>(0),
        )?;
        ensure!(
            (version == 1 && !active)
                || (version == 2 && active)
                || (version == 3
                    && active
                    && crate::shared_scope_drafts::dynamic_fixture_enabled()),
            "invalid scoped activation marker"
        );
        Ok(active)
    }

    // The existing membership AND native-consent candidate has already been
    // validated and locked. This check can only narrow it; no instance is a
    // standalone grant. Preserve the parent membership epoch in the row
    // identity, then use the independent instance epoch for the native fence.
    fn scoped_instance(&self, actor: AccountId, row: &MemberDeviceAccess) -> Result<Option<Uuid>> {
        let consent = &row.consent;
        let pool_sql = if self.conn.is_shared_cluster() {
            "SELECT p.device_id FROM shared_space_scoped_pool p JOIN shared_space_scoped_owner_slots o ON o.space_id=p.space_id AND o.owner_account_id=p.owner_account_id WHERE p.space_id=?1 AND p.owner_account_id=?2 AND p.device_id=?3 AND p.share_epoch=?4 FOR SHARE OF p"
        } else {
            "SELECT p.device_id FROM shared_space_scoped_pool p JOIN shared_space_scoped_owner_slots o ON o.space_id=p.space_id AND o.owner_account_id=p.owner_account_id WHERE p.space_id=?1 AND p.owner_account_id=?2 AND p.device_id=?3 AND p.share_epoch=?4"
        };
        let pool = self
            .conn
            .query_row(
                pool_sql,
                params![
                    row.space.id.to_string(),
                    row.owner.db(),
                    consent.device_id.to_string(),
                    consent.share_epoch.to_string()
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if pool.is_none() {
            return Ok(None);
        }
        let sql = if self.conn.is_shared_cluster() {
            "SELECT instance_epoch,receipt_json FROM shared_space_scoped_instances WHERE space_id=?1 AND owner_account_id=?2 AND device_id=?3 AND share_epoch=?4 AND member_account_id=?5 AND membership_epoch=?6 AND revoked IS NULL FOR SHARE"
        } else {
            "SELECT instance_epoch,receipt_json FROM shared_space_scoped_instances WHERE space_id=?1 AND owner_account_id=?2 AND device_id=?3 AND share_epoch=?4 AND member_account_id=?5 AND membership_epoch=?6 AND revoked IS NULL"
        };
        let found = self
            .conn
            .query_row(
                sql,
                params![
                    row.space.id.to_string(),
                    row.owner.db(),
                    consent.device_id.to_string(),
                    consent.share_epoch.to_string(),
                    actor.db(),
                    row.member_epoch.to_string()
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        let Some((epoch, receipt)) = found else {
            return Ok(None);
        };
        let exact = serde_json::from_str::<SharedDeviceConsent>(&receipt)?;
        let epoch = Uuid::parse_str(&epoch)?;
        ensure!(
            !epoch.is_nil() && epoch != row.member_epoch,
            "invalid scoped instance epoch"
        );
        Ok((exact == *consent).then_some(epoch))
    }

    // Exact durable tombstones use the original native receipt and scoped
    // instance epoch. Parent membership epoch remains separate. Caller
    // holds the existing space/membership/request locks in its transaction.
    fn revoke_scoped_instances(
        conn: &Connection,
        space: Uuid,
        member: Option<AccountId>,
        parent: Option<Uuid>,
        device: Option<Uuid>,
        share: Option<Uuid>,
        now: i64,
        native_outbox: bool,
    ) -> Result<()> {
        if !Self::scoped_static_active(conn)? {
            return Ok(());
        }
        let sql = if conn.is_shared_cluster() {
            "SELECT instance_epoch,owner_account_id,device_id,share_epoch,member_account_id,receipt_json FROM shared_space_scoped_instances WHERE space_id=?1 AND (CAST(?2 AS TEXT) IS NULL OR member_account_id=?2) AND (CAST(?3 AS TEXT) IS NULL OR membership_epoch=?3) AND (CAST(?4 AS TEXT) IS NULL OR device_id=?4) AND (CAST(?5 AS TEXT) IS NULL OR share_epoch=?5) AND revoked IS NULL ORDER BY device_id,member_account_id,instance_epoch FOR UPDATE"
        } else {
            "SELECT instance_epoch,owner_account_id,device_id,share_epoch,member_account_id,receipt_json FROM shared_space_scoped_instances WHERE space_id=?1 AND (CAST(?2 AS TEXT) IS NULL OR member_account_id=?2) AND (CAST(?3 AS TEXT) IS NULL OR membership_epoch=?3) AND (CAST(?4 AS TEXT) IS NULL OR device_id=?4) AND (CAST(?5 AS TEXT) IS NULL OR share_epoch=?5) AND revoked IS NULL ORDER BY device_id,member_account_id,instance_epoch"
        };
        let rows = conn
            .prepare(sql)?
            .query_map(
                params![
                    space.to_string(),
                    member.map(AccountId::db),
                    parent.map(|v| v.to_string()),
                    device.map(|v| v.to_string()),
                    share.map(|v| v.to_string())
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )?
            .collect::<Result<Vec<_>>>()?;
        for (epoch, owner, device, share, member, receipt) in rows {
            let exact: SharedDeviceConsent = serde_json::from_str(&receipt)?;
            ensure!(
                exact.valid()
                    && exact.space_id == space
                    && exact.owner_account_id.to_string() == owner
                    && exact.device_id.to_string() == device
                    && exact.share_epoch.to_string() == share,
                "invalid scoped instance receipt"
            );
            ensure!(conn.execute("UPDATE shared_space_scoped_instances SET revoked=?1 WHERE instance_epoch=?2 AND revoked IS NULL",params![now,epoch])?==1,"scoped instance changed");
            if native_outbox {
                conn.execute("INSERT INTO shared_space_member_runtime_revocations(share_epoch,space_id,device_id,owner_account_id,member_account_id,member_epoch,receipt_json,created) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(share_epoch,member_account_id,member_epoch) DO NOTHING",params![share,space.to_string(),device,owner,member,epoch,receipt,now])?;
            }
        }
        Ok(())
    }

    // Static scope application remains internal to isolated fixtures.
    // Desired device IDs may only select existing exact owned share requests.
    // There is no automatic sharing, dynamic expansion or production apply API.
    #[cfg(any(test, feature = "scope-fixture"))]
    pub(crate) fn apply_static_pool(
        &self,
        space: Uuid,
        actor: AccountId,
        devices: &[Uuid],
        now: i64,
    ) -> Result<bool> {
        let desired: std::collections::BTreeSet<_> = devices.iter().copied().collect();
        if desired.len() != devices.len() || desired.iter().any(Uuid::is_nil) || desired.len() > 512
        {
            return Ok(false);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::scoped_static_active(&tx)? || !Self::owner(&tx, space, actor)? {
            return Ok(false);
        }
        if tx.is_shared_cluster() {
            let _:Vec<String>=tx.prepare("SELECT account_id FROM shared_space_members WHERE space_id=?1 ORDER BY account_id FOR UPDATE")?.query_map([space.to_string()],|r|r.get(0))?.collect::<Result<_>>()?;
            if Self::scope_draft_epoch(&tx, space, actor, actor, true)?.is_none() {
                return Ok(false);
            }
        }
        let slot=tx.query_row("SELECT space_id FROM shared_space_scoped_owner_slots WHERE owner_account_id=?1 AND space_id=?2",params![actor.db(),space.to_string()],|r|r.get::<_,String>(0)).optional()?;
        if slot.is_none() {
            return Ok(false);
        }
        let sql = if tx.is_shared_cluster() {
            "SELECT device_id,share_epoch FROM shared_space_device_requests WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL ORDER BY device_id FOR UPDATE"
        } else {
            "SELECT device_id,share_epoch FROM shared_space_device_requests WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL ORDER BY device_id"
        };
        let requests = tx
            .prepare(sql)?
            .query_map(params![space.to_string(), actor.db()], |r| {
                Ok((
                    Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    Uuid::parse_str(&r.get::<_, String>(1)?)?,
                ))
            })?
            .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
        if desired.iter().any(|d| !requests.contains_key(d)) {
            return Ok(false);
        }
        if tx.is_shared_cluster() {
            for (_, epoch) in &requests {
                let _=tx.query_row("SELECT receipt_id FROM shared_space_device_consents WHERE share_epoch=?1 FOR UPDATE",[epoch.to_string()],|r|r.get::<_,String>(0)).optional()?;
            }
        }
        let previous=tx.prepare("SELECT device_id,share_epoch FROM shared_space_scoped_pool WHERE space_id=?1 AND owner_account_id=?2 ORDER BY device_id")?.query_map(params![space.to_string(),actor.db()],|r|Ok((Uuid::parse_str(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?)))?.collect::<Result<std::collections::BTreeMap<_,_>>>()?;
        for (device, epoch) in &previous {
            if !desired.contains(device) || requests.get(device) != Some(epoch) {
                Self::revoke_scoped_instances(
                    &tx,
                    space,
                    None,
                    None,
                    Some(*device),
                    Some(*epoch),
                    now,
                    true,
                )?;
                tx.execute("DELETE FROM shared_space_scoped_pool WHERE space_id=?1 AND owner_account_id=?2 AND device_id=?3 AND share_epoch=?4",params![space.to_string(),actor.db(),device.to_string(),epoch.to_string()])?;
            }
        }
        for device in desired {
            if previous.get(&device) == requests.get(&device) {
                continue;
            }
            let epoch = requests[&device];
            tx.execute("INSERT INTO shared_space_scoped_pool(space_id,owner_account_id,device_id,share_epoch) VALUES(?1,?2,?3,?4)",params![space.to_string(),actor.db(),device.to_string(),epoch.to_string()])?;
        }
        tx.commit()?;
        Ok(true)
    }

    // Apply an explicit subset of the pool for one exact live membership.
    // A pending share has no confirmed receipt and cannot become an instance.
    // No grant is recreated implicitly by re-adding a pool device.
    #[cfg(any(test, feature = "scope-fixture"))]
    pub(crate) fn apply_static_member(
        &self,
        space: Uuid,
        actor: AccountId,
        member: AccountId,
        parent: Uuid,
        devices: &[Uuid],
        now: i64,
    ) -> Result<bool> {
        let desired: std::collections::BTreeSet<_> = devices.iter().copied().collect();
        if actor == member
            || parent.is_nil()
            || desired.len() != devices.len()
            || desired.iter().any(Uuid::is_nil)
            || desired.len() > 512
        {
            return Ok(false);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::scoped_static_active(&tx)? {
            return Ok(false);
        }
        let Some(current) = Self::scope_draft_epoch(&tx, space, actor, member, true)? else {
            return Ok(false);
        };
        if current != parent.to_string() {
            return Ok(false);
        }
        let slot=tx.query_row("SELECT space_id FROM shared_space_scoped_owner_slots WHERE owner_account_id=?1 AND space_id=?2",params![actor.db(),space.to_string()],|r|r.get::<_,String>(0)).optional()?;
        if slot.is_none() {
            return Ok(false);
        }
        let mut receipts = std::collections::BTreeMap::new();
        for device in &desired {
            let found=tx.query_row("SELECT share_epoch FROM shared_space_scoped_pool WHERE space_id=?1 AND owner_account_id=?2 AND device_id=?3",params![space.to_string(),actor.db(),device.to_string()],|r|r.get::<_,String>(0)).optional()?;
            let Some(epoch) = found else { return Ok(false) };
            let epoch = Uuid::parse_str(&epoch)?;
            if !Self::lock_share_mutation(&tx, space, actor, *device, epoch)? {
                return Ok(false);
            }
            let raw=tx.query_row("SELECT c.receipt_json FROM shared_space_device_requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch WHERE r.space_id=?1 AND r.owner_account_id=?2 AND r.device_id=?3 AND r.share_epoch=?4 AND r.revoked IS NULL",params![space.to_string(),actor.db(),device.to_string(),epoch.to_string()],|r|r.get::<_,String>(0)).optional()?;
            let Some(raw) = raw else { return Ok(false) };
            let consent: SharedDeviceConsent = serde_json::from_str(&raw)?;
            ensure!(
                consent.valid()
                    && consent.space_id == space
                    && consent.owner_account_id == actor.as_uuid()
                    && consent.device_id == *device
                    && consent.share_epoch == epoch,
                "invalid scoped native consent"
            );
            receipts.insert(*device, (epoch, raw, consent));
        }
        let existing=tx.prepare("SELECT device_id,share_epoch,membership_epoch,receipt_json FROM shared_space_scoped_instances WHERE space_id=?1 AND member_account_id=?2 AND revoked IS NULL ORDER BY device_id")?.query_map(params![space.to_string(),member.db()],|r|Ok((Uuid::parse_str(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?,Uuid::parse_str(&r.get::<_,String>(2)?)?,serde_json::from_str::<SharedDeviceConsent>(&r.get::<_,String>(3)?)?)))?.collect::<Result<Vec<_>>>()?;
        let mut retained = std::collections::BTreeSet::new();
        for (device, share, old_parent, consent) in existing {
            if old_parent == parent
                && receipts
                    .get(&device)
                    .is_some_and(|(epoch, _, current)| *epoch == share && *current == consent)
            {
                retained.insert(device);
            } else {
                Self::revoke_scoped_instances(
                    &tx,
                    space,
                    Some(member),
                    Some(old_parent),
                    Some(device),
                    Some(share),
                    now,
                    true,
                )?;
            }
        }
        for (device, (epoch, raw, _)) in receipts {
            if retained.contains(&device) {
                continue;
            }
            let instance = Uuid::new_v4();
            tx.execute("INSERT INTO shared_space_scoped_instances(instance_epoch,space_id,owner_account_id,device_id,share_epoch,member_account_id,membership_epoch,receipt_json,created) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![instance.to_string(),space.to_string(),actor.db(),device.to_string(),epoch.to_string(),member.db(),parent.to_string(),raw,now])?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn memory(&self) -> crate::device_memory::Store<'_> {
        crate::device_memory::Store::new(self.conn)
    }

    // Exact OAuth cluster and browser-read paths already hold a PG
    // transaction. Browser mutations and non-cluster paths start their own.
    pub(crate) fn memory_action<R>(
        &self,
        outer_transaction: bool,
        f: impl FnOnce(&crate::device_memory::Store<'_>) -> Result<R>,
    ) -> Result<R> {
        let transaction = if outer_transaction && self.conn.is_shared_cluster() {
            None
        } else {
            Some(self.conn.unchecked_immediate_transaction()?)
        };
        let result = f(&self.memory())?;
        if let Some(tx) = transaction {
            tx.commit()?;
        }
        Ok(result)
    }

    // Memory is owner-private context, not a device job; offline owners
    // may read it. Recheck durable identity and client binding under the
    // live actor transaction, independently of any node's route cache.
    pub(crate) fn cluster_memory_owned(
        &self,
        account: AccountId,
        device: Uuid,
        client: &str,
    ) -> Result<bool> {
        ensure!(self.conn.is_shared_cluster(), "cluster authority required");
        if self.conn.query_row(
            "SELECT id FROM aic_relay.devices WHERE id=?1 AND account_id=?2 AND revoked=0 FOR SHARE",
            params![device.to_string(),account.db()],|r|r.get::<_,String>(0)
        ).optional()?.is_none() {return Ok(false);}
        Ok(self.conn.query_row(
            "SELECT device_id FROM aic_relay.device_bindings WHERE device_id=?1 AND wire_pending=0 AND runtime_contract IS NOT NULL AND (client_id=?2 OR client_id='*') FOR SHARE",
            params![device.to_string(),client],|r|r.get::<_,String>(0)
        ).optional()?.is_some())
    }

    pub(crate) fn native_route(&self, route: Option<crate::storage::ClusterRoute>) -> Self {
        Self {
            conn: self.conn,
            native_route: route,
        }
    }
    fn native_guard(
        &self,
        conn: &Connection,
        owner: AccountId,
        device: Uuid,
        grant: &ai_commander_protocol::wire::AccessGrant,
    ) -> Result<bool> {
        if !conn.is_shared_cluster() {
            return Ok(self.native_route.is_none());
        }
        let Some(route) = self.native_route else {
            return Ok(false);
        };
        let store = SharedSpaces::initialized(conn);
        store.cluster_binding_current(owner, device, grant, route)
    }

    /// Native consent exchanges already carry the exact authenticated route.
    /// In cluster mode the mutation holds request/receipt locks (where
    /// applicable) and the physical device/route/binding fence through commit.
    /// A heartbeat can advance the route lease between those checks; using the
    /// generic SERIALIZABLE snapshot would abort a valid native probe and close
    /// its socket. READ COMMITTED locking reads recheck the current exact
    /// generation/fence after waiting, without retrying a mutation or relaxing
    /// any receipt predicate. Browser and non-cluster writes retain their
    /// existing transaction isolation.
    fn native_mutation_transaction(&self) -> Result<crate::storage::Transaction<'_>> {
        if self.native_route.is_some() {
            if let Some(tx) = self.conn.cluster_authority_transaction()? {
                return Ok(tx);
            }
        }
        self.conn.unchecked_immediate_transaction()
    }

    /// Shared access readers lock the membership/space/request/receipt before
    /// physical device/route rows. Mutations must acquire the same exact
    /// request then receipt before native_guard, never device then request.
    /// Negative old-epoch acknowledgements may legitimately have no live
    /// request; their durable tombstone is checked by the caller separately.
    fn lock_share_mutation(
        conn: &Connection,
        space: Uuid,
        owner: AccountId,
        device: Uuid,
        epoch: Uuid,
    ) -> Result<bool> {
        if !conn.is_shared_cluster() {
            return Ok(true);
        }
        let request = conn
            .query_row(
                "SELECT share_epoch FROM shared_space_device_requests
             WHERE space_id=?1 AND owner_account_id=?2 AND device_id=?3 AND share_epoch=?4
             FOR UPDATE",
                params![
                    space.to_string(),
                    owner.db(),
                    device.to_string(),
                    epoch.to_string()
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if request.is_none() {
            return Ok(false);
        }
        // The request row is already held exclusively, so no concurrent
        // activation/epoch replacement can insert a new matching receipt.
        let _ = conn.query_row(
            "SELECT receipt_id FROM shared_space_device_consents WHERE share_epoch=?1 FOR UPDATE",
            [epoch.to_string()],
            |r| r.get::<_, String>(0),
        ).optional()?;
        Ok(true)
    }

    fn audit(
        conn: &Connection,
        space: Uuid,
        actor: AccountId,
        target: Option<AccountId>,
        action: &str,
        now: i64,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO shared_space_audit(id,space_id,actor_account_id,target_account_id,action,created)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                Uuid::new_v4().to_string(),
                space.to_string(),
                actor.db(),
                target.map(AccountId::db),
                action,
                now
            ],
        )?;
        Ok(())
    }

    pub(crate) fn create(&self, owner: AccountId, name: &str, now: i64) -> Result<Uuid> {
        let name = checked_name(name).ok_or_else(|| anyhow::anyhow!("invalid space name"))?;
        let id = Uuid::new_v4();
        let tx = self.conn.unchecked_immediate_transaction()?;
        tx.execute(
            "INSERT INTO shared_spaces(id,owner_account_id,name,created,epoch) VALUES(?1,?2,?3,?4,?5)",
            params![id.to_string(), owner.db(), name, now, Uuid::new_v4().to_string()],
        )?;
        if Self::scoped_static_active(&tx)? {
            ensure!(tx.execute("INSERT INTO shared_space_scoped_owner_slots(owner_account_id,space_id) VALUES(?1,?2) ON CONFLICT(owner_account_id) DO NOTHING",params![owner.db(),id.to_string()])?==1,"scoped owner already has a space");
        }
        Self::audit(&tx, id, owner, None, "create", now)?;
        tx.commit()?;
        Ok(id)
    }

    fn lifecycle_audit(
        conn: &Connection,
        space: Uuid,
        actor: AccountId,
        action: &str,
        before: &str,
        after: Option<&str>,
        now: i64,
    ) -> Result<()> {
        conn.execute("INSERT INTO shared_space_lifecycle_audit(id,space_id,actor_account_id,action,previous_name,new_name,created)
            VALUES(?1,?2,?3,?4,?5,?6,?7)",params![Uuid::new_v4().to_string(),space.to_string(),actor.db(),action,before,after,now])?;
        Ok(())
    }

    pub(crate) fn rename(&self, space: Uuid, actor: AccountId, name: &str) -> Result<bool> {
        let name = checked_name(name).ok_or_else(|| anyhow::anyhow!("invalid space name"))?;
        let tx = self.conn.unchecked_immediate_transaction()?;
        let sql = if tx.is_shared_cluster() {
            "SELECT s.name FROM shared_spaces s WHERE s.id=?1 AND s.owner_account_id=?2
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id) FOR UPDATE OF s"
        } else {
            "SELECT s.name FROM shared_spaces s WHERE s.id=?1 AND s.owner_account_id=?2
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)"
        };
        let Some(before) = tx
            .query_row(sql, params![space.to_string(), actor.db()], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
        else {
            return Ok(false);
        };
        let changed = tx.execute(
            "UPDATE shared_spaces SET name=?1
             WHERE id=?2 AND owner_account_id=?3
               AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=shared_spaces.id)",
            params![name, space.to_string(), actor.db()],
        )? == 1;
        if changed && before != name {
            Self::lifecycle_audit(
                &tx,
                space,
                actor,
                "rename",
                &before,
                Some(name),
                chrono::Utc::now().timestamp(),
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Soft-delete a shared space owned by `actor`. Paired devices stay intact;
    /// pending invites, memberships, and active/pending device shares are
    /// revoked, and durable native revocation rows remain for Agent ACK.
    pub(crate) fn delete(&self, space: Uuid, actor: AccountId, now: i64) -> Result<bool> {
        if !Self::owner(self.conn, space, actor)? {
            return Ok(false);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        let active = if tx.is_shared_cluster() {
            // Serialize the capability check with old/new node registration.
            // The registry trigger permanently rejects a pre-capability node
            // after any durable tombstone has been created.
            tx.execute_batch("LOCK TABLE aic_cluster.nodes IN SHARE MODE")?;
            let mixed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM aic_cluster.nodes
                WHERE NOT shared_space_delete_v1 AND phase IN ('starting','ready','draining') AND expires_at>clock_timestamp())",[],|r|r.get(0))?;
            ensure!(!mixed, "shared_space_upgrade_pending");
            if !Self::owner(&tx, space, actor)? {
                return Ok(false);
            }
            // Match the runtime reader's membership/space/request/receipt lock order.
            let _:Vec<String>=tx.prepare("SELECT account_id FROM shared_space_members WHERE space_id=?1 ORDER BY account_id FOR UPDATE")?
                .query_map([space.to_string()],|r|r.get(0))?.collect::<Result<_>>()?;
            tx.query_row(
                "SELECT id FROM shared_spaces WHERE id=?1 AND owner_account_id=?2 FOR UPDATE",
                params![space.to_string(), actor.db()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some()
        } else {
            Self::owner(&tx, space, actor)?
        };
        if !active {
            return Ok(false);
        }
        if tx.execute(
            "INSERT INTO shared_space_deletions(space_id,actor_account_id,deleted)
             VALUES(?1,?2,?3) ON CONFLICT(space_id) DO NOTHING",
            params![space.to_string(), actor.db(), now],
        )? != 1
        {
            return Ok(false);
        }
        let req_sql = if tx.is_shared_cluster() {
            "SELECT device_id,share_epoch FROM shared_space_device_requests
             WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL
             ORDER BY device_id,share_epoch FOR UPDATE"
        } else {
            "SELECT device_id,share_epoch FROM shared_space_device_requests
             WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL
             ORDER BY device_id,share_epoch"
        };
        let active_requests: Vec<(Uuid, Uuid)> = tx
            .prepare(req_sql)?
            .query_map(params![space.to_string(), actor.db()], |r| {
                Ok((
                    Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    Uuid::parse_str(&r.get::<_, String>(1)?)?,
                ))
            })?
            .collect::<Result<Vec<_>>>()?;
        if tx.is_shared_cluster() {
            for (_, epoch) in &active_requests {
                let _ = tx
                    .query_row(
                        "SELECT receipt_id FROM shared_space_device_consents WHERE share_epoch=?1 FOR UPDATE",
                        [epoch.to_string()],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?;
            }
        }
        if Self::scoped_static_active(&tx)? {
            Self::revoke_scoped_instances(&tx, space, None, None, None, None, now, true)?;
            tx.execute(
                "DELETE FROM shared_space_scoped_pool WHERE space_id=?1 AND owner_account_id=?2",
                params![space.to_string(), actor.db()],
            )?;
            tx.execute("DELETE FROM shared_space_scoped_owner_slots WHERE space_id=?1 AND owner_account_id=?2",params![space.to_string(),actor.db()])?;
        }
        tx.execute(
            "INSERT INTO shared_space_device_revocations(share_epoch,space_id,device_id,owner_account_id,space_name,receipt_json,created)
             SELECT r.share_epoch,r.space_id,r.device_id,r.owner_account_id,s.name,c.receipt_json,?1
             FROM shared_space_device_requests r JOIN shared_spaces s ON s.id=r.space_id
             LEFT JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.space_id=?2 AND r.owner_account_id=?3 AND r.revoked IS NULL
             ON CONFLICT(share_epoch) DO NOTHING",
            params![now, space.to_string(), actor.db()],
        )?;
        tx.execute(
            "INSERT INTO shared_space_revoked_consents(share_epoch,space_id,device_id,owner_account_id,receipt_json,revoked)
             SELECT r.share_epoch,r.space_id,r.device_id,r.owner_account_id,c.receipt_json,?1
             FROM shared_space_device_requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.space_id=?2 AND r.owner_account_id=?3 AND r.revoked IS NULL
             ON CONFLICT(share_epoch) DO NOTHING",
            params![now, space.to_string(), actor.db()],
        )?;
        tx.execute(
            "DELETE FROM shared_space_device_consents
             WHERE share_epoch IN (
                 SELECT share_epoch FROM shared_space_device_requests
                 WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL
             )",
            params![space.to_string(), actor.db()],
        )?;
        tx.execute(
            "UPDATE shared_space_device_requests SET revoked=?1
             WHERE space_id=?2 AND owner_account_id=?3 AND revoked IS NULL",
            params![now, space.to_string(), actor.db()],
        )?;
        for (device, epoch) in active_requests {
            Self::device_audit(&tx, space, device, actor, epoch, "cancel_request", now)?;
        }
        tx.execute(
            "UPDATE shared_space_invites SET revoked=?1
             WHERE space_id=?2 AND consumed IS NULL AND revoked IS NULL",
            params![now, space.to_string()],
        )?;
        let member_ids: Vec<AccountId> = tx
            .prepare(
                "SELECT account_id FROM shared_space_members
                 WHERE space_id=?1 ORDER BY account_id",
            )?
            .query_map([space.to_string()], |r| {
                AccountId::from_db(&r.get::<_, String>(0)?)
            })?
            .collect::<Result<Vec<_>>>()?;
        tx.execute(
            "DELETE FROM shared_space_members WHERE space_id=?1",
            [space.to_string()],
        )?;
        for member in member_ids {
            let revision = Self::next_invitation_revision(&tx, space)?;
            tx.execute(
                "INSERT INTO shared_space_member_revocations(space_id,account_id,revoked_revision)
                 VALUES(?1,?2,?3) ON CONFLICT(space_id,account_id) DO UPDATE
                 SET revoked_revision=excluded.revoked_revision
                 WHERE shared_space_member_revocations.revoked_revision<excluded.revoked_revision",
                params![space.to_string(), member.db(), revision],
            )?;
            Self::audit(&tx, space, actor, Some(member), "remove", now)?;
        }
        let name = tx.query_row(
            "SELECT name FROM shared_spaces WHERE id=?1 AND owner_account_id=?2",
            params![space.to_string(), actor.db()],
            |r| r.get::<_, String>(0),
        )?;
        Self::lifecycle_audit(&tx, space, actor, "delete", &name, None, now)?;
        tx.commit()?;
        Ok(true)
    }

    fn owner(conn: &Connection, space: Uuid, actor: AccountId) -> Result<bool> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_spaces s WHERE s.id=?1 AND s.owner_account_id=?2
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id))",
            params![space.to_string(), actor.db()],
            |r| r.get(0),
        )
    }

    pub(crate) fn role(&self, space: Uuid, actor: AccountId) -> Result<Option<Role>> {
        if Self::owner(self.conn, space, actor)? {
            return Ok(Some(Role::Owner));
        }
        let member: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_members m WHERE m.space_id=?1 AND m.account_id=?2
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=m.space_id))",
            params![space.to_string(), actor.db()],
            |r| r.get(0),
        )?;
        Ok(member.then_some(Role::Member))
    }

    /// Cluster browser projections are scoped to the currently verified
    /// member rows for their synchronous response. A peer membership
    /// removal must serialize against this snapshot, never owner impersonation.
    pub(crate) fn lock_browser_memberships(&self, actor: AccountId) -> Result<()> {
        if self.conn.is_shared_cluster() {
            let _:Vec<String>=self.conn.prepare("SELECT space_id FROM shared_space_members WHERE account_id=?1 ORDER BY space_id FOR SHARE")?
                .query_map([actor.db()],|row|row.get::<_,String>(0))?.collect::<Result<_>>()?;
        }
        Ok(())
    }

    pub(crate) fn list(&self, actor: AccountId) -> Result<Vec<SpaceSummary>> {
        self.conn
            .prepare(
                "SELECT s.id,s.name,'owner' AS role FROM shared_spaces s WHERE s.owner_account_id=?1
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
             UNION ALL
             SELECT s.id,s.name,'member' AS role FROM shared_space_members m
             JOIN shared_spaces s ON s.id=m.space_id WHERE m.account_id=?1
             AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
             ORDER BY name,id",
            )?
            .query_map([actor.db()], |r| {
                let role: String = r.get(2)?;
                Ok(SpaceSummary {
                    id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    name: r.get(1)?,
                    role: if role == "owner" {
                        Role::Owner
                    } else {
                        Role::Member
                    },
                })
            })?
            .collect()
    }

    pub(crate) fn members(
        &self,
        space: Uuid,
        actor: AccountId,
    ) -> Result<Option<Vec<MemberSummary>>> {
        // Only the owner is entitled to see verified member email addresses.
        if !Self::owner(self.conn, space, actor)? {
            return Ok(None);
        }
        let rows = self
            .conn
            .prepare(
                "SELECT m.account_id,COALESCE(e.email,(
                 SELECT p.email FROM shared_space_oidc_mail p JOIN tenant_oidc_identities i
                 ON i.issuer=p.issuer AND i.subject=p.subject AND i.account_id=p.account_id
                 WHERE p.account_id=m.account_id AND p.verified>0 ORDER BY p.verified DESC,p.email LIMIT 1
             )),m.joined FROM shared_space_members m
             LEFT JOIN local_account_mail e ON e.account_id=m.account_id AND e.verified>0
             WHERE m.space_id=?1 ORDER BY m.joined,m.account_id",
            )?
            .query_map([space.to_string()], |r| {
                Ok(MemberSummary {
                    account_id: AccountId::from_db(&r.get::<_, String>(0)?)?.as_uuid(),
                    email: r.get(1)?,
                    joined: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(rows))
    }

    // Raw token is returned once, never stored; no live mail is sent here.
    pub(crate) fn invite(
        &self,
        space: Uuid,
        actor: AccountId,
        email: &EmailAddress,
        now: i64,
    ) -> Result<Option<String>> {
        Ok(self
            .invite_with_delivery(space, actor, email, now, false)?
            .map(|(token, _, _)| token))
    }

    /// An email attempt is a separate opt-in side effect. Reserve its abuse
    /// allowance in the same serializable transaction as the exact invitation:
    /// concurrent clicks cannot create multiple deliveries to a recipient.
    /// Existing code-only invitations remain available as the safe fallback.
    pub(crate) fn invite_with_delivery(
        &self,
        space: Uuid,
        actor: AccountId,
        email: &EmailAddress,
        now: i64,
        request_delivery: bool,
    ) -> Result<Option<(String, i64, bool)>> {
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::owner(&tx, space, actor)? {
            return Ok(None);
        }
        let delivery_allowed = if request_delivery {
            // Count issued invitations, even if the provider failed or the
            // invitation was revoked. No sender reset, replay, or raw token
            // persistence is needed. The allowance is scoped to this owner.
            let recent: i64 = tx.query_row(
                "SELECT COUNT(*) FROM shared_space_invites i
                 JOIN shared_spaces s ON s.id=i.space_id
                 WHERE s.owner_account_id=?1 AND i.created>?2",
                params![actor.db(), now.saturating_sub(600)],
                |r| r.get(0),
            )?;
            let duplicate: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM shared_space_invites i
                 JOIN shared_spaces s ON s.id=i.space_id
                 WHERE s.owner_account_id=?1 AND i.email=?2 AND i.created>?3)",
                params![actor.db(), email.as_str(), now.saturating_sub(60)],
                |r| r.get(0),
            )?;
            recent < 20 && !duplicate
        } else {
            false
        };
        let raw = secret();
        let expiry = now
            .checked_add(INVITE_SECONDS)
            .ok_or_else(|| anyhow::anyhow!("invalid expiry"))?;
        tx.execute(
            "INSERT INTO shared_space_invites(token_hash,space_id,email,created,expires)
             VALUES(?1,?2,?3,?4,?5)",
            params![
                token_hash(&raw),
                space.to_string(),
                email.as_str(),
                now,
                expiry
            ],
        )?;
        let revision = Self::next_invitation_revision(&tx, space)?;
        tx.execute(
            "INSERT INTO shared_space_invitation_order(token_hash,space_id,revision)
             VALUES(?1,?2,?3)",
            params![token_hash(&raw), space.to_string(), revision],
        )?;
        Self::audit(&tx, space, actor, None, "invite", now)?;
        tx.commit()?;
        Ok(Some((raw, expiry, delivery_allowed)))
    }

    pub(crate) fn accept(&self, actor: AccountId, raw: &str, now: i64) -> Result<Option<Uuid>> {
        if raw.len() != 43
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Ok(None);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        let hashed = token_hash(raw);
        let space: Option<String> = tx
            .query_row(
                "WITH verified_mail(account_id,email) AS (
                   SELECT account_id,email FROM local_account_mail WHERE verified>0
                   UNION
                   SELECT p.account_id,p.email FROM shared_space_oidc_mail p
                   JOIN tenant_oidc_identities oidc ON oidc.issuer=p.issuer
                     AND oidc.subject=p.subject AND oidc.account_id=p.account_id
                   WHERE p.verified>0
                 )
                 SELECT i.space_id FROM shared_space_invites i
                 JOIN shared_space_invitation_order o ON o.token_hash=i.token_hash AND o.space_id=i.space_id
                 WHERE i.token_hash=?1 AND i.created<=?3 AND i.expires>?3
                   AND i.consumed IS NULL AND i.revoked IS NULL
                   AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=i.space_id)
                   AND EXISTS(SELECT 1 FROM verified_mail p WHERE p.email=i.email AND p.account_id=?2)
                   AND NOT EXISTS(SELECT 1 FROM verified_mail p WHERE p.email=i.email AND p.account_id<>?2)
                   AND NOT EXISTS(SELECT 1 FROM shared_space_member_revocations r
                     WHERE r.space_id=i.space_id AND r.account_id=?2 AND r.revoked_revision>=o.revision)",
                params![&hashed, actor.db(), now],
                |r| r.get(0),
            )
            .optional()?;
        let Some(space) = space else {
            return Ok(None);
        };
        let space = Uuid::parse_str(&space)?;
        if Self::owner(&tx, space, actor)? {
            return Ok(None);
        }
        // CAS within the serializable transaction: exactly one redemption.
        if tx.execute(
            "UPDATE shared_space_invites SET consumed=?1
             WHERE token_hash=?2 AND consumed IS NULL AND revoked IS NULL AND expires>?1",
            params![now, hashed],
        )? != 1
        {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO shared_space_members(space_id,account_id,joined,epoch)
             VALUES(?1,?2,?3,?4) ON CONFLICT(space_id,account_id) DO NOTHING",
            params![
                space.to_string(),
                actor.db(),
                now,
                Uuid::new_v4().to_string()
            ],
        )?;
        Self::audit(&tx, space, actor, Some(actor), "accept", now)?;
        tx.commit()?;
        Ok(Some(space))
    }

    // This records only a request. The caller verifies exact durable device
    // ownership separately against the relay registry; execution cannot consult
    // this table until explicit native activation exists. A revoked device or
    // stale grant must be rejected again at activation.
    pub(crate) fn request_device(
        &self,
        space: Uuid,
        actor: AccountId,
        device: Uuid,
        now: i64,
    ) -> Result<Option<Uuid>> {
        if device.is_nil() {
            return Ok(None);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::owner(&tx, space, actor)? {
            return Ok(None);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT share_epoch FROM shared_space_device_requests
                 WHERE space_id=?1 AND device_id=?2 AND owner_account_id=?3 AND revoked IS NULL",
                params![space.to_string(), device.to_string(), actor.db()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            return Ok(Some(Uuid::parse_str(&existing)?));
        }
        let epoch = Uuid::new_v4();
        let changed = tx.execute(
            "INSERT INTO shared_space_device_requests(space_id,device_id,owner_account_id,share_epoch,created)
             VALUES(?1,?2,?3,?4,?5) ON CONFLICT(space_id,device_id) DO UPDATE
             SET share_epoch=excluded.share_epoch,created=excluded.created,revoked=NULL
             WHERE shared_space_device_requests.owner_account_id=excluded.owner_account_id
               AND shared_space_device_requests.revoked IS NOT NULL",
            params![space.to_string(), device.to_string(), actor.db(), epoch.to_string(), now],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        Self::device_audit(&tx, space, device, actor, epoch, "request", now)?;
        tx.commit()?;
        Ok(Some(epoch))
    }

    pub(crate) fn requested_devices(
        &self,
        space: Uuid,
        actor: AccountId,
    ) -> Result<Option<Vec<DeviceShareRequest>>> {
        // Pending identities are visible to owners only.
        if !Self::owner(self.conn, space, actor)? {
            return Ok(None);
        }
        let rows = self.conn.prepare(
            "SELECT r.device_id,r.share_epoch,r.created,
                    CASE WHEN c.share_epoch IS NULL THEN 'pending_local_consent' ELSE 'approved' END
             FROM shared_space_device_requests r
             LEFT JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.space_id=?1 AND r.owner_account_id=?2 AND r.revoked IS NULL ORDER BY r.created,r.device_id",
        )?.query_map(params![space.to_string(), actor.db()], |r| {
            Ok(DeviceShareRequest {
                device_id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                share_epoch: Uuid::parse_str(&r.get::<_, String>(1)?)?,
                created: r.get(2)?,
                state: r.get(3)?,
            })
        })?.collect::<Result<Vec<_>>>()?;
        Ok(Some(rows))
    }

    pub(crate) fn cluster_owner_managed_ready(&self) -> Result<bool> {
        if !self.conn.is_shared_cluster() {
            return Ok(true);
        }
        self.conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM aic_cluster.nodes
             WHERE phase IN ('starting','ready','draining')
               AND expires_at>clock_timestamp() AND NOT owner_managed_sharing_v1)",
            [],
            |row| row.get::<_, bool>(0),
        )
    }

    pub(crate) fn cluster_owner_sharing_modes(
        &self,
        owner: AccountId,
    ) -> Result<std::collections::BTreeMap<Uuid, String>> {
        if !self.conn.is_shared_cluster() {
            return Ok(std::collections::BTreeMap::new());
        }
        let rows = self
            .conn
            .prepare(
                "SELECT r.device_id,r.owner_managed_sharing FROM aic_cluster.device_routes r
             JOIN aic_cluster.nodes n ON n.id=r.node_id
             JOIN aic_relay.devices d ON d.id=r.device_id AND d.account_id=r.account_id
             WHERE r.account_id=?1 AND d.revoked=0 AND r.ready
               AND r.expires_at>clock_timestamp() AND n.expires_at>clock_timestamp()
               AND n.phase IN ('ready','draining')
               AND r.sharing_seen_generation=r.generation AND r.owner_managed_sharing IS NOT NULL",
            )?
            .query_map([owner.db()], |row| {
                Ok((
                    Uuid::parse_str(&row.get::<_, String>(0)?)?,
                    if row.get::<_, bool>(1)? {
                        "owner_managed"
                    } else {
                        "upgrade_required"
                    }
                    .to_owned(),
                ))
            })?
            .collect::<Result<std::collections::BTreeMap<_, _>>>()?;
        Ok(rows)
    }

    // Called only after the transport has authenticated the exact device
    // and current access grant. No browser account can use this function to
    // approve a share. A pending request is not a runnable authorization.
    pub(crate) fn pending_device_consents(
        &self,
        owner: AccountId,
        stamp: &FamilyStamp,
    ) -> Result<Vec<SharedSpaceConsentRequest>> {
        if !stamp.valid() {
            return Ok(Vec::new());
        }
        self.conn
            .prepare(
                "SELECT s.id,s.name,r.share_epoch FROM shared_space_device_requests r
                 JOIN shared_spaces s ON s.id=r.space_id AND s.owner_account_id=r.owner_account_id
                 LEFT JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
                 WHERE r.owner_account_id=?1 AND r.device_id=?2 AND r.revoked IS NULL
                   AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
                   AND c.share_epoch IS NULL ORDER BY s.id",
            )?
            .query_map(params![owner.db(), stamp.device_id.to_string()], |r| {
                let share_epoch = Uuid::parse_str(&r.get::<_, String>(2)?)?;
                Ok(SharedSpaceConsentRequest {
                    request_id: share_epoch,
                    owner_account_id: owner.as_uuid(),
                    space_id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    space_name: r.get(1)?,
                    share_epoch,
                    stamp: stamp.clone(),
                })
            })?
            .collect()
    }

    pub(crate) fn owned_space_labels(
        &self,
        owner: AccountId,
    ) -> Result<std::collections::BTreeMap<Uuid, Vec<SharedSpaceLabel>>> {
        let rows = self
            .conn
            .prepare(
                "SELECT r.device_id,s.id,s.name FROM shared_space_device_requests r
             JOIN shared_spaces s ON s.id=r.space_id AND s.owner_account_id=r.owner_account_id
             JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.owner_account_id=?1 AND r.revoked IS NULL
               AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
             ORDER BY r.device_id,s.name,s.id",
            )?
            .query_map([owner.db()], |r| {
                Ok((
                    Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    SharedSpaceLabel {
                        id: Uuid::parse_str(&r.get::<_, String>(1)?)?,
                        name: r.get(2)?,
                    },
                ))
            })?
            .collect::<Result<Vec<_>>>()?;
        let mut devices: std::collections::BTreeMap<Uuid, Vec<SharedSpaceLabel>> =
            std::collections::BTreeMap::new();
        let scoped = Self::scoped_static_active(self.conn)?;
        for (id, space) in rows {
            if scoped {
                let present:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM shared_space_scoped_pool p JOIN shared_space_scoped_owner_slots o ON o.space_id=p.space_id AND o.owner_account_id=p.owner_account_id JOIN shared_space_device_requests r ON r.space_id=p.space_id AND r.device_id=p.device_id AND r.owner_account_id=p.owner_account_id AND r.share_epoch=p.share_epoch AND r.revoked IS NULL WHERE p.space_id=?1 AND p.owner_account_id=?2 AND p.device_id=?3)",params![space.id.to_string(),owner.db(),id.to_string()],|r|r.get(0))?;
                if !present {
                    continue;
                }
            }
            devices.entry(id).or_default().push(space);
        }
        Ok(devices)
    }

    pub(crate) fn native_member_revocations(
        &self,
        owner: AccountId,
        stamp: &FamilyStamp,
    ) -> Result<Vec<NativeMemberRevoke>> {
        let rows=self.conn.prepare(
            "SELECT receipt_json,member_account_id,member_epoch FROM shared_space_member_runtime_revocations
             WHERE owner_account_id=?1 AND device_id=?2 ORDER BY created,share_epoch,member_account_id",
        )?.query_map(params![owner.db(),stamp.device_id.to_string()],|r|{
            let consent:SharedDeviceConsent=serde_json::from_str(&r.get::<_,String>(0)?)?;
            ensure!(consent.owner_account_id==owner.as_uuid(),"member revocation owner changed");
            if !consent.matches_device(stamp){return Ok(None);}
            Ok(Some(NativeMemberRevoke{consent,member_account:Uuid::parse_str(&r.get::<_,String>(1)?)?,
                member_epoch:Uuid::parse_str(&r.get::<_,String>(2)?)?}))
        })?.filter_map(|r|match r{Ok(Some(v))=>Some(Ok(v)),Ok(None)=>None,Err(e)=>Some(Err(e))}).collect::<Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub(crate) fn acknowledge_native_member_revocation(
        &self,
        owner: AccountId,
        revoke: &NativeMemberRevoke,
    ) -> Result<bool> {
        let tx = self.native_mutation_transaction()?;
        if !self.native_guard(
            &tx,
            owner,
            revoke.consent.device_id,
            &revoke.consent.access_grant,
        )? {
            return Ok(false);
        }
        let changed=tx.execute(
            "DELETE FROM shared_space_member_runtime_revocations WHERE share_epoch=?1 AND owner_account_id=?2
             AND member_account_id=?3 AND member_epoch=?4 AND device_id=?5",
            params![revoke.consent.share_epoch.to_string(),owner.db(),revoke.member_account.to_string(),
                revoke.member_epoch.to_string(),revoke.consent.device_id.to_string()],
        )?==1;
        tx.commit()?;
        Ok(changed)
    }

    pub(crate) fn native_revocations(
        &self,
        owner: AccountId,
        stamp: &FamilyStamp,
    ) -> Result<Vec<NativeConsentRevoke>> {
        self.conn
            .prepare(
                "SELECT r.space_id,r.space_name,r.share_epoch,r.receipt_json
             FROM shared_space_device_revocations r
             WHERE r.owner_account_id=?1 AND r.device_id=?2 ORDER BY r.created,r.share_epoch",
            )?
            .query_map(params![owner.db(), stamp.device_id.to_string()], |r| {
                let epoch = Uuid::parse_str(&r.get::<_, String>(2)?)?;
                let request = SharedSpaceConsentRequest {
                    request_id: epoch,
                    owner_account_id: owner.as_uuid(),
                    space_id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    space_name: r.get(1)?,
                    share_epoch: epoch,
                    stamp: stamp.clone(),
                };
                let expected = r
                    .get::<_, Option<String>>(3)?
                    .map(|v| serde_json::from_str::<SharedDeviceConsent>(&v))
                    .transpose()?;
                ensure!(request.valid(), "invalid persisted share revocation");
                Ok(NativeConsentRevoke { request, expected })
            })?
            .collect()
    }

    pub(crate) fn acknowledge_native_revocation(
        &self,
        owner: AccountId,
        request: &SharedSpaceConsentRequest,
    ) -> Result<bool> {
        if !request.valid() || request.owner_account_id != owner.as_uuid() {
            return Ok(false);
        }
        let tx = self.native_mutation_transaction()?;
        if !self.native_guard(
            &tx,
            owner,
            request.stamp.device_id,
            &request.stamp.access_grant,
        )? {
            return Ok(false);
        }
        let changed = tx.execute(
            "DELETE FROM shared_space_device_revocations WHERE share_epoch=?1 AND space_id=?2
             AND device_id=?3 AND owner_account_id=?4 AND space_name=?5",
            params![
                request.share_epoch.to_string(),
                request.space_id.to_string(),
                request.stamp.device_id.to_string(),
                owner.db(),
                &request.space_name
            ],
        )? == 1;
        tx.commit()?;
        Ok(changed)
    }

    pub(crate) fn native_consent_probes(
        &self,
        owner: AccountId,
        stamp: &FamilyStamp,
    ) -> Result<Vec<NativeConsentProbe>> {
        if !stamp.valid() {
            return Ok(Vec::new());
        }
        self.conn
            .prepare(
                "SELECT s.id,s.name,r.share_epoch,c.receipt_json
             FROM shared_space_device_requests r
             JOIN shared_spaces s ON s.id=r.space_id AND s.owner_account_id=r.owner_account_id
             LEFT JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.owner_account_id=?1 AND r.device_id=?2 AND r.revoked IS NULL
               AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
             ORDER BY s.id",
            )?
            .query_map(params![owner.db(), stamp.device_id.to_string()], |r| {
                let share_epoch = Uuid::parse_str(&r.get::<_, String>(2)?)?;
                let request = SharedSpaceConsentRequest {
                    request_id: share_epoch,
                    owner_account_id: owner.as_uuid(),
                    space_id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                    space_name: r.get(1)?,
                    share_epoch,
                    stamp: stamp.clone(),
                };
                let expected: Option<SharedDeviceConsent> = r
                    .get::<_, Option<String>>(3)?
                    .map(|raw| serde_json::from_str::<SharedDeviceConsent>(&raw))
                    .transpose()?;
                ensure!(request.valid(), "invalid native share request");
                // A changed grant requires a new owner share epoch, not implicit
                // re-approval under a different pairing/credential.
                if expected
                    .as_ref()
                    .is_some_and(|receipt| !request.matches_consent(receipt))
                {
                    return Ok(None);
                }
                Ok(Some(NativeConsentProbe { request, expected }))
            })?
            .filter_map(|row| match row {
                Ok(Some(probe)) => Some(Ok(probe)),
                Ok(None) => None,
                Err(e) => Some(Err(e)),
            })
            .collect()
    }

    pub(crate) fn runtime_audit_recent(
        &self,
        space: Uuid,
        actor: AccountId,
        before: Option<(i64, Uuid)>,
    ) -> Result<Option<Vec<RuntimeAuditSummary>>> {
        let Some(role) = self.role(space, actor)? else {
            return Ok(None);
        };
        let (time, id) = before.map_or((i64::MAX, "~".to_owned()), |(t, id)| (t, id.to_string()));
        let member = if role == Role::Member {
            Some(actor.db())
        } else {
            None
        };
        let rows=self.conn.prepare(
            "SELECT id,actor_account_id,device_id,tool,outcome,created FROM shared_space_runtime_audit
             WHERE space_id=?1 AND (CAST(?2 AS TEXT) IS NULL OR actor_account_id=?2)
             AND (created<?3 OR (created=?3 AND id<?4))
             ORDER BY created DESC,id DESC LIMIT 50"
        )?.query_map(params![space.to_string(),member,time,id],|r|Ok(RuntimeAuditSummary{
            id:Uuid::parse_str(&r.get::<_,String>(0)?)?,
            actor_account_id:Uuid::parse_str(&r.get::<_,String>(1)?)?,
            device_id:Uuid::parse_str(&r.get::<_,String>(2)?)?,
            tool:r.get(3)?,outcome:r.get(4)?,created:r.get(5)?,
        }))?.collect::<Result<Vec<_>>>()?;
        Ok(Some(rows))
    }

    pub(crate) fn record_runtime_audit(
        &self,
        access: &MemberDeviceAccess,
        actor: AccountId,
        lease: Uuid,
        call_id: Uuid,
        client_digest: [u8; 32],
        oauth_family: Uuid,
        tool: &str,
        outcome: &str,
        now: i64,
    ) -> Result<()> {
        ensure!(
            actor != access.owner
                && !lease.is_nil()
                && !call_id.is_nil()
                && client_digest != [0; 32]
                && !oauth_family.is_nil(),
            "invalid shared runtime audit"
        );
        let client_digest: String = client_digest.iter().map(|v| format!("{v:02x}")).collect();
        self.conn.execute(
            "INSERT INTO shared_space_runtime_audit(id,space_id,device_id,actor_account_id,share_epoch,member_epoch,lease_id,call_id,client_digest,oauth_family_id,tool,outcome,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![Uuid::new_v4().to_string(),access.space.id.to_string(),access.consent.device_id.to_string(),
                actor.db(),access.consent.share_epoch.to_string(),access.member_epoch.to_string(),lease.to_string(),
                call_id.to_string(),client_digest,oauth_family.to_string(),tool,outcome,now],
        )?;
        Ok(())
    }

    // A future authenticated native runtime endpoint must re-check the
    // exact device token, durable owner, grant, generation and advertised
    // shared-space capability before calling this operation. A browser
    // role or a legacy device transfer grant is never a substitute.
    pub(crate) fn activate_device_consent(
        &self,
        owner: AccountId,
        current: &FamilyStamp,
        decision: &SharedSpaceConsentDecision,
        now: i64,
    ) -> Result<bool> {
        let SharedSpaceConsentDecision::Approved {
            request_id,
            consent,
        } = decision
        else {
            return Ok(false);
        };
        if consent.owner_account_id != owner.as_uuid()
            || !consent.matches_device(current)
            || *request_id != consent.share_epoch
        {
            return Ok(false);
        }
        let tx = self.native_mutation_transaction()?;
        if !Self::lock_share_mutation(
            &tx,
            consent.space_id,
            owner,
            consent.device_id,
            consent.share_epoch,
        )? {
            return Ok(false);
        }

        if !(self.native_guard(&tx, owner, current.device_id, &current.access_grant)?) {
            return Ok(false);
        }
        let valid: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_device_requests r
             JOIN shared_spaces s ON s.id=r.space_id AND s.owner_account_id=r.owner_account_id
             WHERE r.space_id=?1 AND r.device_id=?2 AND r.owner_account_id=?3
               AND r.share_epoch=?4 AND r.revoked IS NULL
               AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id))",
            params![
                consent.space_id.to_string(),
                consent.device_id.to_string(),
                owner.db(),
                consent.share_epoch.to_string()
            ],
            |r| r.get(0),
        )?;
        if !valid {
            return Ok(false);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT receipt_json FROM shared_space_device_consents WHERE share_epoch=?1",
                [consent.share_epoch.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            let previous: SharedDeviceConsent = serde_json::from_str(&existing)?;
            return Ok(previous == *consent);
        }
        let changed = tx.execute(
            "INSERT INTO shared_space_device_consents(share_epoch,receipt_id,receipt_json,activated)
             VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
            params![consent.share_epoch.to_string(), consent.local_consent_id.to_string(),
                serde_json::to_string(consent)?, now],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        Self::consent_audit(&tx, owner, consent, "activate", now)?;
        tx.commit()?;
        Ok(true)
    }

    // Candidate grants for one real actor; the dispatcher must additionally
    // verify the actor's exact OAuth family/client and live native receipt.
    // No owner group joins or device credentials. Multiple authorized spaces
    // may yield candidates for one device; projection deduplicates by ID.
    pub(crate) fn member_device_access(
        &self,
        actor: AccountId,
        device: Option<Uuid>,
        space: Option<Uuid>,
    ) -> Result<Vec<MemberDeviceAccess>> {
        let sql = if self.conn.is_shared_cluster() {
            // Do not let a planner's multi-table rowmark order invert the
            // mutation order. All candidate row locks are held through the
            // same transaction; a concurrent revoke is rechecked by PG's
            // READ COMMITTED locking SELECT before a receipt can be used.
            "WITH members AS MATERIALIZED (
                SELECT s.id AS space_id,s.name,s.owner_account_id,m.epoch AS member_epoch
                FROM shared_space_members m JOIN shared_spaces s ON s.id=m.space_id
                WHERE m.account_id=?1 AND (CAST(?3 AS TEXT) IS NULL OR s.id=?3)
                  AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
                ORDER BY m.account_id,m.space_id FOR SHARE OF m,s
             ), requests AS MATERIALIZED (
                SELECT m.space_id,m.name,m.owner_account_id,m.member_epoch,r.device_id,r.share_epoch
                FROM members m JOIN shared_space_device_requests r
                  ON r.space_id=m.space_id AND r.owner_account_id=m.owner_account_id
                WHERE r.revoked IS NULL AND (CAST(?2 AS TEXT) IS NULL OR r.device_id=?2)
                  AND EXISTS(SELECT 1 FROM shared_space_device_consents c WHERE c.share_epoch=r.share_epoch)
                ORDER BY r.device_id,r.space_id,r.share_epoch FOR SHARE OF r
             ), receipts AS MATERIALIZED (
                SELECT r.space_id,r.name,r.owner_account_id,r.member_epoch,c.receipt_json,r.device_id,r.share_epoch
                FROM requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
                ORDER BY r.device_id,r.space_id,r.share_epoch FOR SHARE OF c
             ) SELECT space_id,name,owner_account_id,member_epoch,receipt_json,device_id,share_epoch
               FROM receipts ORDER BY device_id,name,space_id"
        } else {
            "SELECT s.id,s.name,s.owner_account_id,m.epoch,c.receipt_json,r.device_id,r.share_epoch
             FROM shared_space_members m JOIN shared_spaces s ON s.id=m.space_id
             JOIN shared_space_device_requests r ON r.space_id=s.id
               AND r.owner_account_id=s.owner_account_id AND r.revoked IS NULL
             JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE m.account_id=?1 AND (CAST(?2 AS TEXT) IS NULL OR r.device_id=?2)
               AND (CAST(?3 AS TEXT) IS NULL OR s.id=?3)
               AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id)
             ORDER BY r.device_id,s.name,s.id"
        };
        let rows = self
            .conn
            .prepare(sql)?
            .query_map(
                params![
                    actor.db(),
                    device.map(|v| v.to_string()),
                    space.map(|v| v.to_string())
                ],
                |r| {
                    let owner = AccountId::from_db(&r.get::<_, String>(2)?)?;
                    let space = SharedSpaceLabel {
                        id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                        name: r.get(1)?,
                    };
                    let consent: SharedDeviceConsent =
                        serde_json::from_str(&r.get::<_, String>(4)?)?;
                    let member_epoch = Uuid::parse_str(&r.get::<_, String>(3)?)?;
                    ensure!(
                        consent.valid()
                            && consent.space_id == space.id
                            && consent.owner_account_id == owner.as_uuid()
                            && consent.device_id == Uuid::parse_str(&r.get::<_, String>(5)?)?
                            && consent.share_epoch == Uuid::parse_str(&r.get::<_, String>(6)?)?
                            && actor != owner
                            && !member_epoch.is_nil(),
                        "invalid durable sharing receipt"
                    );
                    Ok(MemberDeviceAccess {
                        space,
                        owner,
                        member_epoch,
                        consent,
                    })
                },
            )?
            .collect::<Result<Vec<_>>>()?;
        if !Self::scoped_static_active(self.conn)? {
            return Ok(rows);
        }
        let mut scoped = Vec::new();
        for mut row in rows {
            if let Some(epoch) = self.scoped_instance(actor, &row)? {
                row.member_epoch = epoch;
                scoped.push(row);
            }
        }
        Ok(scoped)
    }

    /// Called under the live actor transaction. Both owned and delegated
    /// endpoints retain their physical owner; never substitute the member.
    pub(crate) fn cluster_owned_authority_current(
        &self,
        owner: AccountId,
        device: Uuid,
        route: crate::storage::ClusterRoute,
    ) -> Result<bool> {
        if !self.conn.is_shared_cluster() {
            return Ok(false);
        }
        // Registry claim/publish/renew lock the physical device before
        // changing its route. A joined FOR SHARE OF r,d may lock the route
        // first, deadlocking a lease heartbeat. Lock separately in order.
        let device_current = self
            .conn
            .query_row(
                "SELECT id FROM aic_relay.devices
             WHERE id=?1 AND account_id=?2 AND revoked=0 FOR SHARE",
                params![device.to_string(), owner.db()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some();
        if !device_current {
            return Ok(false);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT r.device_id FROM aic_cluster.device_routes r
             JOIN aic_cluster.nodes n ON n.id=r.node_id
             WHERE r.account_id=?1 AND r.device_id=?2 AND r.node_id=?3 AND r.generation=?4
               AND r.fence=?5 AND r.ready AND r.expires_at>clock_timestamp()
               AND n.expires_at>clock_timestamp() AND n.phase IN ('ready','draining')
             FOR SHARE OF r",
                params![
                    owner.db(),
                    device.to_string(),
                    route.node.to_string(),
                    route.generation.to_string(),
                    route.fence
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some())
    }

    pub(crate) fn cluster_authority_current(
        &self,
        access: &MemberDeviceAccess,
        route: crate::storage::ClusterRoute,
    ) -> Result<bool> {
        self.cluster_binding_current(
            access.owner,
            access.consent.device_id,
            &access.consent.access_grant,
            route,
        )
    }

    /// Valid only inside the live actor transaction. Physical device receipt
    /// and generation are independently checked by cluster_authority_current.
    pub(crate) fn cluster_http_registry_current(
        &self,
        actor: &crate::oauth_issuer::TransferGrant,
        binding: crate::storage::cluster_runtime::SharedHttpBinding,
    ) -> Result<bool> {
        if !self.conn.is_shared_cluster() || !binding.valid_for(actor) {
            return Ok(false);
        }
        let selector = binding.selector;
        let share = selector.shared.expect("validated shared HTTP binding");
        let route = selector.endpoint.route;
        let consent_digest = share
            .consent_digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        // Retire/prune lock the parent first (FK cascade can then lock
        // the child). Explicitly follow that order rather than JOIN rowmarks.
        let current = self
            .conn
            .query_row(
                "SELECT id FROM aic_cluster.transfer_routes
             WHERE id=?1 AND account_id=?2 AND client_id=?3 AND family_id=?4
               AND device_id=?5 AND node_id=?6 AND generation=?7 AND fence=?8
               AND retired_at IS NULL FOR SHARE",
                params![
                    binding.id.to_string(),
                    actor.account.db(),
                    &actor.client_id,
                    actor.family.to_string(),
                    selector.endpoint.device.to_string(),
                    route.node.to_string(),
                    route.generation.to_string(),
                    route.fence
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some();
        if !current {
            return Ok(false);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT transfer_id FROM aic_cluster.transfer_http_bindings
             WHERE transfer_id=?1 AND owner_id=?2 AND space_id=?3 AND member_epoch=?4
               AND share_epoch=?5 AND receipt_id=?6 AND consent_digest=?7
               AND direction=?8 AND closed_at IS NULL FOR SHARE",
                params![
                    binding.id.to_string(),
                    selector.owner.to_string(),
                    share.space_id.to_string(),
                    share.member_epoch.to_string(),
                    share.share_epoch.to_string(),
                    share.local_consent_id.to_string(),
                    consent_digest,
                    binding.direction()
                ],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some())
    }

    pub(crate) fn cluster_shared_http_current(
        &self,
        actor: &crate::oauth_issuer::TransferGrant,
        binding: crate::storage::cluster_runtime::SharedHttpBinding,
    ) -> Result<bool> {
        if !binding.valid_for(actor) {
            return Ok(false);
        }
        let selector = binding.selector;
        let share = selector.shared.expect("validated shared HTTP binding");
        for row in self.member_device_access(
            actor.account,
            Some(selector.endpoint.device),
            Some(share.space_id),
        )? {
            if selector.matches_member_access(&row)? {
                return Ok(
                    self.cluster_authority_current(&row, selector.endpoint.route)?
                        && self.cluster_http_registry_current(actor, binding)?,
                );
            }
        }
        Ok(false)
    }

    fn cluster_binding_current(
        &self,
        owner: AccountId,
        device: Uuid,
        grant: &ai_commander_protocol::wire::AccessGrant,
        route: crate::storage::ClusterRoute,
    ) -> Result<bool> {
        if !self.cluster_owned_authority_current(owner, device, route)? {
            return Ok(false);
        }
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT client_id,access_mode FROM aic_relay.device_bindings WHERE device_id=?1
             AND grant_id=?2 AND epoch=?3 AND wire_pending=0 FOR SHARE",
                params![
                    device.to_string(),
                    grant.grant_id().to_string(),
                    i64::try_from(grant.epoch())?
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.is_some_and(|(client, mode)| {
            client == crate::device_binding::ACCOUNT_WIDE_CLIENT_ID
                && digest(&client)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    == grant.client_id_digest()
                && mode == grant.mode().as_str()
        }))
    }

    pub(crate) fn register_cluster_shared_call(
        &self,
        id: Uuid,
        actor: &crate::oauth_issuer::TransferGrant,
        access: &MemberDeviceAccess,
        route: crate::storage::ClusterRoute,
    ) -> Result<bool> {
        ensure!(
            self.conn.is_shared_cluster(),
            "shared cluster storage unavailable"
        );
        use crate::storage::cluster_forward::SharedRouteProof;
        // Preserve duplicate tombstones through the 12-second forwarding
        // lifetime plus all pending and ready payload lifetimes.
        let proof = SharedRouteProof::from_access(access);
        Ok(self.conn.execute(
            "INSERT INTO aic_cluster.shared_dispatches(id,actor_account,client_id,oauth_family,owner_account,device_id,route_json,proof_json,expires_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,clock_timestamp()+INTERVAL '13 minutes') ON CONFLICT(id) DO NOTHING",
            params![id.to_string(),actor.account.db(),actor.client_id,actor.family.to_string(),access.owner.db(),access.consent.device_id.to_string(),serde_json::to_string(&route)?,serde_json::to_string(&proof)?],
        )?==1)
    }

    pub(crate) fn cluster_shared_call(
        &self,
        id: Uuid,
        actor: &crate::oauth_issuer::TransferGrant,
    ) -> Result<
        Option<(
            crate::storage::ClusterRoute,
            crate::storage::cluster_forward::SharedRouteProof,
        )>,
    > {
        if !self.conn.is_shared_cluster() {
            return Ok(None);
        }
        self.conn.query_row(
            "SELECT route_json,proof_json FROM aic_cluster.shared_dispatches WHERE id=?1 AND actor_account=?2 AND client_id=?3 AND oauth_family=?4 AND expires_at>clock_timestamp()",
            params![id.to_string(),actor.account.db(),actor.client_id,actor.family.to_string()],
            |r|Ok((serde_json::from_str(&r.get::<_,String>(0)?)?,serde_json::from_str(&r.get::<_,String>(1)?)?)),
        ).optional()
    }

    /// Accept a negative-only receipt assertion from the current authenticated
    /// native generation. Exact durable tombstones permit loss-of-ACK retry,
    /// including after a new epoch replaces the old request row.
    pub(crate) fn revoke_local_consent(
        &self,
        owner: AccountId,
        current: &FamilyStamp,
        consent: &SharedDeviceConsent,
        now: i64,
    ) -> Result<bool> {
        if !consent.valid()
            || consent.owner_account_id != owner.as_uuid()
            || !consent.matches_device(current)
        {
            return Ok(false);
        }
        let tx = self.native_mutation_transaction()?;
        let _ = Self::lock_share_mutation(
            &tx,
            consent.space_id,
            owner,
            consent.device_id,
            consent.share_epoch,
        )?;

        if !(self.native_guard(&tx, owner, current.device_id, &current.access_grant)?) {
            return Ok(false);
        }
        let epoch = consent.share_epoch.to_string();
        let existing: Option<String> = tx
            .query_row(
                "SELECT receipt_json FROM shared_space_revoked_consents WHERE share_epoch=?1",
                [&epoch],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            if serde_json::from_str::<SharedDeviceConsent>(&existing)? != *consent {
                return Ok(false);
            }
            // Native has now independently proved the exact negative state;
            // any browser-originated outbox for this receipt is also satisfied.
            tx.execute(
                "DELETE FROM shared_space_device_revocations WHERE share_epoch=?1 AND owner_account_id=?2 AND device_id=?3",
                params![epoch,owner.db(),consent.device_id.to_string()],
            )?;
            tx.execute(
                "DELETE FROM shared_space_member_runtime_revocations WHERE share_epoch=?1 AND owner_account_id=?2 AND device_id=?3",
                params![epoch,owner.db(),consent.device_id.to_string()],
            )?;
            tx.commit()?;
            return Ok(true);
        }
        let current_json: Option<String> = tx
            .query_row(
                "SELECT receipt_json FROM shared_space_device_consents WHERE share_epoch=?1",
                [&epoch],
                |r| r.get(0),
            )
            .optional()?;
        if current_json.as_ref().is_some_and(|raw| {
            serde_json::from_str::<SharedDeviceConsent>(raw)
                .ok()
                .as_ref()
                != Some(consent)
        }) {
            return Ok(false);
        }
        let requested: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_device_requests WHERE space_id=?1 AND device_id=?2 AND owner_account_id=?3 AND share_epoch=?4)",
            params![consent.space_id.to_string(),consent.device_id.to_string(),owner.db(),epoch],
            |r| r.get(0),
        )?;
        let queued: Option<Option<String>> = tx.query_row(
            "SELECT receipt_json FROM shared_space_device_revocations WHERE space_id=?1 AND device_id=?2 AND owner_account_id=?3 AND share_epoch=?4",
            params![consent.space_id.to_string(),consent.device_id.to_string(),owner.db(),epoch],
            |r| r.get(0),
        ).optional()?;
        if !requested && queued.is_none() {
            return Ok(false);
        }
        if let Some(Some(raw)) = queued {
            if serde_json::from_str::<SharedDeviceConsent>(&raw)? != *consent {
                return Ok(false);
            }
        }
        // An exact pending request may have been locally approved and then
        // withdrawn before the approval reaches Cloud. A negative receipt can
        // permanently close that request, but never creates a positive grant.
        tx.execute(
            "INSERT INTO shared_space_revoked_consents(share_epoch,space_id,device_id,owner_account_id,receipt_json,revoked)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![epoch,consent.space_id.to_string(),consent.device_id.to_string(),owner.db(),
                serde_json::to_string(consent)?,now],
        )?;
        tx.execute(
            "UPDATE shared_space_device_requests SET revoked=?1
             WHERE space_id=?2 AND device_id=?3 AND owner_account_id=?4
               AND share_epoch=?5 AND revoked IS NULL",
            params![
                now,
                consent.space_id.to_string(),
                consent.device_id.to_string(),
                owner.db(),
                epoch
            ],
        )?;
        Self::revoke_scoped_instances(
            &tx,
            consent.space_id,
            None,
            None,
            Some(consent.device_id),
            Some(consent.share_epoch),
            now,
            false,
        )?;
        tx.execute(
            "DELETE FROM shared_space_device_consents WHERE share_epoch=?1",
            [&epoch],
        )?;
        tx.execute(
            "DELETE FROM shared_space_device_revocations WHERE share_epoch=?1 AND owner_account_id=?2 AND device_id=?3",
            params![epoch,owner.db(),consent.device_id.to_string()],
        )?;
        tx.execute(
            "DELETE FROM shared_space_member_runtime_revocations WHERE share_epoch=?1 AND owner_account_id=?2 AND device_id=?3",
            params![epoch,owner.db(),consent.device_id.to_string()],
        )?;
        Self::consent_audit(&tx, owner, consent, "local_revoke", now)?;
        tx.commit()?;
        Ok(true)
    }

    fn consent_audit(
        conn: &Connection,
        actor: AccountId,
        consent: &SharedDeviceConsent,
        action: &str,
        now: i64,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO shared_space_consent_audit(id,space_id,device_id,actor_account_id,share_epoch,action,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![Uuid::new_v4().to_string(),consent.space_id.to_string(),consent.device_id.to_string(),
                actor.db(),consent.share_epoch.to_string(),action,now],
        )?;
        Ok(())
    }

    pub(crate) fn cancel_device(
        &self,
        space: Uuid,
        actor: AccountId,
        device: Uuid,
        epoch: Uuid,
        now: i64,
    ) -> Result<bool> {
        let tx = self.native_mutation_transaction()?;
        if !Self::owner(&tx, space, actor)?
            || !Self::lock_share_mutation(&tx, space, actor, device, epoch)?
        {
            return Ok(false);
        }

        if let Some(route) = self.native_route {
            if !SharedSpaces::initialized(&tx)
                .cluster_owned_authority_current(actor, device, route)?
            {
                return Ok(false);
            }
        }
        let changed = tx.execute(
            "UPDATE shared_space_device_requests SET revoked=?1
             WHERE space_id=?2 AND device_id=?3 AND owner_account_id=?4
               AND share_epoch=?5 AND revoked IS NULL",
            params![
                now,
                space.to_string(),
                device.to_string(),
                actor.db(),
                epoch.to_string()
            ],
        )? == 1;
        if changed {
            Self::revoke_scoped_instances(
                &tx,
                space,
                None,
                None,
                Some(device),
                Some(epoch),
                now,
                true,
            )?;
            tx.execute(
                "INSERT INTO shared_space_device_revocations(share_epoch,space_id,device_id,owner_account_id,space_name,receipt_json,created)
                 SELECT r.share_epoch,r.space_id,r.device_id,r.owner_account_id,s.name,c.receipt_json,?1
                 FROM shared_space_device_requests r JOIN shared_spaces s ON s.id=r.space_id
                 LEFT JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
                 WHERE r.share_epoch=?2 AND r.owner_account_id=?3
                 ON CONFLICT(share_epoch) DO NOTHING",
                params![now,epoch.to_string(),actor.db()],
            )?;
            // Retain the exact previous receipt beyond the outbox ACK and
            // request-epoch replacement, so a local withdrawal retry cannot
            // be confused with a newly shared device.
            tx.execute(
                "INSERT INTO shared_space_revoked_consents(share_epoch,space_id,device_id,owner_account_id,receipt_json,revoked)
                 SELECT r.share_epoch,r.space_id,r.device_id,r.owner_account_id,c.receipt_json,?1
                 FROM shared_space_device_requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
                 WHERE r.share_epoch=?2 AND r.owner_account_id=?3
                 ON CONFLICT(share_epoch) DO NOTHING",
                params![now,epoch.to_string(),actor.db()],
            )?;
            tx.execute(
                "DELETE FROM shared_space_device_consents WHERE share_epoch=?1",
                [epoch.to_string()],
            )?;
            Self::device_audit(&tx, space, device, actor, epoch, "cancel_request", now)?;
        }
        tx.commit()?;
        Ok(changed)
    }

    fn device_audit(
        conn: &Connection,
        space: Uuid,
        device: Uuid,
        actor: AccountId,
        epoch: Uuid,
        action: &str,
        now: i64,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO shared_space_device_audit(id,space_id,device_id,actor_account_id,share_epoch,action,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![Uuid::new_v4().to_string(), space.to_string(), device.to_string(), actor.db(),
                epoch.to_string(), action, now],
        )?;
        Ok(())
    }

    fn next_invitation_revision(conn: &Connection, space: Uuid) -> Result<i64> {
        conn.execute(
            "INSERT INTO shared_space_invitation_clock(space_id,revision) VALUES(?1,0)
             ON CONFLICT(space_id) DO NOTHING",
            [space.to_string()],
        )?;
        ensure!(
            conn.execute(
                "UPDATE shared_space_invitation_clock SET revision=revision+1
             WHERE space_id=?1 AND revision<9223372036854775807",
                [space.to_string()],
            )? == 1,
            "shared space invitation revision exhausted"
        );
        conn.query_row(
            "SELECT revision FROM shared_space_invitation_clock WHERE space_id=?1",
            [space.to_string()],
            |r| r.get(0),
        )
    }

    fn record_member_removal(
        conn: &Connection,
        space: Uuid,
        member: AccountId,
        member_epoch: Uuid,
        now: i64,
    ) -> Result<()> {
        let revision = Self::next_invitation_revision(conn, space)?;
        conn.execute(
            "INSERT INTO shared_space_member_revocations(space_id,account_id,revoked_revision)
             VALUES(?1,?2,?3) ON CONFLICT(space_id,account_id) DO UPDATE
             SET revoked_revision=excluded.revoked_revision
             WHERE shared_space_member_revocations.revoked_revision<excluded.revoked_revision",
            params![space.to_string(), member.db(), revision],
        )?;
        if Self::scoped_static_active(conn)? {
            return Ok(());
        }
        conn.execute(
            "INSERT INTO shared_space_member_runtime_revocations(share_epoch,space_id,device_id,owner_account_id,
             member_account_id,member_epoch,receipt_json,created)
             SELECT r.share_epoch,r.space_id,r.device_id,r.owner_account_id,?1,?2,c.receipt_json,?3
             FROM shared_space_device_requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE r.space_id=?4 AND r.revoked IS NULL
             ON CONFLICT(share_epoch,member_account_id,member_epoch) DO NOTHING",
            params![member.db(),member_epoch.to_string(),now,space.to_string()],
        )?;
        Ok(())
    }

    fn remove_member_row(
        conn: &Connection,
        space: Uuid,
        member: AccountId,
        now: i64,
    ) -> Result<bool> {
        let epoch: Option<String> = conn
            .query_row(
                "SELECT epoch FROM shared_space_members WHERE space_id=?1 AND account_id=?2",
                params![space.to_string(), member.db()],
                |r| r.get(0),
            )
            .optional()?;
        let Some(epoch) = epoch else {
            return Ok(false);
        };
        let epoch = Uuid::parse_str(&epoch)?;
        if conn.execute(
            "DELETE FROM shared_space_members WHERE space_id=?1 AND account_id=?2 AND epoch=?3",
            params![space.to_string(), member.db(), epoch.to_string()],
        )? != 1
        {
            return Ok(false);
        }
        Self::revoke_scoped_instances(
            conn,
            space,
            Some(member),
            Some(epoch),
            None,
            None,
            now,
            true,
        )?;
        Self::record_member_removal(conn, space, member, epoch, now)?;
        Ok(true)
    }

    // Only the already verified OIDC callback may call this after resolving
    // the exact issuer/subject mapping. This never links accounts by email.
    pub(crate) fn record_oidc_mail(
        &self,
        account: AccountId,
        issuer: &str,
        subject: &str,
        email: Option<&EmailAddress>,
        now: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_immediate_transaction()?;
        let known: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tenant_oidc_identities
             WHERE issuer=?1 AND subject=?2 AND account_id=?3)",
            params![issuer, subject, account.db()],
            |r| r.get(0),
        )?;
        ensure!(known, "OIDC proof does not match an exact linked account");
        ensure!(now > 0, "invalid signed OIDC claim issue time");
        let previous: Option<String> = tx
            .query_row(
                "SELECT account_id FROM shared_space_oidc_mail WHERE issuer=?1 AND subject=?2",
                params![issuer, subject],
                |r| r.get(0),
            )
            .optional()?;
        ensure!(
            previous.as_deref().is_none_or(|id| id == account.db()),
            "OIDC proof account conflict"
        );
        // Persist a NULL tombstone for missing or unverified email. An older
        // signed callback cannot overwrite a newer claim. Different claims
        // at the same signed issue time fail closed until a newer token.
        tx.execute(
            "INSERT INTO shared_space_oidc_mail(issuer,subject,account_id,email,verified)
             VALUES(?1,?2,?3,?4,?5) ON CONFLICT(issuer,subject) DO UPDATE
             SET email=CASE WHEN excluded.verified>shared_space_oidc_mail.verified THEN excluded.email
                       WHEN excluded.email=shared_space_oidc_mail.email THEN excluded.email
                       ELSE NULL END,verified=excluded.verified
             WHERE shared_space_oidc_mail.account_id=excluded.account_id
               AND shared_space_oidc_mail.verified<=excluded.verified",
            params![issuer,subject,account.db(),email.map(EmailAddress::as_str),now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn leave(&self, space: Uuid, actor: AccountId, now: i64) -> Result<bool> {
        // Owner cannot leave without transferring ownership (not supported).
        let tx = self.conn.unchecked_immediate_transaction()?;
        let changed = Self::remove_member_row(&tx, space, actor, now)?;
        if changed {
            tx.execute(
                "UPDATE shared_space_invites SET revoked=?1 WHERE space_id=?2
                 AND consumed IS NULL AND revoked IS NULL
                 AND email IN (
                    SELECT email FROM local_account_mail WHERE account_id=?3 AND verified>0
                    UNION SELECT p.email FROM shared_space_oidc_mail p JOIN tenant_oidc_identities i
                      ON i.issuer=p.issuer AND i.subject=p.subject AND i.account_id=p.account_id
                      WHERE p.account_id=?3 AND p.verified>0
                 )",
                params![now, space.to_string(), actor.db()],
            )?;
            Self::audit(&tx, space, actor, Some(actor), "leave", now)?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub(crate) fn remove(
        &self,
        space: Uuid,
        actor: AccountId,
        member: AccountId,
        now: i64,
    ) -> Result<bool> {
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::owner(&tx, space, actor)? || actor == member {
            return Ok(false);
        }
        let changed = Self::remove_member_row(&tx, space, member, now)?;
        if changed {
            // An older unredeemed invitation must not restore removed access.
            tx.execute(
                "UPDATE shared_space_invites SET revoked=?1 WHERE space_id=?2
                 AND consumed IS NULL AND revoked IS NULL
                 AND email IN (
                    SELECT email FROM local_account_mail WHERE account_id=?3 AND verified>0
                    UNION SELECT p.email FROM shared_space_oidc_mail p JOIN tenant_oidc_identities i
                      ON i.issuer=p.issuer AND i.subject=p.subject AND i.account_id=p.account_id
                      WHERE p.account_id=?3 AND p.verified>0
                 )",
                params![now, space.to_string(), member.db()],
            )?;
            Self::audit(&tx, space, actor, Some(member), "remove", now)?;
        }
        tx.commit()?;
        Ok(changed)
    }
}

#[cfg(test)]
pub(crate) fn exercise(conn: &Connection) -> Result<()> {
    let owner = AccountId::new();
    let member = AccountId::new();
    let foreign = AccountId::new();
    let mail = EmailAddress::parse(&format!("fixture-{}@example.invalid", Uuid::new_v4()))?;
    for account in [owner, member, foreign] {
        conn.execute(
            "INSERT INTO local_accounts(id,created,auth_version) VALUES(?1,1,1)",
            [account.db()],
        )?;
    }
    conn.execute(
        "INSERT INTO local_account_mail(email,account_id,verified,password_phc) VALUES(?1,?2,1,'synthetic-no-password')",
        params![mail.as_str(), member.db()],
    )?;
    let store = SharedSpaces::new(conn)?;
    let space = store.create(owner, "Shared devices", 10)?;
    let two = store.create(owner, "Another space", 10)?;
    assert_eq!(store.role(space, owner)?, Some(Role::Owner));
    assert!(store.invite(space, foreign, &mail, 10)?.is_none());
    let token = store.invite(space, owner, &mail, 10)?.unwrap();
    assert!(store.accept(foreign, &token, 11)?.is_none());
    assert_eq!(store.accept(member, &token, 11)?, Some(space));
    assert!(store.accept(member, &token, 12)?.is_none());
    assert_eq!(store.role(space, member)?, Some(Role::Member));
    assert_eq!(store.members(space, owner)?.unwrap().len(), 1);
    assert!(store.members(space, member)?.is_none());
    assert_eq!(store.list(member)?.len(), 1);
    let token2 = store.invite(two, owner, &mail, 10)?.unwrap();
    assert_eq!(store.accept(member, &token2, 12)?, Some(two));
    let device = Uuid::new_v4();
    assert!(store.request_device(space, member, device, 13)?.is_none());
    let request = store.request_device(space, owner, device, 13)?.unwrap();
    assert_eq!(
        store.request_device(space, owner, device, 13)?,
        Some(request)
    );
    let second = store.request_device(two, owner, device, 13)?.unwrap();
    assert_ne!(request, second);
    assert!(store.requested_devices(space, member)?.is_none());
    assert!(
        store
            .member_device_access(member, Some(device), None)?
            .is_empty()
    );
    let stamp = FamilyStamp {
        device_id: device,
        access_grant: crate::wire::AccessGrant::new(
            crate::wire::AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            1,
            "a".repeat(64),
        )
        .unwrap(),
        session_generation: Uuid::new_v4(),
    };
    assert!(store.pending_device_consents(foreign, &stamp)?.is_empty());
    let pending_consents = store.pending_device_consents(owner, &stamp)?;
    assert_eq!(pending_consents.len(), 2);
    let mut approved = Vec::new();
    for request in pending_consents {
        let consent = SharedDeviceConsent {
            device_id: device,
            owner_account_id: owner.as_uuid(),
            space_id: request.space_id,
            share_epoch: request.share_epoch,
            local_consent_id: Uuid::new_v4(),
            access_grant: stamp.access_grant.clone(),
        };
        let decision = SharedSpaceConsentDecision::Approved {
            request_id: request.request_id,
            consent: consent.clone(),
        };
        assert!(!store.activate_device_consent(member, &stamp, &decision, 13)?);
        assert!(store.activate_device_consent(owner, &stamp, &decision, 13)?);
        assert!(store.activate_device_consent(owner, &stamp, &decision, 13)?);
        approved.push(consent);
    }
    assert!(store.pending_device_consents(owner, &stamp)?.is_empty());
    let grants = store.member_device_access(member, Some(device), None)?;
    assert_eq!(grants.len(), 2);
    // Drafts do not grant or revoke runtime access.
    let rule = crate::shared_scope_drafts::Rule {
        snapshot_device_ids: vec![device],
        ..Default::default()
    };
    assert!(store.scope_draft(space, member, member)?.is_none());
    assert!(store.scope_draft(space, foreign, owner)?.is_none());
    assert!(
        store
            .save_scope_draft(space, owner, foreign, Uuid::new_v4(), 0, &rule, 13)?
            .is_none()
    );
    let draft = store.scope_draft(space, owner, member)?.unwrap();
    let draft_epoch = draft.target_epoch;
    assert_eq!(draft.revision, 0);
    assert_eq!(
        store.save_scope_draft(space, owner, member, Uuid::new_v4(), 0, &rule, 13)?,
        Some(false)
    );
    assert_eq!(
        store.save_scope_draft(space, owner, member, draft_epoch, 0, &rule, 13)?,
        Some(true)
    );
    assert_eq!(
        store.save_scope_draft(space, owner, member, draft_epoch, 0, &rule, 13)?,
        Some(false)
    );
    assert_eq!(store.scope_draft(space, owner, member)?.unwrap().rule, rule);
    assert_eq!(
        store.save_scope_draft(
            space,
            owner,
            member,
            draft_epoch,
            1,
            &Default::default(),
            14
        )?,
        Some(true)
    );
    assert_eq!(
        store.scope_draft(space, owner, member)?.unwrap().revision,
        2
    );
    assert_eq!(
        store.member_device_access(member, Some(device), None)?,
        grants
    );

    // Exercise actual SQLite and PostgreSQL auth storage using exact grants.
    crate::call_retention::shared_indexes(conn)?;
    let lease = Uuid::new_v4();
    let family = Uuid::new_v4();
    let ordinary = Uuid::new_v4();
    let security = Uuid::new_v4();
    for (call, outcome) in [
        (ordinary, "started"),
        (ordinary, "completed"),
        (security, "started"),
        (security, "revoked"),
    ] {
        store.record_runtime_audit(
            &grants[0],
            member,
            lease,
            call,
            [7; 32],
            family,
            "read_file",
            outcome,
            1,
        )?;
    }
    assert_eq!(crate::call_retention::shared(conn, 7 * 86400 + 2)?, 2);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM shared_space_runtime_audit WHERE call_id=?1",
            [ordinary.to_string()],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM shared_space_runtime_audit WHERE call_id=?1",
            [security.to_string()],
            |r| r.get::<_, i64>(0)
        )?,
        2
    );
    let projection = shared_projection(grants.clone(), None);
    assert_eq!(projection.len(), 1);
    assert_eq!(projection.get(&device).unwrap().len(), 2);
    let filtered = shared_projection(grants, Some("Another space"));
    assert_eq!(filtered.get(&device).unwrap().len(), 1);
    assert_eq!(filtered.get(&device).unwrap()[0].id, two);
    assert_eq!(
        store
            .member_device_access(member, Some(device), Some(space))?
            .len(),
        1
    );
    assert!(
        store
            .member_device_access(foreign, Some(device), None)?
            .is_empty()
    );
    assert!(!store.cancel_device(space, member, device, request, 14)?);
    assert!(store.cancel_device(space, owner, device, request, 14)?);
    assert!(store.requested_devices(space, owner)?.unwrap().is_empty());
    assert_eq!(store.requested_devices(two, owner)?.unwrap().len(), 1);
    let stale = approved.iter().find(|c| c.space_id == space).unwrap();
    assert!(!store.activate_device_consent(
        owner,
        &stamp,
        &SharedSpaceConsentDecision::Approved {
            request_id: stale.share_epoch,
            consent: stale.clone(),
        },
        15
    )?);
    let newer = store.request_device(space, owner, device, 15)?.unwrap();
    assert_ne!(request, newer);
    assert!(!store.cancel_device(space, owner, device, request, 15)?);
    assert_eq!(store.requested_devices(space, owner)?.unwrap().len(), 1);
    let pending = store.invite(space, owner, &mail, 13)?.unwrap();
    assert!(!store.remove(space, member, owner, 14)?);
    assert!(store.remove(space, owner, member, 15)?);
    assert!(store.accept(member, &pending, 16)?.is_none());
    assert!(store.role(space, member)?.is_none());
    assert!(store.scope_draft(space, owner, member)?.is_none());
    assert_eq!(store.role(two, member)?, Some(Role::Member));
    assert_eq!(
        store
            .member_device_access(member, Some(device), None)?
            .len(),
        1
    );
    let sibling = approved.iter().find(|c| c.space_id == two).unwrap();
    assert!(store.revoke_local_consent(owner, &stamp, sibling, 16)?);
    assert!(store.revoke_local_consent(owner, &stamp, sibling, 17)?);
    let mut forged = sibling.clone();
    forged.local_consent_id = Uuid::new_v4();
    assert!(!store.revoke_local_consent(owner, &stamp, &forged, 17)?);
    assert!(
        store
            .member_device_access(member, Some(device), None)?
            .is_empty()
    );
    assert!(store.leave(two, member, 17)?);
    assert!(store.role(two, member)?.is_none());
    assert!(!store.leave(two, owner, 17)?);
    let expired = store.invite(space, owner, &mail, 20)?.unwrap();
    assert!(store.accept(member, &expired, 920)?.is_none());
    assert_eq!(store.role(space, owner)?, Some(Role::Owner));
    let provider = "https://oidc.example.invalid";
    let subject = Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO tenant_oidc_identities(issuer,subject,account_id) VALUES(?1,?2,?3)",
        params![provider, &subject, foreign.db()],
    )?;
    let google_mail = EmailAddress::parse(&format!("google-{}@example.invalid", Uuid::new_v4()))?;
    let proof_space = store.create(member, "Google-only invitation", 30)?;
    let proof = store
        .invite(proof_space, member, &google_mail, 30)?
        .unwrap();
    assert!(store.accept(foreign, &proof, 31)?.is_none());
    assert!(
        store
            .record_oidc_mail(member, provider, &subject, Some(&google_mail), 31)
            .is_err()
    );
    store.record_oidc_mail(foreign, provider, &subject, Some(&google_mail), 31)?;
    assert_eq!(store.accept(foreign, &proof, 31)?, Some(proof_space));
    let old_proof = store
        .invite(proof_space, member, &google_mail, 32)?
        .unwrap();
    store.record_oidc_mail(foreign, provider, &subject, Some(&mail), 32)?;
    assert!(store.remove(proof_space, member, foreign, 32)?);
    store.record_oidc_mail(foreign, provider, &subject, Some(&google_mail), 33)?;
    assert!(store.accept(foreign, &old_proof, 33)?.is_none());
    let renewed_proof = store
        .invite(proof_space, member, &google_mail, 32)?
        .unwrap();
    assert_eq!(
        store.accept(foreign, &renewed_proof, 32)?,
        Some(proof_space)
    );
    let ambiguous = store.invite(space, owner, &mail, 33)?.unwrap();
    store.record_oidc_mail(foreign, provider, &subject, Some(&mail), 34)?;
    assert!(store.accept(member, &ambiguous, 34)?.is_none());
    assert!(store.accept(foreign, &ambiguous, 34)?.is_none());
    store.record_oidc_mail(foreign, provider, &subject, None, 35)?;
    store.record_oidc_mail(foreign, provider, &subject, Some(&mail), 34)?;
    assert_eq!(store.accept(member, &ambiguous, 35)?, Some(space));
    // Rename preserves membership and device consents, rejects non-owners and invalid names.
    assert!(store.rename(space, owner, "   ").is_err());
    assert!(!store.rename(space, member, "Member rename")?);
    assert!(!store.rename(space, foreign, "Foreign rename")?);
    assert!(store.rename(space, owner, "  Renamed Space  ")?);
    assert_eq!(
        store
            .list(owner)?
            .into_iter()
            .find(|s| s.id == space)
            .map(|s| s.name),
        Some("Renamed Space".into())
    );
    // Delete revokes active shares & invites, preserves revocations, never deletes devices.
    let del_space = store.create(owner, "Temp space", 40)?;
    let del_invite = store.invite(del_space, owner, &mail, 40)?.unwrap();
    let del_tok = store.invite(del_space, owner, &mail, 40)?.unwrap();
    assert_eq!(store.accept(member, &del_tok, 41)?, Some(del_space));
    let del_epoch = store.request_device(del_space, owner, device, 42)?.unwrap();
    let del_consent = SharedDeviceConsent {
        device_id: device,
        owner_account_id: owner.as_uuid(),
        space_id: del_space,
        share_epoch: del_epoch,
        local_consent_id: Uuid::new_v4(),
        access_grant: stamp.access_grant.clone(),
    };
    assert!(store.activate_device_consent(
        owner,
        &stamp,
        &SharedSpaceConsentDecision::Approved {
            request_id: del_epoch,
            consent: del_consent,
        },
        43
    )?);
    assert!(!store.delete(del_space, member, 44)?);
    assert!(!store.delete(del_space, foreign, 44)?);
    assert!(store.delete(del_space, owner, 44)?);
    assert!(!store.delete(del_space, owner, 45)?);
    assert!(!store.rename(del_space, owner, "Revived")?);
    assert!(
        store
            .request_device(del_space, owner, device, 45)?
            .is_none()
    );
    assert!(store.invite(del_space, owner, &mail, 45)?.is_none());
    assert_eq!(conn.query_row("SELECT count(*) FROM shared_space_lifecycle_audit WHERE space_id=?1 AND action='delete'",[del_space.to_string()],|r|r.get::<_,i64>(0))?,1);
    assert_eq!(conn.query_row("SELECT count(*) FROM shared_space_lifecycle_audit WHERE space_id=?1 AND action='rename' AND new_name='Renamed Space'",[space.to_string()],|r|r.get::<_,i64>(0))?,1);
    // Simulate an obsolete write (which does not consult the new tombstone).
    assert!(conn.execute("INSERT INTO shared_space_members(space_id,account_id,joined,epoch) VALUES(?1,?2,?3,?4)",
        params![del_space.to_string(),member.db(),45,Uuid::new_v4().to_string()]).is_err());
    assert!(store.role(del_space, owner)?.is_none());
    assert!(store.role(del_space, member)?.is_none());
    assert!(store.members(del_space, owner)?.is_none());
    assert!(store.accept(member, &del_invite, 45)?.is_none());
    assert!(!store.list(owner)?.iter().any(|s| s.id == del_space));
    assert!(!store.list(member)?.iter().any(|s| s.id == del_space));
    assert!(
        store
            .member_device_access(member, Some(device), Some(del_space))?
            .is_empty()
    );
    assert!(
        store
            .native_revocations(owner, &stamp)?
            .iter()
            .any(|r| r.request.space_id == del_space && r.request.share_epoch == del_epoch)
    );
    Ok(())
}

#[cfg(test)]
pub(crate) fn exercise_scoped_static(conn: &Connection) -> Result<()> {
    // Only a fresh disposable database; there is intentionally no production
    // activation method. Marker/version are committed together in the test.
    let store = SharedSpaces::new(conn)?;
    conn.execute_schema(
        include_str!("storage/sql/shared_space_scope_guards_sqlite.sql"),
        include_str!("storage/sql/shared_space_scope_guards_pg.sql"),
    )?;
    ensure!(
        !SharedSpaces::scoped_static_active(conn)?,
        "fixture already activated"
    );
    let tx = conn.unchecked_immediate_transaction()?;
    let legacy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM shared_spaces s WHERE NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=s.id))",[],|r|r.get(0))?;
    ensure!(!legacy, "fixture contains legacy spaces");
    tx.execute("INSERT INTO shared_space_scope_mode VALUES(1,100)", [])?;
    tx.execute(
        "UPDATE account_credential_schema SET version=2 WHERE id=1 AND version=1",
        [],
    )?;
    tx.commit()?;
    assert!(
        conn.execute("DELETE FROM shared_space_scope_mode WHERE id=1", [])
            .is_err()
    );
    assert!(
        conn.execute(
            "UPDATE account_credential_schema SET version=1 WHERE id=1",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute("DELETE FROM account_credential_schema WHERE id=1", [])
            .is_err()
    );
    assert!(SharedSpaces::scoped_static_active(conn)?);
    let owner = AccountId::new();
    let member = AccountId::new();
    let sibling = AccountId::new();
    let foreign = AccountId::new();
    for a in [owner, member, sibling, foreign] {
        conn.execute(
            "INSERT INTO local_accounts(id,created,auth_version) VALUES(?1,100,1)",
            [a.db()],
        )?;
    }
    let space = store.create(owner, "Scoped fixture", 101)?;
    assert!(store.create(owner, "Duplicate space", 101).is_err());
    let foreign_space = store.create(foreign, "Independent owner", 101)?;
    let mut invitations = Vec::new();
    for account in [member, sibling] {
        let mail = EmailAddress::parse(&format!("scoped-{}@example.invalid", account.as_uuid()))?;
        conn.execute("INSERT INTO local_account_mail(email,account_id,verified,password_phc) VALUES(?1,?2,1,'synthetic-only')",params![mail.as_str(),account.db()])?;
        let token = store.invite(space, owner, &mail, 102)?.unwrap();
        assert_eq!(store.accept(account, &token, 103)?, Some(space));
        invitations.push(mail);
    }
    let joined = store
        .invite(foreign_space, foreign, &invitations[0], 103)?
        .unwrap();
    assert_eq!(store.accept(member, &joined, 104)?, Some(foreign_space));
    assert_eq!(store.list(member)?.len(), 2);
    let parent = store
        .scope_draft(space, owner, member)?
        .unwrap()
        .target_epoch;
    let sibling_parent = store
        .scope_draft(space, owner, sibling)?
        .unwrap()
        .target_epoch;

    let mut approved = Vec::new();
    for _ in 0..2 {
        let device = Uuid::new_v4();
        let epoch = store.request_device(space, owner, device, 104)?.unwrap();
        let stamp = FamilyStamp {
            device_id: device,
            access_grant: crate::wire::AccessGrant::new(
                crate::wire::AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "a".repeat(64),
            )
            .unwrap(),
            session_generation: Uuid::new_v4(),
        };
        let consent = SharedDeviceConsent {
            device_id: device,
            owner_account_id: owner.as_uuid(),
            space_id: space,
            share_epoch: epoch,
            local_consent_id: Uuid::new_v4(),
            access_grant: stamp.access_grant.clone(),
        };
        let decision = SharedSpaceConsentDecision::Approved {
            request_id: epoch,
            consent: consent.clone(),
        };
        assert!(store.activate_device_consent(owner, &stamp, &decision, 105)?);
        approved.push((stamp, consent));
    }
    let a = approved[0].0.device_id;
    let b = approved[1].0.device_id;
    let pending = Uuid::new_v4();
    assert!(store.request_device(space, owner, pending, 105)?.is_some());
    assert!(store.member_device_access(member, None, None)?.is_empty());
    assert!(!store.apply_static_pool(space, member, &[a], 106)?);
    assert!(!store.apply_static_pool(space, owner, &[Uuid::new_v4()], 106)?);
    assert!(store.apply_static_pool(space, owner, &[a, b, pending], 106)?);
    assert!(store.owned_space_labels(owner)?.contains_key(&a));
    assert!(
        store.member_device_access(member, None, None)?.is_empty(),
        "pool is not authority"
    );
    assert!(!store.apply_static_member(space, owner, member, parent, &[pending], 107)?);
    assert!(!store.apply_static_member(space, owner, member, Uuid::new_v4(), &[a], 107)?);
    assert!(!store.apply_static_member(space, foreign, member, parent, &[a], 107)?);
    assert!(!store.apply_static_member(space, owner, member, parent, &[a, a], 107)?);
    assert!(store.apply_static_member(space, owner, member, parent, &[a], 107)?);
    assert!(store.apply_static_member(space, owner, sibling, sibling_parent, &[a, b], 107)?);
    let old = store
        .member_device_access(member, Some(a), Some(space))?
        .pop()
        .unwrap();
    let sibling_old = store
        .member_device_access(sibling, Some(a), Some(space))?
        .pop()
        .unwrap();
    let b_old = store
        .member_device_access(sibling, Some(b), Some(space))?
        .pop()
        .unwrap();
    assert_ne!(old.member_epoch, parent);
    assert!(
        store
            .member_device_access(member, Some(b), None)?
            .is_empty()
    );
    assert!(
        store
            .member_device_access(member, Some(a), Some(foreign_space))?
            .is_empty()
    );
    assert!(store.member_device_access(foreign, None, None)?.is_empty());
    assert!(store.apply_static_member(space, owner, member, parent, &[a], 108)?);
    assert_eq!(
        store.member_device_access(member, Some(a), Some(space))?,
        vec![old.clone()]
    );
    assert!(store.apply_static_member(space, owner, member, parent, &[], 109)?);
    assert!(
        store
            .member_device_access(member, Some(a), Some(space))?
            .is_empty()
    );
    assert_eq!(
        store.member_device_access(sibling, Some(a), Some(space))?,
        vec![sibling_old.clone()]
    );
    let revokes = store.native_member_revocations(owner, &approved[0].0)?;
    assert_eq!(revokes.len(), 1);
    assert_eq!(revokes[0].member_epoch, old.member_epoch);
    assert_eq!(revokes[0].member_account, member.as_uuid());
    assert_eq!(revokes[0].consent, approved[0].1);
    assert!(store.apply_static_member(space, owner, member, parent, &[a], 110)?);
    let fresh = store
        .member_device_access(member, Some(a), Some(space))?
        .pop()
        .unwrap();
    assert_ne!(fresh.member_epoch, old.member_epoch);
    assert_ne!(fresh.member_epoch, parent);
    assert!(
        !store
            .member_device_access(member, Some(a), None)?
            .contains(&old)
    );
    assert!(store.acknowledge_native_member_revocation(owner, &revokes[0])?);
    assert!(
        store
            .native_member_revocations(owner, &approved[0].0)?
            .is_empty()
    );
    assert!(store.apply_static_pool(space, owner, &[b, pending], 111)?);
    assert!(
        store
            .member_device_access(member, Some(a), None)?
            .is_empty()
    );
    assert!(
        store
            .member_device_access(sibling, Some(a), None)?
            .is_empty()
    );
    assert_eq!(
        store.member_device_access(sibling, Some(b), Some(space))?,
        vec![b_old]
    );
    assert!(!store.owned_space_labels(owner)?.contains_key(&a));
    assert!(store.apply_static_pool(space, owner, &[a, b, pending], 112)?);
    assert!(
        store
            .member_device_access(member, Some(a), None)?
            .is_empty(),
        "pool re-add must not resurrect scope"
    );
    assert!(store.apply_static_member(space, owner, member, parent, &[a], 113)?);
    let final_grant = store
        .member_device_access(member, Some(a), Some(space))?
        .pop()
        .unwrap();
    assert_ne!(final_grant.member_epoch, fresh.member_epoch);
    assert!(store.remove(space, owner, member, 114)?);
    assert!(store.member_device_access(member, None, None)?.is_empty());
    let next = store.invite(space, owner, &invitations[0], 115)?.unwrap();
    assert_eq!(store.accept(member, &next, 116)?, Some(space));
    let next_parent = store
        .scope_draft(space, owner, member)?
        .unwrap()
        .target_epoch;
    assert_ne!(next_parent, parent);
    assert!(!store.apply_static_member(space, owner, member, parent, &[a], 117)?);
    assert!(store.member_device_access(member, None, None)?.is_empty());
    assert!(store.apply_static_member(space, owner, member, next_parent, &[a], 117)?);
    assert_ne!(
        store.member_device_access(member, Some(a), Some(space))?[0].member_epoch,
        final_grant.member_epoch
    );
    assert!(store.revoke_local_consent(owner, &approved[1].0, &approved[1].1, 118)?);
    assert!(
        store
            .member_device_access(sibling, Some(b), None)?
            .is_empty()
    );
    assert!(store.cancel_device(space, owner, a, approved[0].1.share_epoch, 119)?);
    assert!(store.member_device_access(member, None, None)?.is_empty());
    assert!(store.delete(space, owner, 120)?);
    let next_scope = store.create(owner, "New scope", 121)?;
    dynamic_candidate::exercise(&store, owner, next_scope, member, sibling, &invitations)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_static_scope_narrows_and_exactly_revokes_instances() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.enable_foreign_keys()?;
        conn.execute_batch("CREATE TABLE account_credential_schema(id BIGINT PRIMARY KEY,version BIGINT);INSERT INTO account_credential_schema VALUES(1,1);
        CREATE TABLE local_accounts(id TEXT PRIMARY KEY,created BIGINT,auth_version BIGINT);
        CREATE TABLE local_account_mail(email TEXT PRIMARY KEY,account_id TEXT UNIQUE REFERENCES local_accounts(id),verified BIGINT,password_phc TEXT);
        CREATE TABLE tenant_oidc_identities(issuer TEXT NOT NULL,subject TEXT NOT NULL,account_id TEXT NOT NULL REFERENCES local_accounts(id),PRIMARY KEY(issuer,subject));")?;
        exercise_scoped_static(&conn)
    }

    #[test]
    fn sqlite_member_invitation_and_removal() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.enable_foreign_keys()?;
        conn.execute_batch(
            "CREATE TABLE account_credential_schema(id BIGINT PRIMARY KEY,version BIGINT);
             INSERT INTO account_credential_schema VALUES(1,1);
             CREATE TABLE local_accounts(id TEXT PRIMARY KEY,created BIGINT,auth_version BIGINT);
             CREATE TABLE local_account_mail(email TEXT PRIMARY KEY,account_id TEXT UNIQUE REFERENCES local_accounts(id),verified BIGINT,password_phc TEXT);
             CREATE TABLE tenant_oidc_identities(issuer TEXT NOT NULL,subject TEXT NOT NULL,account_id TEXT NOT NULL REFERENCES local_accounts(id),PRIMARY KEY(issuer,subject));",
        )?;
        exercise(&conn)
    }
}
