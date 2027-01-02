//! Isolated store-level candidate for durable directory transitions.
//! Not wired to production, browser endpoints, or native receipt processing.
//! All authority changes reuse the exact scoped instance/revocation primitives.
use super::*;
use crate::shared_scope_drafts::{Inventory, Rule};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub(super) struct Plan {
    pool: BTreeSet<Uuid>,
    members: BTreeMap<String, (Uuid, BTreeSet<Uuid>)>,
}
impl Plan {
    pub(super) fn project(
        inventory: &Inventory,
        pool: &Rule,
        members: &[(AccountId, Uuid, Rule)],
    ) -> Result<Self> {
        ensure!(pool.well_formed(), "invalid applied pool rule");
        let mut plan = Self {
            pool: inventory.project(pool, None).into_iter().collect(),
            members: BTreeMap::new(),
        };
        for (member, parent, rule) in members {
            ensure!(
                rule.well_formed() && !parent.is_nil(),
                "invalid applied member rule"
            );
            ensure!(
                plan.members
                    .insert(
                        member.db(),
                        (
                            *parent,
                            inventory.project(rule, Some(pool)).into_iter().collect()
                        )
                    )
                    .is_none(),
                "duplicate member rule"
            );
        }
        Ok(plan)
    }
}

// Disposable test DB only. The upcoming integration will persist the applied
// rules separately from drafts and derive Plan inside the locked owner flow.
// Never accept Plan or an affected-instance list from browser JSON.
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS scoped_dynamic_candidate_barriers (
    owner_account_id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    created BIGINT NOT NULL
);";

pub(super) fn begin(
    store: &SharedSpaces<'_>,
    owner: AccountId,
    space: Uuid,
    operation: Uuid,
    projected: &Plan,
    now: i64,
) -> Result<()> {
    ensure!(!operation.is_nil(), "nil operation");
    store.conn.execute_batch(SCHEMA)?;
    let tx = store.conn.unchecked_immediate_transaction()?;
    begin_tx(&tx, owner, space, operation, projected, now)?;
    tx.commit()?;
    Ok(())
}

fn begin_tx(
    tx: &Connection,
    owner: AccountId,
    space: Uuid,
    operation: Uuid,
    projected: &Plan,
    now: i64,
) -> Result<()> {
    ensure!(
        SharedSpaces::scoped_static_active(tx)? && SharedSpaces::owner(tx, space, owner)?,
        "invalid scope owner"
    );
    // Same membership -> space -> request -> receipt -> instance order as the
    // existing static revoke. This locks even members whose scopes do not change.
    if tx.is_shared_cluster() {
        let _:Vec<String>=tx.prepare("SELECT account_id FROM shared_space_members WHERE space_id=?1 ORDER BY account_id FOR UPDATE")?.query_map([space.to_string()],|r|r.get(0))?.collect::<Result<_>>()?;
        ensure!(
            SharedSpaces::scope_draft_epoch(tx, space, owner, owner, true)?.is_some(),
            "space disappeared"
        );
        let requests=tx.prepare("SELECT device_id,share_epoch FROM shared_space_device_requests WHERE space_id=?1 AND owner_account_id=?2 ORDER BY device_id,share_epoch FOR UPDATE")?.query_map(params![space.to_string(),owner.db()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<Result<Vec<_>>>()?;
        for (_, epoch) in requests {
            let _=tx.query_row("SELECT receipt_id FROM shared_space_device_consents WHERE share_epoch=?1 FOR UPDATE",[epoch],|r|r.get::<_,String>(0)).optional()?;
        }
    }
    // A second operation cannot consume or overwrite the first's durable
    // recovery obligation. The actual relay session lock is a separate gate.
    ensure!(tx.execute("INSERT INTO scoped_dynamic_candidate_barriers(owner_account_id,space_id,operation_id,created) VALUES(?1,?2,?3,?4) ON CONFLICT(owner_account_id) DO NOTHING",params![owner.db(),space.to_string(),operation.to_string(),now])?==1,"scope transition already pending");
    let existing=tx.prepare("SELECT member_account_id,membership_epoch,device_id,share_epoch FROM shared_space_scoped_instances WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL ORDER BY device_id,member_account_id")?.query_map(params![space.to_string(),owner.db()],|r|Ok((AccountId::from_db(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?,Uuid::parse_str(&r.get::<_,String>(2)?)?,Uuid::parse_str(&r.get::<_,String>(3)?)?)))?.collect::<Result<Vec<_>>>()?;
    for (member, parent, device, share) in existing {
        let retained = projected.pool.contains(&device)
            && projected
                .members
                .get(&member.db())
                .is_some_and(|(epoch, devices)| *epoch == parent && devices.contains(&device));
        if !retained {
            SharedSpaces::revoke_scoped_instances(
                tx,
                space,
                Some(member),
                Some(parent),
                Some(device),
                Some(share),
                now,
                true,
            )?;
        }
    }
    Ok(())
}

#[cfg(feature = "scope-fixture")]
pub(crate) fn initialize(conn: &Connection) -> Result<()> {
    let version = conn.query_row(
        "SELECT version FROM account_credential_schema WHERE id=1",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    if version == 3 {
        let live: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_scoped_instances WHERE revoked IS NULL)",
            [],
            |r| r.get(0),
        )?;
        if live {
            // A partial restore/migration must never synthesize empty rules
            // while leaving old authorized instances active. Missing tables
            // or exact current applied member/owner revisions refuse startup.
            let _: i64 = conn.query_row(
                "SELECT COUNT(*) FROM scoped_dynamic_candidate_barriers",
                [],
                |r| r.get(0),
            )?;
            let invalid:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM shared_space_scoped_instances i JOIN shared_spaces s ON s.id=i.space_id WHERE i.revoked IS NULL AND (NOT EXISTS(SELECT 1 FROM scoped_dynamic_candidate_applied r WHERE r.space_id=i.space_id AND r.target_account_id=i.member_account_id AND r.target_epoch=i.membership_epoch) OR NOT EXISTS(SELECT 1 FROM scoped_dynamic_candidate_applied p WHERE p.space_id=i.space_id AND p.target_account_id=i.owner_account_id AND p.target_epoch=s.epoch)))",[],|r|r.get(0))?;
            ensure!(
                !invalid,
                "dynamic scope restore missing exact applied rule authority"
            );
        }
    }
    conn.execute_batch(SCHEMA)?;
    conn.execute_batch(APPLIED_SCHEMA)?;
    Ok(())
}

pub(crate) fn active(store: &SharedSpaces<'_>) -> Result<bool> {
    if !crate::shared_scope_drafts::dynamic_fixture_enabled() {
        return Ok(false);
    }
    let version = store.conn.query_row(
        "SELECT version FROM account_credential_schema WHERE id=1",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    Ok(version == 3 && SharedSpaces::scoped_static_active(store.conn)?)
}

#[cfg(feature = "scope-fixture")]
#[derive(Clone, Copy)]
pub(crate) enum DirectoryMutation {
    Move(Uuid, Option<Uuid>),
    Assign(Uuid, Option<Uuid>),
    Delete(Uuid),
}

#[cfg(feature = "scope-fixture")]
fn owner_space(store: &SharedSpaces<'_>, owner: AccountId) -> Result<Option<Uuid>> {
    store
        .conn
        .query_row(
            "SELECT space_id FROM shared_space_scoped_owner_slots WHERE owner_account_id=?1",
            [owner.db()],
            |r| Ok(Uuid::parse_str(&r.get::<_, String>(0)?)?),
        )
        .optional()
        .map_err(Into::into)
}
#[cfg(feature = "scope-fixture")]
fn recover_owner(
    store: &SharedSpaces<'_>,
    db: &crate::db::Db,
    owner: AccountId,
    now: i64,
) -> Result<()> {
    store.conn.execute_batch(SCHEMA)?;
    store.conn.execute_batch(APPLIED_SCHEMA)?;
    let pending=store.conn.query_row("SELECT space_id,operation_id FROM scoped_dynamic_candidate_barriers WHERE owner_account_id=?1",[owner.db()],|r|Ok((Uuid::parse_str(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?))).optional()?;
    if let Some((space, op)) = pending {
        if owner_space(store, owner)? != Some(space) {
            let active:bool=store.conn.query_row("SELECT EXISTS(SELECT 1 FROM shared_space_scoped_instances WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL)",params![space.to_string(),owner.db()],|r|r.get(0))?;
            ensure!(!active, "deleted scope still has active instances");
            ensure!(store.conn.execute("DELETE FROM scoped_dynamic_candidate_barriers WHERE owner_account_id=?1 AND space_id=?2 AND operation_id=?3",params![owner.db(),space.to_string(),op.to_string()])?==1,"scope barrier changed");
        } else {
            let actual = applied_plan(store.conn, owner, space, &db.scope_draft_inventory(owner)?)?;
            reconcile(store, owner, space, op, &actual, now)?;
        }
    }
    Ok(())
}

#[cfg(feature = "scope-fixture")]
pub(crate) fn apply_directory(
    store: &SharedSpaces<'_>,
    db: &crate::db::Db,
    owner: AccountId,
    mutation: DirectoryMutation,
    now: i64,
) -> Result<crate::device_groups::Change> {
    use crate::device_groups::{Change, Membership};
    ensure!(active(store)?, "dynamic mode not activated");
    let _lock = db.dynamic_scope_lock(owner)?;
    recover_owner(store, db, owner, now)?;
    let mut groups = db.device_groups(owner)?;
    let ids: Vec<_> = db
        .tenant_account_devices(owner)?
        .into_iter()
        .filter(|d| !d.revoked)
        .map(|d| d.id)
        .collect();
    match mutation {
        DirectoryMutation::Move(id, parent) => {
            if !groups.groups.iter().any(|g| g.id == id) {
                return Ok(Change::Missing);
            }
            if parent.is_some_and(|p| !groups.groups.iter().any(|g| g.id == p)) {
                return Ok(Change::Missing);
            }
            groups
                .groups
                .iter_mut()
                .find(|g| g.id == id)
                .unwrap()
                .parent_id = parent;
            if Inventory::new(&groups, &ids).is_err() {
                return Ok(Change::InvalidParent);
            }
        }
        DirectoryMutation::Assign(device, group) => {
            if !ids.contains(&device)
                || group.is_some_and(|id| !groups.groups.iter().any(|g| g.id == id))
            {
                return Ok(Change::Missing);
            }
            groups.memberships.retain(|m| m.device_id != device);
            if let Some(group_id) = group {
                groups.memberships.push(Membership {
                    device_id: device,
                    group_id,
                });
            }
        }
        DirectoryMutation::Delete(id) => {
            if !groups.groups.iter().any(|g| g.id == id)
                || groups.groups.iter().any(|g| g.parent_id == Some(id))
            {
                return Ok(Change::Missing);
            }
            groups.groups.retain(|g| g.id != id);
            groups.memberships.retain(|m| m.group_id != id);
        }
    }
    let next = Inventory::new(&groups, &ids)?;
    let transition = if let Some(space) = owner_space(store, owner)? {
        let plan = applied_plan(store.conn, owner, space, &next)?;
        let op = Uuid::new_v4();
        begin(store, owner, space, op, &plan, now)?;
        Some((space, op))
    } else {
        None
    };
    let result = match mutation {
        DirectoryMutation::Move(id, parent) => db.move_device_group(owner, id, parent),
        DirectoryMutation::Assign(id, group) => db
            .assign_device_group(owner, id, group)
            .map(|v| if v { Change::Updated } else { Change::Missing }),
        DirectoryMutation::Delete(id) => db
            .delete_device_group(owner, id)
            .map(|v| if v { Change::Updated } else { Change::Missing }),
    };
    // Never replay. Recompute even after a domain rejection; if the database
    // failed, recovery remains safely fenced and can be resumed under lock.
    let changed = result?;
    if let Some((space, op)) = transition {
        let actual = applied_plan(store.conn, owner, space, &db.scope_draft_inventory(owner)?)?;
        reconcile(store, owner, space, op, &actual, now)?;
    }
    Ok(changed)
}

#[cfg(feature = "scope-fixture")]
pub(crate) fn publish(
    store: &SharedSpaces<'_>,
    db: &crate::db::Db,
    owner: AccountId,
    space: Uuid,
    target: AccountId,
    epoch: Uuid,
    draft: i64,
    revision: i64,
    now: i64,
) -> Result<()> {
    ensure!(active(store)?, "dynamic mode not activated");
    let _lock = db.dynamic_scope_lock(owner)?;
    recover_owner(store, db, owner, now)?;
    ensure!(owner_space(store, owner)? == Some(space), "unknown scope");
    let inventory = db.scope_draft_inventory(owner)?;
    let op = Uuid::new_v4();
    publish_draft(
        store, owner, space, target, epoch, draft, revision, &inventory, op, now,
    )?;
    let actual = applied_plan(store.conn, owner, space, &db.scope_draft_inventory(owner)?)?;
    reconcile(store, owner, space, op, &actual, now)
}

#[cfg(feature = "scope-fixture")]
pub(crate) fn effective(
    store: &SharedSpaces<'_>,
    db: &crate::db::Db,
    owner: AccountId,
    space: Uuid,
    target: AccountId,
) -> Result<Option<serde_json::Value>> {
    if !active(store)? || owner_space(store, owner)? != Some(space) {
        return Ok(None);
    }
    let Some(epoch) = SharedSpaces::scope_draft_epoch(store.conn, space, owner, target, false)?
    else {
        return Ok(None);
    };
    let found=store.conn.query_row("SELECT revision,draft_revision,rule_json FROM scoped_dynamic_candidate_applied WHERE space_id=?1 AND target_account_id=?2 AND target_epoch=?3",params![space.to_string(),target.db(),epoch],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?))).optional()?;
    let (revision, draft_revision, rule) = if let Some((a, b, raw)) = found {
        (a, b, serde_json::from_str::<Rule>(&raw)?)
    } else {
        (0, 0, Rule::default())
    };
    let planned = applied_plan(store.conn, owner, space, &db.scope_draft_inventory(owner)?)?;
    let select = if target == owner {
        planned.pool
    } else {
        planned
            .members
            .get(&target.db())
            .map(|(_, ids)| ids.clone())
            .unwrap_or_default()
    };
    // Only actual existing receipt-scoped grants are marked effective.
    let confirmed: BTreeSet<_> = if target == owner {
        store
            .owned_space_labels(owner)?
            .into_iter()
            .filter(|(_, spaces)| spaces.iter().any(|s| s.id == space))
            .map(|(id, _)| id)
            .collect()
    } else {
        store
            .member_device_access(target, None, Some(space))?
            .into_iter()
            .map(|a| a.consent.device_id)
            .collect()
    };
    let effective: Vec<_> = select.intersection(&confirmed).copied().collect();
    let pending: Vec<_> = select.difference(&confirmed).copied().collect();
    Ok(Some(
        serde_json::json!({"target_epoch":epoch,"applied_revision":revision,"draft_revision":draft_revision,"rule":rule,"effective_device_ids":effective,"pending_device_ids":pending}),
    ))
}

#[cfg(feature = "scope-fixture")]
pub(crate) fn visible_path(db: &crate::db::Db, access: &MemberDeviceAccess) -> Result<Vec<String>> {
    let groups = db.device_groups(access.owner)?;
    match groups
        .memberships
        .iter()
        .find(|m| m.device_id == access.consent.device_id)
    {
        None => Ok(Vec::new()),
        Some(row) => crate::device_groups::path(&groups.groups, row.group_id)
            .ok_or_else(|| anyhow::anyhow!("scope ancestry unavailable")),
    }
}

// Native confirmation remains the original validated request/receipt path;
// reconciliation runs after successful confirmation under issuer/auth->relay.
#[cfg(feature = "scope-fixture")]
pub(crate) fn receipt_confirmed(
    store: &SharedSpaces<'_>,
    db: &crate::db::Db,
    owner: AccountId,
    now: i64,
) -> Result<()> {
    if !active(store)? {
        return Ok(());
    }
    let _lock = db.dynamic_scope_lock(owner)?;
    recover_owner(store, db, owner, now)?;
    if let Some(space) = owner_space(store, owner)? {
        let plan = applied_plan(store.conn, owner, space, &db.scope_draft_inventory(owner)?)?;
        let op = Uuid::new_v4();
        begin(store, owner, space, op, &plan, now)?;
        reconcile(store, owner, space, op, &plan, now)?;
    }
    Ok(())
}

// Separate durable applied revisions: editing a draft cannot change authority.
// This schema and publication primitive are still isolated to the reviewed
// test candidate until mixed-version and real routing integration is complete.
const APPLIED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS scoped_dynamic_candidate_applied(
 space_id TEXT NOT NULL REFERENCES shared_spaces(id),
 target_account_id TEXT NOT NULL REFERENCES local_accounts(id),
 target_epoch TEXT NOT NULL, revision BIGINT NOT NULL CHECK(revision>0),
 draft_revision BIGINT NOT NULL CHECK(draft_revision>0),
 rule_json TEXT NOT NULL CHECK(length(rule_json)<=65536), updated BIGINT NOT NULL,
 PRIMARY KEY(space_id,target_account_id,target_epoch));";

fn applied_plan(
    conn: &Connection,
    owner: AccountId,
    space: Uuid,
    inventory: &Inventory,
) -> Result<Plan> {
    let pool_epoch = SharedSpaces::scope_draft_epoch(conn, space, owner, owner, false)?
        .ok_or_else(|| anyhow::anyhow!("scope owner missing"))?;
    let raw=conn.query_row("SELECT rule_json FROM scoped_dynamic_candidate_applied WHERE space_id=?1 AND target_account_id=?2 AND target_epoch=?3",params![space.to_string(),owner.db(),pool_epoch],|r|r.get::<_,String>(0)).optional()?;
    let pool: Rule = raw
        .map(|v| serde_json::from_str(&v))
        .transpose()?
        .unwrap_or_default();
    let members=conn.prepare("SELECT m.account_id,m.epoch,a.rule_json FROM shared_space_members m JOIN scoped_dynamic_candidate_applied a ON a.space_id=m.space_id AND a.target_account_id=m.account_id AND a.target_epoch=m.epoch WHERE m.space_id=?1 ORDER BY m.account_id")?.query_map([space.to_string()],|r|Ok((AccountId::from_db(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?,serde_json::from_str::<Rule>(&r.get::<_,String>(2)?)?)))?.collect::<Result<Vec<_>>>()?;
    Plan::project(inventory, &pool, &members)
}

#[allow(clippy::too_many_arguments)]
fn publish_draft(
    store: &SharedSpaces<'_>,
    owner: AccountId,
    space: Uuid,
    target: AccountId,
    epoch: Uuid,
    draft_revision: i64,
    expected_applied: i64,
    inventory: &Inventory,
    operation: Uuid,
    now: i64,
) -> Result<()> {
    ensure!(
        !operation.is_nil()
            && !epoch.is_nil()
            && draft_revision > 0
            && expected_applied >= 0
            && expected_applied < i64::MAX,
        "invalid publication revision"
    );
    store.conn.execute_batch(SCHEMA)?;
    store.conn.execute_batch(APPLIED_SCHEMA)?;
    let tx = store.conn.unchecked_immediate_transaction()?;
    ensure!(
        SharedSpaces::scoped_static_active(&tx)? && SharedSpaces::owner(&tx, space, owner)?,
        "invalid scope owner"
    );
    // PG locks member rows first, consistent with revoke and publication.
    if tx.is_shared_cluster() {
        let _:Vec<String>=tx.prepare("SELECT account_id FROM shared_space_members WHERE space_id=?1 ORDER BY account_id FOR UPDATE")?.query_map([space.to_string()],|r|r.get(0))?.collect::<Result<_>>()?;
    }
    ensure!(
        SharedSpaces::scope_draft_epoch(&tx, space, owner, target, true)?.as_deref()
            == Some(epoch.to_string().as_str()),
        "target membership changed"
    );
    let draft = SharedSpaces::initialized(&tx)
        .scope_draft(space, owner, target)?
        .ok_or_else(|| anyhow::anyhow!("draft missing"))?;
    ensure!(
        draft.target_epoch == epoch
            && draft.revision == draft_revision
            && inventory.valid(&draft.rule),
        "draft changed or foreign inventory"
    );
    let raw = serde_json::to_string(&draft.rule)?;
    let changed = if expected_applied == 0 {
        tx.execute("INSERT INTO scoped_dynamic_candidate_applied(space_id,target_account_id,target_epoch,revision,draft_revision,rule_json,updated) VALUES(?1,?2,?3,1,?4,?5,?6) ON CONFLICT(space_id,target_account_id,target_epoch) DO NOTHING",params![space.to_string(),target.db(),epoch.to_string(),draft_revision,raw,now])?
    } else {
        tx.execute("UPDATE scoped_dynamic_candidate_applied SET revision=revision+1,draft_revision=?1,rule_json=?2,updated=?3 WHERE space_id=?4 AND target_account_id=?5 AND target_epoch=?6 AND revision=?7",params![draft_revision,raw,now,space.to_string(),target.db(),epoch.to_string(),expected_applied])?
    };
    ensure!(changed == 1, "stale applied revision");
    let next = applied_plan(&tx, owner, space, inventory)?;
    // The published rule and precise losing instances/outbox/fence are one
    // durable transaction. A second pending barrier rolls back the publication.
    begin_tx(&tx, owner, space, operation, &next, now)?;
    tx.commit()?;
    Ok(())
}

pub(super) fn reconcile(
    store: &SharedSpaces<'_>,
    owner: AccountId,
    space: Uuid,
    operation: Uuid,
    committed: &Plan,
    now: i64,
) -> Result<()> {
    materialize(store, owner, space, operation, committed, now)?;
    ensure!(store.conn.execute("DELETE FROM scoped_dynamic_candidate_barriers WHERE owner_account_id=?1 AND space_id=?2 AND operation_id=?3",params![owner.db(),space.to_string(),operation.to_string()])?==1,"scope recovery barrier changed");
    Ok(())
}

fn materialize(
    store: &SharedSpaces<'_>,
    owner: AccountId,
    space: Uuid,
    operation: Uuid,
    committed: &Plan,
    now: i64,
) -> Result<()> {
    // Caller holds the real owner relay-session lock through the entire
    // read/transition/recovery, including this function. Recovery must pass a
    // projection from actual committed tree state, never the predicted tree.
    let exact=store.conn.query_row("SELECT operation_id FROM scoped_dynamic_candidate_barriers WHERE owner_account_id=?1 AND space_id=?2",params![owner.db(),space.to_string()],|r|r.get::<_,String>(0)).optional()?;
    ensure!(
        exact.as_deref() == Some(operation.to_string().as_str()),
        "wrong recovery operation"
    );
    // Unrequested target remains pending intent, not a runtime authority.
    let requests=store.conn.prepare("SELECT device_id FROM shared_space_device_requests WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL ORDER BY device_id")?.query_map(params![space.to_string(),owner.db()],|r|Ok(Uuid::parse_str(&r.get::<_,String>(0)?)?))?.collect::<Result<BTreeSet<_>>>()?;
    let pool: Vec<_> = committed.pool.intersection(&requests).copied().collect();
    ensure!(
        store.apply_static_pool(space, owner, &pool, now)?,
        "scope pool materialization failed"
    );
    // Only exact already-confirmed local receipts become instances. A grant
    // disappearing concurrently is rejected by apply_static_member itself.
    let approved=store.conn.prepare("SELECT r.device_id FROM shared_space_device_requests r JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch WHERE r.space_id=?1 AND r.owner_account_id=?2 AND r.revoked IS NULL")?.query_map(params![space.to_string(),owner.db()],|r|Ok(Uuid::parse_str(&r.get::<_,String>(0)?)?))?.collect::<Result<BTreeSet<_>>>()?;
    let members=store.conn.prepare("SELECT account_id,epoch FROM shared_space_members WHERE space_id=?1 ORDER BY account_id")?.query_map([space.to_string()],|r|Ok((AccountId::from_db(&r.get::<_,String>(0)?)?,Uuid::parse_str(&r.get::<_,String>(1)?)?)))?.collect::<Result<Vec<_>>>()?;
    for (member, epoch) in members {
        let desired: Vec<_> = committed
            .members
            .get(&member.db())
            .filter(|(expected, _)| *expected == epoch)
            .map(|(_, devices)| devices.intersection(&approved).copied().collect())
            .unwrap_or_default();
        ensure!(
            store.apply_static_member(space, owner, member, epoch, &desired, now)?,
            "scope member materialization failed"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise(
    store: &SharedSpaces<'_>,
    owner: AccountId,
    space: Uuid,
    member: AccountId,
    sibling: AccountId,
    mails: &[EmailAddress],
) -> Result<()> {
    use crate::device_groups::{Group, Groups, Membership};
    for (account, mail) in [(member, &mails[0]), (sibling, &mails[1])] {
        let invite = store.invite(space, owner, mail, 122)?.unwrap();
        assert_eq!(store.accept(account, &invite, 123)?, Some(space));
    }
    let parent = store
        .scope_draft(space, owner, member)?
        .unwrap()
        .target_epoch;
    let sibling_parent = store
        .scope_draft(space, owner, sibling)?
        .unwrap()
        .target_epoch;
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let future = Uuid::new_v4();
    let root = Uuid::new_v4();
    let leaf = Uuid::new_v4();
    let outside = Uuid::new_v4();
    let confirm = |device: Uuid, now: i64| -> Result<FamilyStamp> {
        let epoch = store.request_device(space, owner, device, now)?.unwrap();
        let stamp = FamilyStamp {
            device_id: device,
            access_grant: crate::wire::AccessGrant::new(
                crate::wire::AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "b".repeat(64),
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
        assert!(store.activate_device_consent(
            owner,
            &stamp,
            &SharedSpaceConsentDecision::Approved {
                request_id: epoch,
                consent
            },
            now + 1
        )?);
        Ok(stamp)
    };
    let a_stamp = confirm(a, 124)?;
    let _b_stamp = confirm(b, 124)?;
    let inventory = |leaf_parent: Uuid, future_assigned: bool| -> Result<Inventory> {
        let mut memberships = vec![
            Membership {
                device_id: a,
                group_id: leaf,
            },
            Membership {
                device_id: b,
                group_id: outside,
            },
        ];
        if future_assigned {
            memberships.push(Membership {
                device_id: future,
                group_id: root,
            });
        }
        Inventory::new(
            &Groups {
                groups: vec![
                    Group {
                        id: root,
                        name: "root".into(),
                        parent_id: None,
                    },
                    Group {
                        id: leaf,
                        name: "leaf".into(),
                        parent_id: Some(leaf_parent),
                    },
                    Group {
                        id: outside,
                        name: "outside".into(),
                        parent_id: None,
                    },
                ],
                memberships,
                tree_enabled: true,
            },
            &[a, b, future],
        )
    };
    let pool = Rule {
        snapshot_device_ids: vec![a, b],
        dynamic_directory_ids: vec![root],
        excluded_device_ids: vec![],
    };
    let mut member_rule = Rule {
        dynamic_directory_ids: vec![root],
        ..Default::default()
    };
    let sibling_rule = Rule {
        snapshot_device_ids: vec![a, b],
        ..Default::default()
    };
    let initial_inventory = inventory(root, false)?;
    let owner_epoch = store
        .scope_draft(space, owner, owner)?
        .unwrap()
        .target_epoch;
    for (target, epoch, rule) in [
        (owner, owner_epoch, &pool),
        (member, parent, &member_rule),
        (sibling, sibling_parent, &sibling_rule),
    ] {
        assert_eq!(
            store.save_scope_draft(space, owner, target, epoch, 0, rule, 125)?,
            Some(true)
        );
        let op = Uuid::new_v4();
        publish_draft(
            store,
            owner,
            space,
            target,
            epoch,
            1,
            0,
            &initial_inventory,
            op,
            126,
        )?;
        // Publication must be durable before any materialization; repeat CAS and
        // second operation cannot overwrite the pending barrier.
        assert!(
            publish_draft(
                store,
                owner,
                space,
                target,
                epoch,
                1,
                0,
                &initial_inventory,
                Uuid::new_v4(),
                126
            )
            .is_err()
        );
        let planned = applied_plan(store.conn, owner, space, &initial_inventory)?;
        reconcile(store, owner, space, op, &planned, 127)?;
    }
    let before = applied_plan(store.conn, owner, space, &initial_inventory)?;
    // Draft edits alone never alter the applied plan or grant.
    assert_eq!(
        store.save_scope_draft(space, owner, member, parent, 1, &Rule::default(), 127)?,
        Some(true)
    );
    assert!(
        store
            .member_device_access(member, Some(a), Some(space))?
            .len()
            == 1
    );
    assert!(
        publish_draft(
            store,
            owner,
            space,
            member,
            parent,
            1,
            1,
            &initial_inventory,
            Uuid::new_v4(),
            127
        )
        .is_err()
    );
    assert!(
        publish_draft(
            store,
            owner,
            space,
            member,
            Uuid::new_v4(),
            2,
            1,
            &initial_inventory,
            Uuid::new_v4(),
            127
        )
        .is_err()
    );
    let old = store.member_device_access(member, Some(a), Some(space))?[0].clone();
    let same_sibling = store.member_device_access(sibling, Some(a), Some(space))?[0].clone();
    let same_b = store.member_device_access(sibling, Some(b), Some(space))?[0].clone();
    let after = applied_plan(store.conn, owner, space, &inventory(outside, true)?)?;
    let op = Uuid::new_v4();
    begin(store, owner, space, op, &after, 128)?;
    assert!(
        store
            .member_device_access(member, None, Some(space))?
            .is_empty()
    );
    assert_eq!(
        store.member_device_access(sibling, Some(a), Some(space))?,
        vec![same_sibling.clone()]
    );
    assert_eq!(
        store.member_device_access(sibling, Some(b), Some(space))?,
        vec![same_b.clone()]
    );
    assert!(
        store
            .native_member_revocations(owner, &a_stamp)?
            .iter()
            .any(|v| v.member_epoch == old.member_epoch)
    );
    assert!(begin(store, owner, space, Uuid::new_v4(), &before, 129).is_err());
    assert!(
        publish_draft(
            store,
            owner,
            space,
            member,
            parent,
            2,
            1,
            &initial_inventory,
            Uuid::new_v4(),
            129
        )
        .is_err()
    );
    let revision:i64=store.conn.query_row("SELECT revision FROM scoped_dynamic_candidate_applied WHERE space_id=?1 AND target_account_id=?2 AND target_epoch=?3",params![space.to_string(),member.db(),parent.to_string()],|r|r.get(0))?;
    assert_eq!(revision, 1);
    assert!(reconcile(store, owner, space, Uuid::new_v4(), &before, 129).is_err());
    // Recovery before actual directory commit: old instance stays permanently
    // revoked; if the committed tree still matches the rule, a fresh exact
    // receipt instance is required. No operation replay.
    reconcile(store, owner, space, op, &before, 130)?;
    let restored = store.member_device_access(member, Some(a), Some(space))?[0].clone();
    assert_ne!(restored.member_epoch, old.member_epoch);
    assert_eq!(
        store.member_device_access(sibling, Some(a), Some(space))?,
        vec![same_sibling.clone()]
    );
    // Equivalent recovery after directory commit: use actual committed tree.
    let op = Uuid::new_v4();
    begin(store, owner, space, op, &after, 131)?;
    reconcile(store, owner, space, op, &after, 132)?;
    assert!(
        store
            .member_device_access(member, None, Some(space))?
            .is_empty()
    );
    assert!(
        store
            .member_device_access(sibling, Some(b), Some(space))?
            .contains(&same_b)
    );
    assert!(
        store
            .member_device_access(member, Some(future), Some(space))?
            .is_empty()
    );
    // Future descendants remain pending until the existing native receipt is
    // actually confirmed; then the same explicit dynamic rule can select it.
    let _ = confirm(future, 133)?;
    let op = Uuid::new_v4();
    begin(store, owner, space, op, &after, 135)?;
    reconcile(store, owner, space, op, &after, 136)?;
    let future_access = store.member_device_access(member, Some(future), Some(space))?[0].clone();
    assert!(
        store
            .member_device_access(sibling, Some(future), Some(space))?
            .is_empty()
    );
    member_rule.excluded_device_ids.push(future);
    let current_inventory = inventory(outside, true)?;
    assert_eq!(
        store.save_scope_draft(space, owner, member, parent, 2, &member_rule, 137)?,
        Some(true)
    );
    let op = Uuid::new_v4();
    publish_draft(
        store,
        owner,
        space,
        member,
        parent,
        3,
        1,
        &current_inventory,
        op,
        137,
    )?;
    assert!(
        store
            .member_device_access(member, Some(future), Some(space))?
            .is_empty()
    );
    let excluded = applied_plan(store.conn, owner, space, &current_inventory)?;
    reconcile(store, owner, space, op, &excluded, 138)?;
    assert!(
        store
            .member_device_access(member, None, Some(space))?
            .is_empty()
    );
    assert_eq!(
        store.member_device_access(sibling, Some(a), Some(space))?,
        vec![same_sibling]
    );
    member_rule.excluded_device_ids.clear();
    assert_eq!(
        store.save_scope_draft(space, owner, member, parent, 3, &member_rule, 139)?,
        Some(true)
    );
    let op = Uuid::new_v4();
    publish_draft(
        store,
        owner,
        space,
        member,
        parent,
        4,
        2,
        &current_inventory,
        op,
        139,
    )?;
    let current = applied_plan(store.conn, owner, space, &current_inventory)?;
    reconcile(store, owner, space, op, &current, 140)?;
    assert_ne!(
        store.member_device_access(member, Some(future), Some(space))?[0].member_epoch,
        future_access.member_epoch
    );
    assert!(store.remove(space, owner, member, 141)?);
    let invite = store.invite(space, owner, &mails[0], 142)?.unwrap();
    assert_eq!(store.accept(member, &invite, 143)?, Some(space));
    let current = applied_plan(store.conn, owner, space, &current_inventory)?;
    assert!(!current.members.contains_key(&member.db()));
    let op = Uuid::new_v4();
    begin(store, owner, space, op, &current, 144)?;
    reconcile(store, owner, space, op, &current, 145)?;
    assert!(
        store
            .member_device_access(member, None, Some(space))?
            .is_empty()
    );
    Ok(())
}

#[cfg(test)]
#[derive(serde::Serialize, serde::Deserialize)]
struct CrashRecord {
    owner: String,
    member: String,
    space: Uuid,
    parent: Uuid,
    a: Uuid,
    b: Uuid,
    leaf: Uuid,
    root: Uuid,
    outside: Uuid,
    operation: Uuid,
    old_a: Uuid,
    old_b: Uuid,
    pool: Rule,
    member_rule: Rule,
}
#[cfg(test)]
impl CrashRecord {
    fn actors(&self) -> Result<(AccountId, AccountId)> {
        Ok((
            AccountId::from_db(&self.owner)?,
            AccountId::from_db(&self.member)?,
        ))
    }
}

// The crash harness uses the real tenant AuthDb and Relay Db including their
// private file locks, actual directory API and independent durable commits.
// Synthetic account and native consent only; no network or running service.
#[cfg(test)]
pub(crate) fn crash_child(
    store: &SharedSpaces<'_>,
    relay: &crate::db::Db,
    path: &std::path::Path,
    phase: &str,
) -> Result<()> {
    ensure!(
        matches!(
            phase,
            "before-barrier" | "before-relay" | "after-relay" | "after-materialize" | "after-clear"
        ),
        "invalid synthetic crash phase"
    );
    ensure!(
        !SharedSpaces::scoped_static_active(store.conn)?,
        "fixture already active"
    );
    let tx = store.conn.unchecked_immediate_transaction()?;
    tx.execute("INSERT INTO shared_space_scope_mode VALUES(1,100)", [])?;
    assert_eq!(
        tx.execute(
            "UPDATE account_credential_schema SET version=2 WHERE id=1 AND version=1",
            []
        )?,
        1
    );
    tx.commit()?;
    let owner = AccountId::new();
    let member = AccountId::new();
    for account in [owner, member] {
        store.conn.execute(
            "INSERT INTO local_accounts(id,created,auth_version) VALUES(?1,100,1)",
            [account.db()],
        )?;
        relay.ensure_tenant_account(account)?;
    }
    let mail = EmailAddress::parse("scope-crash-member@example.invalid")?;
    store.conn.execute("INSERT INTO local_account_mail(email,account_id,verified,password_phc) VALUES(?1,?2,1,'synthetic-only')",params![mail.as_str(),member.db()])?;
    let space = store.create(owner, "Synthetic crash scope", 101)?;
    let invite = store.invite(space, owner, &mail, 102)?.unwrap();
    assert_eq!(store.accept(member, &invite, 103)?, Some(space));
    let parent = store
        .scope_draft(space, owner, member)?
        .unwrap()
        .target_epoch;
    let (a, b, root, leaf, outside) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    assert!(relay.create_device_group(owner, root, "Root", "root")?);
    assert!(relay.create_device_group(owner, outside, "Outside", "outside")?);
    assert_eq!(
        relay.create_device_group_under(owner, leaf, "Leaf", "leaf", root)?,
        crate::device_groups::Change::Updated
    );
    for (device, group, name, hash) in [(a, leaf, "a", [41; 32]), (b, outside, "b", [42; 32])] {
        relay.tenant_insert_device(owner, device, name, &hash, "{}")?;
        assert!(relay.assign_device_group(owner, device, Some(group))?);
        let epoch = store.request_device(space, owner, device, 104)?.unwrap();
        let stamp = FamilyStamp {
            device_id: device,
            access_grant: crate::wire::AccessGrant::new(
                crate::wire::AccessMode::FullCurrentAccountV1,
                Uuid::new_v4(),
                1,
                "c".repeat(64),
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
        assert!(store.activate_device_consent(
            owner,
            &stamp,
            &SharedSpaceConsentDecision::Approved {
                request_id: epoch,
                consent
            },
            105
        )?);
    }
    let pool = Rule {
        snapshot_device_ids: vec![b],
        dynamic_directory_ids: vec![root],
        ..Default::default()
    };
    let mut record = CrashRecord {
        owner: owner.db(),
        member: member.db(),
        space,
        parent,
        a,
        b,
        leaf,
        root,
        outside,
        operation: Uuid::new_v4(),
        old_a: Uuid::nil(),
        old_b: Uuid::nil(),
        pool: pool.clone(),
        member_rule: pool,
    };
    let inventory = relay.scope_draft_inventory(owner)?;
    let owner_epoch = store
        .scope_draft(space, owner, owner)?
        .unwrap()
        .target_epoch;
    for (target, epoch, rule) in [
        (owner, owner_epoch, &record.pool),
        (member, parent, &record.member_rule),
    ] {
        assert_eq!(
            store.save_scope_draft(space, owner, target, epoch, 0, rule, 106)?,
            Some(true)
        );
        let init = Uuid::new_v4();
        publish_draft(
            store, owner, space, target, epoch, 1, 0, &inventory, init, 106,
        )?;
        let committed = applied_plan(store.conn, owner, space, &inventory)?;
        reconcile(store, owner, space, init, &committed, 107)?;
    }
    record.old_a = store.member_device_access(member, Some(a), Some(space))?[0].member_epoch;
    record.old_b = store.member_device_access(member, Some(b), Some(space))?[0].member_epoch;
    // Durably save the fixture's authored exact rule/epoch and operation before
    // either store changes, so a fresh process reads it after the kill.
    store.conn.execute_batch("CREATE TABLE scoped_dynamic_candidate_crash_record(id BIGINT PRIMARY KEY CHECK(id=1),record_json TEXT NOT NULL)")?;
    store.conn.execute(
        "INSERT INTO scoped_dynamic_candidate_crash_record VALUES(1,?1)",
        [serde_json::to_string(&record)?],
    )?;
    let mut predicted = relay.device_groups(owner)?;
    predicted
        .groups
        .iter_mut()
        .find(|group| group.id == leaf)
        .unwrap()
        .parent_id = Some(outside);
    let after = applied_plan(
        store.conn,
        owner,
        space,
        &Inventory::new(&predicted, &[a, b])?,
    )?;
    if phase == "before-barrier" {
        park_child(path)?;
    }
    begin(store, owner, space, record.operation, &after, 108)?;
    assert!(
        store
            .member_device_access(member, Some(a), Some(space))?
            .is_empty()
    );
    assert_eq!(
        store.member_device_access(member, Some(b), Some(space))?[0].member_epoch,
        record.old_b
    );
    if phase != "before-relay" {
        assert_eq!(
            relay.move_device_group(owner, leaf, Some(outside))?,
            crate::device_groups::Change::Updated
        );
        let committed = applied_plan(
            store.conn,
            owner,
            record.space,
            &relay.scope_draft_inventory(owner)?,
        )?;
        if phase == "after-materialize" {
            materialize(store, owner, space, record.operation, &committed, 109)?;
        }
        if phase == "after-clear" {
            reconcile(store, owner, space, record.operation, &committed, 109)?;
        }
    }
    park_child(path)
}
#[cfg(test)]
fn park_child(path: &std::path::Path) -> Result<()> {
    // Parent kills precisely this isolated child after observing marker; no
    // graceful database close or replay of the directory mutation.
    std::fs::write(path.join("crash-ready"), b"ready")?;
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
pub(crate) fn crash_recover(
    store: &SharedSpaces<'_>,
    relay: &crate::db::Db,
    phase: &str,
) -> Result<()> {
    let raw: String = store.conn.query_row(
        "SELECT record_json FROM scoped_dynamic_candidate_crash_record WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    let record: CrashRecord = serde_json::from_str(&raw)?;
    let (owner, member) = record.actors()?;
    let prior = store.member_device_access(member, Some(record.a), Some(record.space))?;
    if phase == "before-barrier" {
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0].member_epoch, record.old_a);
    } else {
        assert!(prior.is_empty());
    }
    assert_eq!(
        store.member_device_access(member, Some(record.b), Some(record.space))?[0].member_epoch,
        record.old_b
    );
    let tree = relay.device_groups(owner)?;
    assert_eq!(
        tree.groups
            .iter()
            .find(|group| group.id == record.leaf)
            .unwrap()
            .parent_id,
        Some(if matches!(phase, "before-barrier" | "before-relay") {
            record.root
        } else {
            record.outside
        })
    );
    let committed = applied_plan(
        store.conn,
        owner,
        record.space,
        &relay.scope_draft_inventory(owner)?,
    )?;
    if matches!(phase, "before-barrier" | "after-clear") {
        assert!(
            reconcile(
                store,
                owner,
                record.space,
                record.operation,
                &committed,
                109
            )
            .is_err()
        );
    } else {
        reconcile(
            store,
            owner,
            record.space,
            record.operation,
            &committed,
            109,
        )?;
    }
    let current = store.member_device_access(member, Some(record.a), Some(record.space))?;
    if phase == "before-barrier" {
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].member_epoch, record.old_a);
    } else if phase == "before-relay" {
        assert_eq!(current.len(), 1);
        assert_ne!(current[0].member_epoch, record.old_a);
    } else {
        assert!(current.is_empty());
    }
    assert_eq!(
        store.member_device_access(member, Some(record.b), Some(record.space))?[0].member_epoch,
        record.old_b
    );
    let revoked:bool=store.conn.query_row("SELECT EXISTS(SELECT 1 FROM shared_space_scoped_instances WHERE instance_epoch=?1 AND revoked IS NOT NULL)",[record.old_a.to_string()],|r|r.get(0))?;
    assert_eq!(revoked, phase != "before-barrier");
    assert!(
        reconcile(
            store,
            owner,
            record.space,
            record.operation,
            &committed,
            110
        )
        .is_err()
    );
    Ok(())
}
