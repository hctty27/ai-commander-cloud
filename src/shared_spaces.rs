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

const INVITE_SECONDS: i64 = 900;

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
        spaces.sort_by(|a,b| (&a.name,a.id).cmp(&(&b.name,b.id)));
    }
    devices
}

pub(crate) struct SharedSpaces<'a> {
    conn: &'a Connection,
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
        Ok(Self { conn })
    }

    pub(crate) fn initialized(conn: &'a Connection) -> Self {
        Self { conn }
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
        let name = name.trim();
        ensure!(
            !name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control),
            "invalid space name"
        );
        let id = Uuid::new_v4();
        let tx = self.conn.unchecked_immediate_transaction()?;
        tx.execute(
            "INSERT INTO shared_spaces(id,owner_account_id,name,created,epoch) VALUES(?1,?2,?3,?4,?5)",
            params![id.to_string(), owner.db(), name, now, Uuid::new_v4().to_string()],
        )?;
        Self::audit(&tx, id, owner, None, "create", now)?;
        tx.commit()?;
        Ok(id)
    }

    fn owner(conn: &Connection, space: Uuid, actor: AccountId) -> Result<bool> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_spaces WHERE id=?1 AND owner_account_id=?2)",
            params![space.to_string(), actor.db()],
            |r| r.get(0),
        )
    }

    pub(crate) fn role(&self, space: Uuid, actor: AccountId) -> Result<Option<Role>> {
        if Self::owner(self.conn, space, actor)? {
            return Ok(Some(Role::Owner));
        }
        let member: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_members WHERE space_id=?1 AND account_id=?2)",
            params![space.to_string(), actor.db()],
            |r| r.get(0),
        )?;
        Ok(member.then_some(Role::Member))
    }

    pub(crate) fn list(&self, actor: AccountId) -> Result<Vec<SpaceSummary>> {
        self.conn
            .prepare(
                "SELECT id,name,'owner' AS role FROM shared_spaces WHERE owner_account_id=?1
             UNION ALL
             SELECT s.id,s.name,'member' AS role FROM shared_space_members m
             JOIN shared_spaces s ON s.id=m.space_id WHERE m.account_id=?1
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
                "SELECT m.account_id,e.email,m.joined FROM shared_space_members m
             LEFT JOIN local_account_mail e ON e.account_id=m.account_id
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
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::owner(&tx, space, actor)? {
            return Ok(None);
        }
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
        Self::audit(&tx, space, actor, None, "invite", now)?;
        tx.commit()?;
        Ok(Some(raw))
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
                "SELECT i.space_id FROM shared_space_invites i
             JOIN local_account_mail m ON m.email=i.email
             WHERE i.token_hash=?1 AND m.account_id=?2 AND m.verified>0 AND i.created<=?3 AND i.expires>?3
               AND i.consumed IS NULL AND i.revoked IS NULL",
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
            "SELECT device_id,share_epoch,created FROM shared_space_device_requests
             WHERE space_id=?1 AND owner_account_id=?2 AND revoked IS NULL ORDER BY created,device_id",
        )?.query_map(params![space.to_string(), actor.db()], |r| {
            Ok(DeviceShareRequest {
                device_id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                share_epoch: Uuid::parse_str(&r.get::<_, String>(1)?)?,
                created: r.get(2)?,
            })
        })?.collect::<Result<Vec<_>>>()?;
        Ok(Some(rows))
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
        } = decision else {
            return Ok(false);
        };
        if consent.owner_account_id != owner.as_uuid()
            || !consent.matches_device(current)
            || *request_id != consent.share_epoch
        {
            return Ok(false);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        let valid: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM shared_space_device_requests r
             JOIN shared_spaces s ON s.id=r.space_id AND s.owner_account_id=r.owner_account_id
             WHERE r.space_id=?1 AND r.device_id=?2 AND r.owner_account_id=?3
               AND r.share_epoch=?4 AND r.revoked IS NULL)",
            params![consent.space_id.to_string(), consent.device_id.to_string(), owner.db(),
                consent.share_epoch.to_string()],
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
        let rows = self.conn.prepare(
            "SELECT s.id,s.name,s.owner_account_id,m.epoch,c.receipt_json,r.device_id,r.share_epoch
             FROM shared_space_members m JOIN shared_spaces s ON s.id=m.space_id
             JOIN shared_space_device_requests r ON r.space_id=s.id
               AND r.owner_account_id=s.owner_account_id AND r.revoked IS NULL
             JOIN shared_space_device_consents c ON c.share_epoch=r.share_epoch
             WHERE m.account_id=?1 AND (?2 IS NULL OR r.device_id=?2)
               AND (?3 IS NULL OR s.id=?3) ORDER BY r.device_id,s.name,s.id",
        )?.query_map(params![actor.db(), device.map(|v| v.to_string()), space.map(|v| v.to_string())], |r| {
            let owner = AccountId::from_db(&r.get::<_, String>(2)?)?;
            let space = SharedSpaceLabel {
                id: Uuid::parse_str(&r.get::<_, String>(0)?)?,
                name: r.get(1)?,
            };
            let consent: SharedDeviceConsent = serde_json::from_str(&r.get::<_, String>(4)?)?;
            let member_epoch = Uuid::parse_str(&r.get::<_, String>(3)?)?;
            ensure!(
                consent.valid() && consent.space_id == space.id
                    && consent.owner_account_id == owner.as_uuid()
                    && consent.device_id == Uuid::parse_str(&r.get::<_,String>(5)?)?
                    && consent.share_epoch == Uuid::parse_str(&r.get::<_,String>(6)?)?
                    && actor != owner && !member_epoch.is_nil(),
                "invalid durable sharing receipt"
            );
            Ok(MemberDeviceAccess {space,owner,member_epoch,consent})
        })?.collect::<Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub(crate) fn revoke_local_consent(
        &self,
        owner: AccountId,
        current: &FamilyStamp,
        consent: &SharedDeviceConsent,
        now: i64,
    ) -> Result<bool> {
        if consent.owner_account_id != owner.as_uuid() || !consent.matches_device(current) {
            return Ok(false);
        }
        let tx = self.conn.unchecked_immediate_transaction()?;
        let current_json: Option<String> = tx.query_row(
            "SELECT receipt_json FROM shared_space_device_consents WHERE share_epoch=?1",
            [consent.share_epoch.to_string()], |r| r.get(0),
        ).optional()?;
        let Some(current_json) = current_json else {
            return Ok(false);
        };
        if serde_json::from_str::<SharedDeviceConsent>(&current_json)? != *consent {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE shared_space_device_requests SET revoked=?1
             WHERE space_id=?2 AND device_id=?3 AND owner_account_id=?4
               AND share_epoch=?5 AND revoked IS NULL",
            params![now,consent.space_id.to_string(),consent.device_id.to_string(),
                owner.db(),consent.share_epoch.to_string()],
        )? == 1;
        if !changed {
            return Ok(false);
        }
        tx.execute("DELETE FROM shared_space_device_consents WHERE share_epoch=?1",
            [consent.share_epoch.to_string()])?;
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
        let tx = self.conn.unchecked_immediate_transaction()?;
        if !Self::owner(&tx, space, actor)? {
            return Ok(false);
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

    pub(crate) fn leave(&self, space: Uuid, actor: AccountId, now: i64) -> Result<bool> {
        // Owner cannot leave without transferring ownership (not supported).
        let tx = self.conn.unchecked_immediate_transaction()?;
        let changed = tx.execute(
            "DELETE FROM shared_space_members WHERE space_id=?1 AND account_id=?2",
            params![space.to_string(), actor.db()],
        )? == 1;
        if changed {
            tx.execute(
                "UPDATE shared_space_invites SET revoked=?1 WHERE space_id=?2
                 AND consumed IS NULL AND revoked IS NULL
                 AND email IN (SELECT email FROM local_account_mail WHERE account_id=?3)",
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
        let changed = tx.execute(
            "DELETE FROM shared_space_members WHERE space_id=?1 AND account_id=?2",
            params![space.to_string(), member.db()],
        )? == 1;
        if changed {
            // An older unredeemed invitation must not restore removed access.
            tx.execute(
                "UPDATE shared_space_invites SET revoked=?1 WHERE space_id=?2
                 AND consumed IS NULL AND revoked IS NULL
                 AND email IN (SELECT email FROM local_account_mail WHERE account_id=?3)",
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
    assert!(store.member_device_access(member, Some(device), None)?.is_empty());
    let stamp = FamilyStamp {
        device_id: device,
        access_grant: crate::wire::AccessGrant::new(
            crate::wire::AccessMode::FullCurrentAccountV1, Uuid::new_v4(), 1, "a".repeat(64),
        ).unwrap(),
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
    let projection = shared_projection(grants.clone(), None);
    assert_eq!(projection.len(), 1);
    assert_eq!(projection.get(&device).unwrap().len(), 2);
    let filtered = shared_projection(grants, Some("Another space"));
    assert_eq!(filtered.get(&device).unwrap().len(), 1);
    assert_eq!(filtered.get(&device).unwrap()[0].id, two);
    assert_eq!(store.member_device_access(member, Some(device), Some(space))?.len(), 1);
    assert!(store.member_device_access(foreign, Some(device), None)?.is_empty());
    assert!(!store.cancel_device(space, member, device, request, 14)?);
    assert!(store.cancel_device(space, owner, device, request, 14)?);
    assert!(store.requested_devices(space, owner)?.unwrap().is_empty());
    assert_eq!(store.requested_devices(two, owner)?.unwrap().len(), 1);
    let stale = approved.iter().find(|c| c.space_id == space).unwrap();
    assert!(!store.activate_device_consent(owner, &stamp, &SharedSpaceConsentDecision::Approved {
        request_id: stale.share_epoch,
        consent: stale.clone(),
    }, 15)?);
    let newer = store.request_device(space, owner, device, 15)?.unwrap();
    assert_ne!(request, newer);
    assert!(!store.cancel_device(space, owner, device, request, 15)?);
    assert_eq!(store.requested_devices(space, owner)?.unwrap().len(), 1);
    let pending = store.invite(space, owner, &mail, 13)?.unwrap();
    assert!(!store.remove(space, member, owner, 14)?);
    assert!(store.remove(space, owner, member, 15)?);
    assert!(store.accept(member, &pending, 16)?.is_none());
    assert!(store.role(space, member)?.is_none());
    assert_eq!(store.role(two, member)?, Some(Role::Member));
    assert_eq!(store.member_device_access(member, Some(device), None)?.len(), 1);
    let sibling = approved.iter().find(|c| c.space_id == two).unwrap();
    assert!(store.revoke_local_consent(owner, &stamp, sibling, 16)?);
    assert!(store.member_device_access(member, Some(device), None)?.is_empty());
    assert!(store.leave(two, member, 17)?);
    assert!(store.role(two, member)?.is_none());
    assert!(!store.leave(two, owner, 17)?);
    let expired = store.invite(space, owner, &mail, 20)?.unwrap();
    assert!(store.accept(member, &expired, 920)?.is_none());
    assert_eq!(store.role(space, owner)?, Some(Role::Owner));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_member_invitation_and_removal() -> Result<()> {
        let conn = Connection::open_in_memory()?;
        conn.enable_foreign_keys()?;
        conn.execute_batch(
            "CREATE TABLE local_accounts(id TEXT PRIMARY KEY,created BIGINT,auth_version BIGINT);
             CREATE TABLE local_account_mail(email TEXT PRIMARY KEY,account_id TEXT UNIQUE REFERENCES local_accounts(id),verified BIGINT,password_phc TEXT);",
        )?;
        exercise(&conn)
    }
}
