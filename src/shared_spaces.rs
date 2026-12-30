//! Dormant shared-space storage. Never use membership alone to authorize a
//! native device. The authenticated device owner and local grants are separate.
use crate::{
    account_auth::{AccountId, EmailAddress},
    storage::{Connection, OptionalExtension, params},
    wire::{digest, secret},
};
use anyhow::{Result, ensure};
use uuid::Uuid;

const INVITE_SECONDS: i64 = 900;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Role {
    Owner,
    Member,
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
             WHERE i.token_hash=?1 AND m.account_id=?2 AND i.created<=?3 AND i.expires>?3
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
    let token2 = store.invite(two, owner, &mail, 10)?.unwrap();
    assert_eq!(store.accept(member, &token2, 12)?, Some(two));
    let pending = store.invite(space, owner, &mail, 13)?.unwrap();
    assert!(!store.remove(space, member, owner, 14)?);
    assert!(store.remove(space, owner, member, 15)?);
    assert!(store.accept(member, &pending, 16)?.is_none());
    assert!(store.role(space, member)?.is_none());
    assert_eq!(store.role(two, member)?, Some(Role::Member));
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
