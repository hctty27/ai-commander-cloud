//! Independent operator-only metadata and authentication. Never stores user
//! payloads, password plaintext, bearer tokens or device-memory contents.
use crate::storage::{Connection, OptionalExtension, params};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub(crate) const AUTH_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS operator_disabled_accounts (
  account_id TEXT PRIMARY KEY REFERENCES local_accounts(id), disabled_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS operator_sessions (
  digest TEXT PRIMARY KEY, csrf TEXT NOT NULL, generation TEXT NOT NULL,
  expires BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS operator_sessions_expiry ON operator_sessions(expires);
CREATE TABLE IF NOT EXISTS operator_login_budget (
  id BIGINT PRIMARY KEY CHECK(id=1), window_start BIGINT NOT NULL,
  attempts BIGINT NOT NULL CHECK(attempts>=0)
);
INSERT INTO operator_login_budget(id,window_start,attempts) VALUES(1,0,0)
 ON CONFLICT(id) DO NOTHING;
";
pub(crate) const RELAY_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS operator_audit (
  id TEXT PRIMARY KEY, created BIGINT NOT NULL,
  action TEXT NOT NULL, account_id TEXT, reason TEXT NOT NULL,
  before_json TEXT NOT NULL, after_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS operator_audit_created ON operator_audit(created,id);
";

pub(crate) const LOGIN_WINDOW: i64 = 60;
pub(crate) const LOGIN_LIMIT: i64 = 5;
pub(crate) const SESSION_AGE: i64 = 8 * 3600;

pub(crate) fn account_disabled(
    c: &Connection,
    account: crate::account_auth::AccountId,
) -> Result<bool> {
    c.query_row(
        "SELECT EXISTS(SELECT 1 FROM operator_disabled_accounts WHERE account_id=?1)",
        [account.db()],
        |r| r.get(0),
    )
}
pub(crate) fn set_account_disabled(
    c: &Connection,
    account: crate::account_auth::AccountId,
    disabled: bool,
    now: i64,
    reason: &str,
) -> Result<()> {
    let tx = c.unchecked_immediate_transaction()?;
    let before = account_disabled(&tx, account)?;
    if disabled {
        tx.execute("INSERT INTO operator_disabled_accounts(account_id,disabled_at) VALUES(?1,?2) ON CONFLICT(account_id) DO UPDATE SET disabled_at=excluded.disabled_at",params![account.db(),now])?;
    } else {
        tx.execute(
            "DELETE FROM operator_disabled_accounts WHERE account_id=?1",
            [account.db()],
        )?;
    }
    audit(
        &tx,
        now,
        "account_disabled",
        Some(&account.db()),
        reason,
        &serde_json::json!({"disabled":before}),
        &serde_json::json!({"disabled":disabled}),
    )?;
    tx.commit()
}
pub(crate) fn digest(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s.as_bytes()))
}
pub(crate) fn random_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
fn valid_secret(s: &str) -> bool {
    s.len() == 43 && URL_SAFE_NO_PAD.decode(s).is_ok_and(|b| b.len() == 32)
}

/// Global fixed-window reservation, atomic across PostgreSQL nodes. A submitted
/// verification consumes one slot regardless of its outcome. It also bounds
/// valid-password replay and expensive Argon2 work.
pub(crate) fn reserve_login(c: &Connection, now: i64) -> Result<bool> {
    Ok(c.execute("UPDATE operator_login_budget SET attempts=CASE WHEN window_start<=?1 THEN 1 ELSE attempts+1 END,window_start=CASE WHEN window_start<=?1 THEN ?2 ELSE window_start END WHERE id=1 AND (window_start<=?1 OR attempts<?3)",params![now-LOGIN_WINDOW,now,LOGIN_LIMIT])?==1)
}

#[derive(Serialize, Debug)]
pub(crate) struct Session {
    pub csrf: String,
    pub expires: i64,
}
pub(crate) fn create_session(
    c: &Connection,
    generation: &str,
    now: i64,
) -> Result<(String, Session)> {
    let token = random_secret();
    let s = Session {
        csrf: random_secret(),
        expires: now + SESSION_AGE,
    };
    let tx = c.unchecked_immediate_transaction()?;
    tx.execute(
        "DELETE FROM operator_sessions WHERE expires<=?1 OR generation<>?2",
        params![now, generation],
    )?;
    tx.execute(
        "INSERT INTO operator_sessions(digest,csrf,generation,expires) VALUES(?1,?2,?3,?4)",
        params![digest(&token), s.csrf, generation, s.expires],
    )?;
    tx.commit()?;
    Ok((token, s))
}
pub(crate) fn session(
    c: &Connection,
    token: &str,
    generation: &str,
    now: i64,
) -> Result<Option<Session>> {
    if !valid_secret(token) {
        return Ok(None);
    }
    c.query_row("SELECT csrf,expires FROM operator_sessions WHERE digest=?1 AND generation=?2 AND expires>?3",params![digest(token),generation,now],|r|Ok(Session{csrf:r.get(0)?,expires:r.get(1)?})).optional()
}
pub(crate) fn csrf_valid(s: &Session, csrf: &str) -> bool {
    valid_secret(csrf) && bool::from(s.csrf.as_bytes().ct_eq(csrf.as_bytes()))
}
pub(crate) fn revoke(c: &Connection, token: &str) -> Result<()> {
    c.execute(
        "DELETE FROM operator_sessions WHERE digest=?1",
        [digest(token)],
    )?;
    Ok(())
}
pub(crate) fn audit(
    c: &Connection,
    now: i64,
    action: &str,
    account: Option<&str>,
    reason: &str,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Result<()> {
    ensure!(
        !reason.trim().is_empty() && reason.len() <= 512,
        "invalid operator reason"
    );
    c.execute("INSERT INTO operator_audit(id,created,action,account_id,reason,before_json,after_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![uuid::Uuid::new_v4().to_string(),now,action,account,reason,before.to_string(),after.to_string()])?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn operator_sessions_are_separate_expire_and_rotate() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY);")?;
        c.execute_batch(AUTH_SCHEMA)?;
        for _ in 0..LOGIN_LIMIT {
            assert!(reserve_login(&c, 120)?);
        }
        assert!(!reserve_login(&c, 121)?);
        assert!(reserve_login(&c, 180)?);
        let (raw, s) = create_session(&c, "generation", 180)?;
        assert!(session(&c, &raw, "generation", 181)?.is_some());
        assert!(session(&c, &raw, "change", 181)?.is_none());
        assert!(session(&c, &raw, "generation", s.expires)?.is_none());
        assert!(csrf_valid(&s, &s.csrf));
        assert!(!csrf_valid(&s, &random_secret()));
        assert_eq!(
            c.query_row("SELECT digest FROM operator_sessions", [], |r| r
                .get::<_, String>(0))?,
            digest(&raw)
        );
        revoke(&c, &raw)?;
        assert!(session(&c, &raw, "generation", 181)?.is_none());
        Ok(())
    }
    #[test]
    fn disable_and_audit_are_atomic_and_reason_required() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE local_accounts(id TEXT PRIMARY KEY);")?;
        c.execute_batch(AUTH_SCHEMA)?;
        c.execute_batch(RELAY_SCHEMA)?;
        let account = crate::account_auth::AccountId::new();
        c.execute("INSERT INTO local_accounts(id) VALUES(?1)", [account.db()])?;
        assert!(!account_disabled(&c, account)?);
        assert!(set_account_disabled(&c, account, true, 120, "").is_err());
        assert!(!account_disabled(&c, account)?);
        set_account_disabled(&c, account, true, 120, "test suspend account")?;
        assert!(account_disabled(&c, account)?);
        assert_eq!(
            c.query_row("SELECT count(*) FROM operator_audit", [], |r| r
                .get::<_, i64>(0))?,
            1
        );
        set_account_disabled(&c, account, false, 121, "test restore account")?;
        assert!(!account_disabled(&c, account)?);
        assert_eq!(
            c.query_row("SELECT count(*) FROM operator_audit", [], |r| r
                .get::<_, i64>(0))?,
            2
        );
        Ok(())
    }
}
