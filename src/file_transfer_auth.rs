//! Exact live OAuth-family authority for the independent file-transfer channel.
//! This is not browser login or a client-ID-wide substitute.
use super::*;
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct TransferGrant {
    pub account: AccountId,
    pub client_id: String,
    pub family: Uuid,
}
impl AuthorizationServer {
    fn transfer_row_valid(&self, db: &AuthDb, i: &Inner, row: &Stored) -> Result<bool> {
        Ok(row.grant.until > Utc::now()
            && row.grant.scope.to_string() == SCOPE
            && self
                .client_with_db(db, i, &row.grant.client_id)?
                .is_some_and(|c| c.redirects.contains(&row.grant.redirect_uri.to_string())))
    }
    pub(crate) fn capture_transfer_grant(
        &self,
        account: AccountId,
        client: &str,
        token: &str,
    ) -> Result<Option<TransferGrant>> {
        self.capture_transfer_grant_hash(account, client, &digest(token))
    }
    // Internal cluster forwarding revalidates the digest of the actual
    // authenticated bearer. Unlike family-only checks this cannot borrow a
    // different access token from the same OAuth family.
    pub(crate) fn capture_transfer_grant_hash(
        &self,
        account: AccountId,
        client: &str,
        token_digest: &[u8; 32],
    ) -> Result<Option<TransferGrant>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(i.tokens.healthy, "authorization unavailable");
        let db = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?;
        let Some(row) = db
            .tenant_token(token_digest, Utc::now().timestamp())?
            .filter(|r| {
                r.token.kind == 0
                    && r.account_id == account
                    && r.token.client_id.as_deref() == Some(client)
            })
        else {
            return Ok(None);
        };
        let stored = i.tokens.stored_sql(&row)?;
        if !self.transfer_row_valid(&db, &i, &stored)? {
            return Ok(None);
        }
        Ok(Some(TransferGrant {
            account,
            client_id: client.to_owned(),
            family: stored.family,
        }))
    }
    /// Single-node delegated authority check. The same issuer/database
    /// lock serializes exact OAuth family revocation and member mutations,
    /// then the callback may inspect relay state in issuer->relay order.
    pub(crate) fn with_shared_runtime_grant<R>(
        &self,
        grant: &TransferGrant,
        f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_shared_runtime_authority(grant, None, f)
    }

    /// Raw delegated HTTP requires the exact live access-token row, not merely
    /// a surviving refresh grant. The PG family rows are locked in the same
    /// transaction as member, device receipt and route checks.
    pub(crate) fn with_shared_runtime_bearer<R>(
        &self,
        grant: &TransferGrant,
        hash: &[u8; 32],
        f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_shared_runtime_authority(grant, Some(hash), f)
    }

    fn with_shared_runtime_authority<R>(
        &self,
        grant: &TransferGrant,
        bearer_hash: Option<&[u8; 32]>,
        f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<R>,
    ) -> Result<Option<R>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(i.tokens.healthy, "authorization unavailable");
        let db = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?;
        let transaction = db.cluster_authority_transaction()?;
        let rows = db.tenant_family_live_fenced(
            grant.account,
            &grant.client_id,
            grant.family,
            Utc::now().timestamp(),
        )?;
        let mut authorized = false;
        for row in &rows {
            if bearer_hash.is_some_and(|hash| row.token.kind != 0 || &row.token.hash != hash) {
                continue;
            }
            if self.transfer_row_valid(&db, &i, &i.tokens.stored_sql(row)?)? {
                authorized = true;
                break;
            }
        }
        if !authorized {
            return Ok(None);
        }
        let result = db.with_shared_spaces(f)?;
        if let Some(tx) = transaction {
            tx.commit()?;
        }
        Ok(Some(result))
    }

    /// Only the exact authenticated native socket/relay call site may use
    /// this; no browser or MCP principal can approve device-local consent.
    pub(crate) fn with_shared_device_runtime<R>(
        &self,
        f: impl FnOnce(&crate::shared_spaces::SharedSpaces<'_>) -> Result<R>,
    ) -> Result<R> {
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(
            self.tenant_mode && i.tokens.healthy,
            "authorization unavailable"
        );
        let db = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?;
        db.with_shared_spaces(f)
    }

    // A retained result may be transported only for its original still-live
    // OAuth family; a digest never grants an MCP caller access.
    pub(crate) fn current_result_grant(
        &self,
        account: AccountId,
        origin: &crate::calls::CallOrigin,
    ) -> Result<Option<TransferGrant>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(i.tokens.healthy, "authorization unavailable");
        let db = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        for row in db.tenant_family_by_id(account, origin.family, Utc::now().timestamp())? {
            let stored = i.tokens.stored_sql(&row)?;
            if digest(&stored.grant.client_id) == origin.client_id_digest
                && self.transfer_row_valid(&db, &i, &stored)?
            {
                return Ok(Some(TransferGrant {
                    account,
                    client_id: stored.grant.client_id.clone(),
                    family: origin.family,
                }));
            }
        }
        Ok(None)
    }

    pub(crate) fn with_transfer_grant<R>(
        &self,
        grant: &TransferGrant,
        f: impl FnOnce() -> R,
    ) -> Result<Option<R>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(i.tokens.healthy, "authorization unavailable");
        let db = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?;
        let rows = db.tenant_family_live(
            grant.account,
            &grant.client_id,
            grant.family,
            Utc::now().timestamp(),
        )?;
        let mut authorized = false;
        for row in &rows {
            let stored = i.tokens.stored_sql(row)?;
            if self.transfer_row_valid(&db, &i, &stored)? {
                authorized = true;
                break;
            }
        }
        if !authorized {
            return Ok(None);
        }
        drop(db);
        // Call under issuer -> relay ordering; no issuer reentry.
        Ok(Some(f()))
    }
}
