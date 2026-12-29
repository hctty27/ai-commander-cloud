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
    fn transfer_row_valid(&self, i: &Inner, row: &Stored) -> bool {
        row.grant.until > Utc::now()
            && row.grant.scope.to_string() == SCOPE
            && i.clients
                .get(&row.grant.client_id)
                .is_some_and(|c| c.redirects.contains(&row.grant.redirect_uri.to_string()))
    }
    pub(crate) fn capture_transfer_grant(
        &self,
        account: AccountId,
        client: &str,
        token: &str,
    ) -> Result<Option<TransferGrant>> {
        if !self.tenant_mode {
            return Ok(None);
        }
        let i = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization unavailable"))?;
        ensure!(i.tokens.healthy, "authorization unavailable");
        let Some(row) = i.tokens.access.get(&digest(token)) else {
            return Ok(None);
        };
        if row.grant.client_id != client || !self.transfer_row_valid(&i, row) {
            return Ok(None);
        }
        let owner = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?
            .resolve_oauth_subject(&row.grant.owner_id)?;
        Ok((owner == Some(account)).then(|| TransferGrant {
            account,
            client_id: client.to_owned(),
            family: row.family,
        }))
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
        let Some(row) = i
            .tokens
            .access
            .values()
            .chain(i.tokens.refresh.values())
            .find(|r| {
                r.family == grant.family
                    && r.grant.client_id == grant.client_id
                    && self.transfer_row_valid(&i, r)
            })
        else {
            return Ok(None);
        };
        let owner = i
            .tokens
            .db
            .as_ref()
            .context("authorization storage unavailable")?
            .lock()
            .map_err(|_| anyhow::anyhow!("authorization storage unavailable"))?
            .resolve_oauth_subject(&row.grant.owner_id)?;
        if owner != Some(grant.account) {
            return Ok(None);
        }
        // Call under issuer -> relay ordering; no issuer reentry.
        Ok(Some(f()))
    }
}
