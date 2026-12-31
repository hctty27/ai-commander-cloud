//! Tenant OAuth tokens remain durable authority in indexed SQL. Legacy
//! fixture TokenStore maps are separate. No query accepts caller-selected
//! account/subject as authority; scoped rows are resolved before mutation.
use super::*;
use crate::storage::{Row, Transaction, TransactionBehavior};
use base64::{Engine as _, engine::general_purpose::STANDARD};
pub(crate) fn sql_family_selector(family: Uuid) -> String {
    STANDARD.encode(crate::wire::digest(&format!(
        "aic-account-family-v1:{family}"
    )))
}

const PAGE: usize = 256;
fn decode(row: &Row<'_>) -> Result<TenantSavedToken> {
    let kind: u8 = row.get(0)?;
    let raw: Vec<u8> = row.get(1)?;
    let family: String = row.get(2)?;
    let expires: i64 = row.get(3)?;
    let client: String = row.get(4)?;
    let redirect: String = row.get(5)?;
    let account: String = row.get(6)?;
    let subject: String = row.get(7)?;
    let id: Uuid = family.parse().context("invalid OAuth family ID")?;
    ensure!(
        kind <= 2
            && id.to_string() == family
            && crate::device_binding::valid_client_id(&client)
            && !redirect.is_empty(),
        "invalid durable tenant OAuth token"
    );
    let account_id = AccountId::from_db(&account)?;
    let hash = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid OAuth digest"))?;
    Ok(TenantSavedToken {
        token: SavedToken {
            kind,
            hash,
            family: id,
            expires,
            client_id: Some(client),
            redirect: Some(redirect),
        },
        account_id,
        oauth_subject: subject,
    })
}
fn insert(tx: &Transaction<'_>, row: &TenantSavedToken) -> Result<()> {
    let t = &row.token;
    ensure!(tx.execute("INSERT INTO auth_tokens(kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject,family_selector) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![t.kind,t.hash.as_slice(),t.family.to_string(),t.expires,t.client_id,t.redirect,row.account_id.db(),row.oauth_subject,(t.kind==1).then(||sql_family_selector(t.family))])?==1,
        "OAuth row not inserted");
    Ok(())
}
fn same_family(a: &TenantSavedToken, b: &TenantSavedToken) -> bool {
    a.account_id == b.account_id
        && a.oauth_subject == b.oauth_subject
        && a.token.family == b.token.family
        && a.token.client_id == b.token.client_id
        && a.token.redirect == b.token.redirect
}
fn validate_pair(access: &TenantSavedToken, refresh: &TenantSavedToken, now: i64) -> Result<()> {
    ensure!(
        same_family(access, refresh)
            && access.token.kind == 0
            && refresh.token.kind == 1
            && access.token.hash != refresh.token.hash
            && access.token.expires > now
            && refresh.token.expires >= access.token.expires,
        "invalid new OAuth pair"
    );
    Ok(())
}
fn prune(tx: &Transaction<'_>, now: i64) -> Result<()> {
    // A bounded batch amortizes expired rows (including spent only after the
    // family's original/explicitly extended expiry), no full table rewrite.
    tx.execute("DELETE FROM auth_tokens WHERE hash IN (SELECT hash FROM auth_tokens WHERE expires<=?1 ORDER BY expires,hash LIMIT ?2)",params![now,PAGE])?;
    tx.execute(
        "DELETE FROM oauth_client_aliases WHERE (account_id,client_id,family_selector) IN
      (SELECT a.account_id,a.client_id,a.family_selector FROM oauth_client_aliases a WHERE a.expires<=?1
       AND NOT EXISTS(SELECT 1 FROM auth_tokens t WHERE t.account_id=a.account_id AND t.client_id=a.client_id
           AND t.family_selector=a.family_selector AND t.kind=1 AND t.expires>?1)
       ORDER BY a.expires LIMIT ?2)",
        params![now, PAGE],
    )?;
    Ok(())
}
fn delete_live_family(tx: &Transaction<'_>, r: &TenantSavedToken) -> Result<usize> {
    tx.execute("DELETE FROM auth_tokens WHERE account_id=?1 AND oauth_subject=?2 AND family=?3 AND client_id=?4 AND redirect_uri=?5 AND kind IN (0,1)",
       params![r.account_id.db(),r.oauth_subject,r.token.family.to_string(),r.token.client_id,r.token.redirect])
}
impl AuthDb {
    pub(crate) fn initialize_token_sql(&mut self) -> Result<()> {
        self.checked_tenant()?;
        let columns = self.conn.columns("auth_tokens")?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !columns.iter().any(|c| c == "family_selector") {
            tx.execute_schema(
                "ALTER TABLE auth_tokens ADD COLUMN family_selector TEXT",
                "ALTER TABLE auth_tokens ADD COLUMN family_selector TEXT",
            )?;
        }
        // Derived lookup index, not new authority. Rebuild after old server
        // writes or offline migration; never expose a raw family UUID.
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page: Vec<(Vec<u8>, String, Option<String>)> = if let Some(hash) = after.as_ref() {
                tx.prepare("SELECT hash,family,family_selector FROM auth_tokens WHERE kind=1 AND hash>?1 ORDER BY hash LIMIT ?2")?.query_map(params![hash.as_slice(),PAGE],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?.collect::<Result<_>>()?
            } else {
                tx.prepare("SELECT hash,family,family_selector FROM auth_tokens WHERE kind=1 ORDER BY hash LIMIT ?1")?.query_map([PAGE],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?.collect::<Result<_>>()?
            };
            if page.is_empty() {
                break;
            }
            after = page.last().map(|r| r.0.clone());
            for (hash, family, selector) in page {
                let expected = sql_family_selector(family.parse()?);
                if let Some(selector) = selector {
                    ensure!(selector == expected, "invalid stored family selector");
                } else {
                    ensure!(tx.execute("UPDATE auth_tokens SET family_selector=?2 WHERE hash=?1 AND kind=1 AND family_selector IS NULL",params![hash.as_slice(),expected])?==1,"OAuth family selector changed");
                }
            }
        }
        // Exact historical legacy binding previously normalized by load+save.
        // No new grant, account, subject, hash, expiry or callback is invented.
        tx.execute("UPDATE auth_tokens SET client_id=(SELECT static_client FROM tenant_auth_migration WHERE id=1),redirect_uri=(SELECT static_redirect FROM tenant_auth_migration WHERE id=1)
            WHERE client_id IS NULL AND redirect_uri IS NULL AND account_id=(SELECT legacy_account FROM tenant_auth_migration WHERE id=1)
              AND oauth_subject=(SELECT legacy_oauth_subject FROM tenant_auth_migration WHERE id=1)",[])?;
        let invalid: bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens t LEFT JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id
            WHERE s.subject IS NULL OR t.client_id IS NULL OR t.redirect_uri IS NULL OR t.kind NOT IN(0,1,2))",[],|r|r.get(0))?;
        ensure!(!invalid, "invalid durable tenant OAuth token");
        let mixed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens GROUP BY family HAVING MIN(account_id)<>MAX(account_id)
            OR MIN(oauth_subject)<>MAX(oauth_subject) OR MIN(client_id)<>MAX(client_id) OR MIN(redirect_uri)<>MAX(redirect_uri))",[],|r|r.get(0))?;
        ensure!(!mixed, "OAuth family owner/client/subject changed");
        tx.execute_schema(
            "CREATE INDEX IF NOT EXISTS auth_tokens_owner_client_kind_expiry ON auth_tokens(account_id,client_id,kind,expires); CREATE INDEX IF NOT EXISTS auth_tokens_family ON auth_tokens(family); CREATE INDEX IF NOT EXISTS auth_tokens_expiry ON auth_tokens(expires,hash);
             CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_one_refresh ON auth_tokens(family) WHERE kind=1; CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_one_access ON auth_tokens(family) WHERE kind=0; CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_family_selector ON auth_tokens(account_id,client_id,family_selector) WHERE kind=1",
            "CREATE INDEX IF NOT EXISTS auth_tokens_owner_client_kind_expiry ON auth_tokens(account_id,client_id,kind,expires); CREATE INDEX IF NOT EXISTS auth_tokens_family ON auth_tokens(family); CREATE INDEX IF NOT EXISTS auth_tokens_expiry ON auth_tokens(expires,hash);
             CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_one_refresh ON auth_tokens(family) WHERE kind=1; CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_one_access ON auth_tokens(family) WHERE kind=0; CREATE UNIQUE INDEX IF NOT EXISTS auth_tokens_family_selector ON auth_tokens(account_id,client_id,family_selector) WHERE kind=1",
        )?;
        let ddl = include_str!("storage/sql/oauth_client_aliases.sql");
        tx.execute_schema(ddl, ddl)?;
        tx.commit()?;
        Ok(())
    }
    // Only metadata whose exact account/client/family is still active is shown.
    pub(crate) fn tenant_family_aliases(
        &self,
        account: AccountId,
        client: &str,
        first: &str,
        last: &str,
    ) -> Result<std::collections::HashMap<String, String>> {
        self.checked_tenant()?;
        self.conn
            .prepare(
                "SELECT family_selector,alias FROM oauth_client_aliases
         WHERE account_id=?1 AND client_id=?2 AND family_selector>=?3 AND family_selector<=?4",
            )?
            .query_map(params![account.db(), client, first, last], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect()
    }

    pub(crate) fn set_tenant_family_alias(
        &mut self,
        account: AccountId,
        client: &str,
        selector: &str,
        expected: i64,
        now: i64,
        alias: Option<&str>,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM auth_tokens t JOIN tenant_oauth_subjects s
           ON s.subject=t.oauth_subject AND s.account_id=t.account_id
           WHERE t.account_id=?1 AND t.client_id=?2 AND t.family_selector=?3
           AND t.kind=1 AND t.expires=?4 AND t.expires>?5)",
            params![account.db(), client, selector, expected, now],
            |r| r.get(0),
        )?;
        if !active {
            return Ok(false);
        }
        if let Some(alias) = alias {
            tx.execute("INSERT INTO oauth_client_aliases(account_id,client_id,family_selector,alias,expires)
                VALUES(?1,?2,?3,?4,?5) ON CONFLICT(account_id,client_id,family_selector)
                DO UPDATE SET alias=excluded.alias,expires=excluded.expires",params![account.db(),client,selector,alias,expected])?;
        } else {
            tx.execute("DELETE FROM oauth_client_aliases WHERE account_id=?1 AND client_id=?2 AND family_selector=?3",
                params![account.db(),client,selector])?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn tenant_token_page(
        &self,
        before: Option<[u8; 32]>,
    ) -> Result<Vec<TenantSavedToken>> {
        self.checked_tenant()?;
        let sql = "SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id";
        if let Some(hash) = before {
            self.conn
                .prepare(&format!("{sql} WHERE t.hash>?1 ORDER BY t.hash LIMIT ?2"))?
                .query_map(params![hash.as_slice(), PAGE], decode)?
                .collect()
        } else {
            self.conn
                .prepare(&format!("{sql} ORDER BY t.hash LIMIT ?1"))?
                .query_map([PAGE], decode)?
                .collect()
        }
    }
    pub(crate) fn tenant_token(
        &self,
        hash: &[u8; 32],
        now: i64,
    ) -> Result<Option<TenantSavedToken>> {
        self.checked_tenant()?;
        self.conn.query_row("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.hash=?1 AND t.expires>?2",params![hash.as_slice(),now],decode).optional()
    }
    pub(crate) fn tenant_family_by_id(
        &self,
        account: AccountId,
        family: Uuid,
        now: i64,
    ) -> Result<Vec<TenantSavedToken>> {
        self.checked_tenant()?;
        self.conn.prepare("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.family=?2 AND t.kind IN(0,1) AND t.expires>?3 ORDER BY t.kind")?
            .query_map(params![account.db(),family.to_string(),now],decode)?.collect()
    }
    pub(crate) fn tenant_family_live(
        &self,
        account: AccountId,
        client: &str,
        family: Uuid,
        now: i64,
    ) -> Result<Vec<TenantSavedToken>> {
        self.checked_tenant()?;
        self.conn.prepare("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.client_id=?2 AND t.family=?3 AND t.kind IN(0,1) AND t.expires>?4 ORDER BY t.kind")?
            .query_map(params![account.db(),client,family.to_string(),now],decode)?.collect()
    }
    /// Used exclusively inside a cluster authorization transaction.
    pub(crate) fn tenant_family_live_fenced(
        &self,
        account: AccountId,
        client: &str,
        family: Uuid,
        now: i64,
    ) -> Result<Vec<TenantSavedToken>> {
        if !self.conn.is_shared_cluster() {
            return self.tenant_family_live(account, client, family, now);
        }
        self.checked_tenant()?;
        self.conn.prepare("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.client_id=?2 AND t.family=?3 AND t.kind IN(0,1) AND t.expires>?4 ORDER BY t.kind,t.hash FOR SHARE OF t,s")?
            .query_map(params![account.db(),client,family.to_string(),now],decode)?.collect()
    }

    pub(crate) fn tenant_live_bindings(
        &self,
        account: AccountId,
        now: i64,
    ) -> Result<Vec<(String, String)>> {
        self.checked_tenant()?;
        self.conn.prepare("SELECT DISTINCT client_id,redirect_uri FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2")?
            .query_map(params![account.db(),now],|r|Ok((r.get(0)?,r.get(1)?)))?.collect()
    }
    pub(crate) fn tenant_refresh_rows(
        &self,
        account: AccountId,
        now: i64,
    ) -> Result<Vec<TenantSavedToken>> {
        self.checked_tenant()?;
        self.conn.prepare("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.kind=1 AND t.expires>?2 ORDER BY t.expires,t.family")?
            .query_map(params![account.db(),now],decode)?.collect()
    }
    pub(crate) fn tenant_client_redirects(
        &self,
        account: AccountId,
        client: &str,
        now: i64,
    ) -> Result<Vec<String>> {
        self.checked_tenant()?;
        self.conn.prepare("SELECT DISTINCT redirect_uri FROM auth_tokens WHERE account_id=?1 AND client_id=?2 AND kind IN(0,1) AND expires>?3 ORDER BY redirect_uri")?.query_map(params![account.db(),client,now],|r|r.get(0))?.collect()
    }
    pub(crate) fn tenant_client_page(
        &self,
        account: AccountId,
        now: i64,
        after: Option<&str>,
        before: Option<&str>,
    ) -> Result<(Vec<String>, Option<String>, Option<String>)> {
        self.checked_tenant()?;
        let mut rows:Vec<String>=match (after,before){
            (Some(v),None)=>self.conn.prepare("SELECT DISTINCT client_id FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2 AND client_id>?3 ORDER BY client_id LIMIT 20")?.query_map(params![account.db(),now,v],|r|r.get(0))?.collect::<Result<_>>()?,
            (None,Some(v))=>self.conn.prepare("SELECT DISTINCT client_id FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2 AND client_id<?3 ORDER BY client_id DESC LIMIT 20")?.query_map(params![account.db(),now,v],|r|r.get(0))?.collect::<Result<_>>()?,
            (None,None)=>self.conn.prepare("SELECT DISTINCT client_id FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2 ORDER BY client_id LIMIT 20")?.query_map(params![account.db(),now],|r|r.get(0))?.collect::<Result<_>>()?,
            _=>anyhow::bail!("invalid client page")
        };
        if before.is_some() {
            rows.reverse();
        }
        let previous = if let Some(first) = rows.first() {
            self.conn.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2 AND client_id<?3)",params![account.db(),now,first],|r|r.get::<_,bool>(0))?.then(||first.clone())
        } else {
            after.map(str::to_owned)
        };
        let next = if let Some(last) = rows.last() {
            self.conn.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE account_id=?1 AND kind IN(0,1) AND expires>?2 AND client_id>?3)",params![account.db(),now,last],|r|r.get::<_,bool>(0))?.then(||last.clone())
        } else {
            before.map(str::to_owned)
        };
        Ok((rows, previous, next))
    }
    pub(crate) fn tenant_family_page(
        &self,
        account: AccountId,
        client: &str,
        now: i64,
        after: Option<&str>,
        before: Option<&str>,
    ) -> Result<(
        Vec<TenantSavedToken>,
        usize,
        Option<i64>,
        Option<String>,
        Option<String>,
    )> {
        self.checked_tenant()?;
        let base = "SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.client_id=?2 AND t.kind=1 AND t.expires>?3";
        let mut rows: Vec<TenantSavedToken> = match (after, before) {
            (Some(v), None) => self
                .conn
                .prepare(&format!(
                    "{base} AND t.family_selector>?4 ORDER BY t.family_selector LIMIT 32"
                ))?
                .query_map(params![account.db(), client, now, v], decode)?
                .collect::<Result<_>>()?,
            (None, Some(v)) => self
                .conn
                .prepare(&format!(
                    "{base} AND t.family_selector<?4 ORDER BY t.family_selector DESC LIMIT 32"
                ))?
                .query_map(params![account.db(), client, now, v], decode)?
                .collect::<Result<_>>()?,
            (None, None) => self
                .conn
                .prepare(&format!("{base} ORDER BY t.family_selector LIMIT 32"))?
                .query_map(params![account.db(), client, now], decode)?
                .collect::<Result<_>>()?,
            _ => anyhow::bail!("invalid family page"),
        };
        if before.is_some() {
            rows.reverse();
        }
        let (count,expiry)=self.conn.query_row("SELECT count(*),max(expires) FROM auth_tokens WHERE account_id=?1 AND client_id=?2 AND kind=1 AND expires>?3",params![account.db(),client,now],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let previous = if let Some(first) = rows.first() {
            let selector = sql_family_selector(first.token.family);
            self.conn.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE account_id=?1 AND client_id=?2 AND kind=1 AND expires>?3 AND family_selector<?4)",params![account.db(),client,now,selector],|r|r.get::<_,bool>(0))?.then_some(selector)
        } else {
            after.map(str::to_owned)
        };
        let next = if let Some(last) = rows.last() {
            let selector = sql_family_selector(last.token.family);
            self.conn.query_row("SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE account_id=?1 AND client_id=?2 AND kind=1 AND expires>?3 AND family_selector>?4)",params![account.db(),client,now,selector],|r|r.get::<_,bool>(0))?.then_some(selector)
        } else {
            before.map(str::to_owned)
        };
        if count == 0 {
            return Ok((rows, count, expiry, None, None));
        }
        Ok((rows, count, expiry, previous, next))
    }
    pub(crate) fn tenant_refresh_by_selector(
        &self,
        account: AccountId,
        client: &str,
        selector: &str,
        now: i64,
    ) -> Result<Option<TenantSavedToken>> {
        self.checked_tenant()?;
        self.conn.query_row("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.client_id=?2 AND t.kind=1 AND t.family_selector=?3 AND t.expires>?4",params![account.db(),client,selector,now],decode).optional()
    }
    #[cfg(test)]
    pub(crate) fn issue_pair_sql(
        &mut self,
        access: &TenantSavedToken,
        refresh: &TenantSavedToken,
        now: i64,
        test_max: Option<usize>,
    ) -> Result<bool> {
        self.issue_pair_sql_with_alias(access, refresh, now, test_max, None)
    }
    pub(crate) fn issue_pair_sql_with_alias(
        &mut self,
        access: &TenantSavedToken,
        refresh: &TenantSavedToken,
        now: i64,
        test_max: Option<usize>,
        alias: Option<&str>,
    ) -> Result<bool> {
        self.checked_tenant()?;
        validate_pair(access, refresh, now)?;
        let _disk = self
            ._lock
            .as_ref()
            .map(|file| crate::resources::reserve_disk(file, 64 * 1024))
            .transpose()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune(&tx, now)?;
        if let Some(max) = test_max {
            let count: usize = tx.query_row(
                "SELECT count(*) FROM auth_tokens WHERE expires>?1",
                [now],
                |r| r.get(0),
            )?;
            if count.saturating_add(2) > max {
                tx.commit()?;
                return Ok(false);
            }
        }
        ensure!(
            !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM auth_tokens WHERE family=?1)",
                [access.token.family.to_string()],
                |r| r.get::<_, bool>(0)
            )?,
            "OAuth family already exists"
        );
        insert(&tx, access)?;
        insert(&tx, refresh)?;
        if let Some(alias) = alias {
            tx.execute("INSERT INTO oauth_client_aliases(account_id,client_id,family_selector,alias,expires)
                VALUES(?1,?2,?3,?4,?5)",params![refresh.account_id.db(),refresh.token.client_id,
                sql_family_selector(refresh.token.family),alias,refresh.token.expires])?;
        }
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn rotate_pair_sql(
        &mut self,
        old: &TenantSavedToken,
        access: &TenantSavedToken,
        refresh: &TenantSavedToken,
        now: i64,
        test_max: Option<usize>,
    ) -> Result<bool> {
        self.checked_tenant()?;
        validate_pair(access, refresh, now)?;
        let _disk = self
            ._lock
            .as_ref()
            .map(|file| crate::resources::reserve_disk(file, 64 * 1024))
            .transpose()?;
        ensure!(
            same_family(old, refresh)
                && old.token.kind == 1
                && old.token.expires > now
                && old.token.expires == refresh.token.expires,
            "OAuth rotation identity changed"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current=tx.query_row("SELECT kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject FROM auth_tokens WHERE hash=?1 AND kind=1 AND expires>?2",params![old.token.hash.as_slice(),now],decode).optional()?;
        if !current
            .as_ref()
            .is_some_and(|r| same_family(r, old) && r.token.expires == old.token.expires)
        {
            return Ok(false);
        }
        prune(&tx, now)?;
        delete_live_family(&tx, old)?;
        // Actual storage is the production admission boundary. The injected
        // test bound exercises transaction rollback without exhausting disk.
        if let Some(max) = test_max {
            let count: usize = tx.query_row(
                "SELECT count(*) FROM auth_tokens WHERE expires>?1",
                [now],
                |r| r.get(0),
            )?;
            if count.saturating_add(3) > max {
                return Ok(false);
            }
        }
        let spent = TenantSavedToken {
            token: SavedToken {
                kind: 2,
                hash: old.token.hash,
                family: old.token.family,
                expires: old.token.expires,
                client_id: old.token.client_id.clone(),
                redirect: old.token.redirect.clone(),
            },
            account_id: old.account_id,
            oauth_subject: old.oauth_subject.clone(),
        };
        insert(&tx, &spent)?;
        insert(&tx, access)?;
        insert(&tx, refresh)?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn revoke_token_sql(
        &mut self,
        hash: &[u8; 32],
        client: &str,
        now: i64,
        spent_only: bool,
    ) -> Result<bool> {
        self.checked_tenant()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row=tx.query_row("SELECT kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject FROM auth_tokens WHERE hash=?1 AND client_id=?2 AND expires>?3",params![hash.as_slice(),client,now],decode).optional()?;
        let Some(row) = row.filter(|r| !spent_only || r.token.kind == 2) else {
            return Ok(false);
        };
        delete_live_family(&tx, &row)?;
        tx.execute("DELETE FROM oauth_client_aliases WHERE account_id=?1 AND client_id=?2 AND family_selector=?3",params![row.account_id.db(),row.token.client_id,sql_family_selector(row.token.family)])?;
        prune(&tx, now)?;
        tx.commit()?;
        Ok(true)
    }
    pub(crate) fn extend_family_sql(
        &mut self,
        hash: &[u8; 32],
        expected: i64,
        expires: i64,
        now: i64,
    ) -> Result<bool> {
        self.checked_tenant()?;
        ensure!(
            expires > expected && expected > now && expires <= now + 90 * 86400,
            "invalid OAuth extension"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row=tx.query_row("SELECT kind,hash,family,expires,client_id,redirect_uri,account_id,oauth_subject FROM auth_tokens WHERE hash=?1 AND kind=1 AND expires=?2 AND expires>?3",params![hash.as_slice(),expected,now],decode).optional()?;
        let Some(row) = row else { return Ok(false) };
        ensure!(
            tx.execute(
                "UPDATE auth_tokens SET expires=?3 WHERE hash=?1 AND kind=1 AND expires=?2",
                params![hash.as_slice(), expected, expires]
            )? == 1,
            "OAuth refresh changed"
        );
        tx.execute("UPDATE auth_tokens SET expires=?6 WHERE account_id=?1 AND oauth_subject=?2 AND family=?3 AND client_id=?4 AND redirect_uri=?5 AND kind=2",params![row.account_id.db(),row.oauth_subject,row.token.family.to_string(),row.token.client_id,row.token.redirect,expires])?;
        tx.execute("UPDATE oauth_client_aliases SET expires=?4 WHERE account_id=?1 AND client_id=?2 AND family_selector=?3",params![row.account_id.db(),row.token.client_id,sql_family_selector(row.token.family),expires])?;
        tx.commit()?;
        Ok(true)
    }
    // The browser selects exactly one active grant family. Recheck its full
    // scope and expected expiry inside the same serializable SQL transaction
    // used for refresh rotation. Spent replay markers remain durable.
    pub(crate) fn revoke_account_client_family_sql(
        &mut self,
        selected: &TenantSavedToken,
        selector: &str,
        expected: i64,
        now: i64,
    ) -> Result<bool> {
        self.checked_tenant()?;
        if selected.token.kind != 1
            || selected.token.expires != expected
            || expected <= now
            || sql_family_selector(selected.token.family) != selector
        {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row=tx.query_row("SELECT t.kind,t.hash,t.family,t.expires,t.client_id,t.redirect_uri,t.account_id,t.oauth_subject FROM auth_tokens t JOIN tenant_oauth_subjects s ON s.subject=t.oauth_subject AND s.account_id=t.account_id WHERE t.account_id=?1 AND t.client_id=?2 AND t.kind=1 AND t.family_selector=?3 AND t.expires=?4 AND t.expires>?5",params![selected.account_id.db(),selected.token.client_id,selector,expected,now],decode).optional()?;
        let Some(row) = row.filter(|r| same_family(r, selected)) else {
            return Ok(false);
        };
        ensure!(
            delete_live_family(&tx, &row)? > 0,
            "OAuth authorization changed"
        );
        tx.execute("DELETE FROM oauth_client_aliases WHERE account_id=?1 AND client_id=?2 AND family_selector=?3",params![row.account_id.db(),row.token.client_id,selector])?;
        // Do not remove other families' aliases, unspent authorization codes
        // or pending consent: the selected family alone has been revoked.
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn revoke_account_client_sql(
        &mut self,
        account: AccountId,
        client: &str,
    ) -> Result<usize> {
        self.checked_tenant()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = tx.execute(
            "DELETE FROM auth_tokens WHERE account_id=?1 AND client_id=?2 AND kind IN(0,1)",
            params![account.db(), client],
        )?;
        tx.execute(
            "DELETE FROM oauth_client_aliases WHERE account_id=?1 AND client_id=?2",
            params![account.db(), client],
        )?;
        tx.commit()?;
        Ok(result)
    }
    pub(crate) fn revoke_registered_client_sql(&mut self, client: &str) -> Result<usize> {
        self.checked_tenant()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = tx.execute(
            "DELETE FROM auth_tokens WHERE client_id=?1 AND kind IN(0,1)",
            [client],
        )?;
        tx.execute(
            "DELETE FROM oauth_client_aliases WHERE client_id=?1",
            [client],
        )?;
        tx.commit()?;
        Ok(result)
    }
}

#[cfg(test)]
pub(crate) fn exercise_sql_tokens(
    db: &mut AuthDb,
    account: AccountId,
    subject: &str,
) -> Result<()> {
    let now = 1000;
    db.initialize_token_sql()?;
    let mk = |kind: u8, family: Uuid, client: &str, expiry: i64| TenantSavedToken {
        account_id: account,
        oauth_subject: subject.to_owned(),
        token: SavedToken {
            kind,
            hash: crate::wire::digest(&crate::wire::secret()),
            family,
            expires: expiry,
            client_id: Some(client.into()),
            redirect: Some("http://127.0.0.1:7777/callback".into()),
        },
    };
    let family = Uuid::new_v4();
    let other = Uuid::new_v4();
    let access = mk(0, family, "fixture-client", now + 300);
    let refresh = mk(1, family, "fixture-client", now + 1000);
    let independent_access = mk(0, other, "other-client", now + 300);
    let independent_refresh = mk(1, other, "other-client", now + 1000);
    assert!(db.issue_pair_sql_with_alias(
        &access,
        &refresh,
        now,
        Some(20),
        Some("Work account")
    )?);
    let selector = sql_family_selector(family);
    assert_eq!(
        db.tenant_family_aliases(account, "fixture-client", &selector, &selector)?
            .get(&selector)
            .map(String::as_str),
        Some("Work account")
    );
    assert!(
        db.tenant_family_aliases(AccountId::new(), "fixture-client", &selector, &selector)?
            .is_empty()
    );
    assert!(!db.set_tenant_family_alias(
        AccountId::new(),
        "fixture-client",
        &selector,
        now + 1000,
        now,
        Some("foreign")
    )?);
    assert!(!db.set_tenant_family_alias(
        account,
        "other-client",
        &selector,
        now + 1000,
        now,
        Some("foreign")
    )?);
    assert!(!db.set_tenant_family_alias(
        account,
        "fixture-client",
        &selector,
        now + 999,
        now,
        Some("stale")
    )?);
    assert!(db.set_tenant_family_alias(
        account,
        "fixture-client",
        &selector,
        now + 1000,
        now,
        None
    )?);
    assert!(
        db.tenant_family_aliases(account, "fixture-client", &selector, &selector)?
            .is_empty()
    );
    assert!(db.set_tenant_family_alias(
        account,
        "fixture-client",
        &selector,
        now + 1000,
        now,
        Some("Renamed")
    )?);
    assert!(db.issue_pair_sql(&independent_access, &independent_refresh, now, Some(20))?);
    assert!(
        !db.issue_pair_sql(
            &mk(0, Uuid::new_v4(), "fixture-client", now + 300),
            &refresh,
            now,
            Some(20)
        )
        .is_ok()
    );
    assert_eq!(
        db.tenant_family_live(account, "fixture-client", family, now)?
            .len(),
        2
    );
    assert!(
        db.tenant_family_live(AccountId::new(), "fixture-client", family, now)?
            .is_empty()
    );
    assert!(
        db.tenant_family_live(account, "foreign-client", family, now)?
            .is_empty()
    );
    let next_access = mk(0, family, "fixture-client", now + 310);
    let next_refresh = mk(1, family, "fixture-client", now + 1000);
    // Simulated admission pressure rolls back the entire transaction, so
    // the exact old refresh remains live and no new credential escapes.
    assert!(!db.rotate_pair_sql(&refresh, &next_access, &next_refresh, now + 10, Some(3))?);
    assert_eq!(
        db.tenant_token(&refresh.token.hash, now + 10)?
            .unwrap()
            .token
            .kind,
        1
    );
    assert!(
        db.tenant_token(&next_refresh.token.hash, now + 10)?
            .is_none()
    );
    assert!(db.rotate_pair_sql(&refresh, &next_access, &next_refresh, now + 10, Some(20))?);
    assert_eq!(
        db.tenant_family_aliases(account, "fixture-client", &selector, &selector)?
            .get(&selector)
            .map(String::as_str),
        Some("Renamed")
    );
    assert!(db.tenant_token(&access.token.hash, now + 10)?.is_none());
    assert_eq!(
        db.tenant_token(&refresh.token.hash, now + 10)?
            .unwrap()
            .token
            .kind,
        2
    );
    assert!(
        db.tenant_token(&independent_refresh.token.hash, now + 10)?
            .is_some()
    );
    assert!(!db.rotate_pair_sql(&refresh, &next_access, &next_refresh, now + 11, Some(20))?);
    let extended = now + 86400;
    assert!(db.extend_family_sql(&next_refresh.token.hash, now + 1000, extended, now + 10)?);
    assert_eq!(
        db.tenant_family_aliases(account, "fixture-client", &selector, &selector)?
            .get(&selector)
            .map(String::as_str),
        Some("Renamed")
    );
    assert!(!db.extend_family_sql(&next_refresh.token.hash, now + 1000, extended + 1, now + 10)?);
    assert_eq!(
        db.tenant_token(&next_access.token.hash, now + 10)?
            .unwrap()
            .token
            .expires,
        now + 310
    );
    assert_eq!(
        db.tenant_token(&refresh.token.hash, now + 10)?
            .unwrap()
            .token
            .expires,
        extended
    );
    assert!(!db.revoke_token_sql(&refresh.token.hash, "foreign-client", now + 11, true)?);
    assert!(db.revoke_token_sql(&refresh.token.hash, "fixture-client", now + 11, true)?);
    assert!(
        db.tenant_family_aliases(account, "fixture-client", &selector, &selector)?
            .is_empty()
    );
    assert!(!db.set_tenant_family_alias(
        account,
        "fixture-client",
        &selector,
        extended,
        now + 12,
        Some("resurrect")
    )?);
    assert!(
        db.tenant_family_live(account, "fixture-client", family, now + 11)?
            .is_empty()
    );
    assert!(db.tenant_token(&refresh.token.hash, now + 11)?.is_some());
    assert!(
        db.tenant_token(&independent_refresh.token.hash, now + 11)?
            .is_some()
    );
    assert_eq!(
        db.revoke_account_client_sql(AccountId::new(), "other-client")?,
        0
    );
    assert_eq!(db.revoke_account_client_sql(account, "other-client")?, 2);
    assert!(
        db.tenant_token(&independent_refresh.token.hash, now + 11)?
            .is_none()
    );
    db.initialize_token_sql()?; // repeatable migration, spent marker preserved
    assert!(
        db.tenant_token(&refresh.token.hash, extended - 1)?
            .is_some()
    );
    assert!(db.tenant_token(&refresh.token.hash, extended)?.is_none());
    // Three authorizations of one registered client, two identical aliases.
    // Execute this shared fixture on both SQLite and PostgreSQL. The expected
    // expiry and opaque family selector are independent even when labels match.
    let exact_pairs: Vec<_> = (0..3)
        .map(|_| {
            let family = Uuid::new_v4();
            (
                mk(0, family, "exact-client", now + 300),
                mk(1, family, "exact-client", now + 2000),
            )
        })
        .collect();
    for (a, r) in &exact_pairs {
        assert!(db.issue_pair_sql_with_alias(a, r, now, None, Some("Duplicate alias"))?);
    }
    let (a0, r0) = &exact_pairs[0];
    let (a1, r1) = &exact_pairs[1];
    let (a2, r2) = &exact_pairs[2];
    let s0 = sql_family_selector(r0.token.family);
    let s1 = sql_family_selector(r1.token.family);
    assert!(db.set_tenant_family_alias(
        account,
        "exact-client",
        &s0,
        now + 2000,
        now,
        Some("Edited alone")
    )?);
    assert_eq!(
        db.tenant_family_aliases(account, "exact-client", &s1, &s1)?
            .get(&s1)
            .map(String::as_str),
        Some("Duplicate alias")
    );
    assert!(db.extend_family_sql(&r1.token.hash, now + 2000, now + 86400, now)?);
    assert!(!db.revoke_account_client_family_sql(r1, &s1, now + 2000, now)?);
    assert!(!db.revoke_account_client_family_sql(r0, &s1, now + 2000, now)?);
    let mut foreign = mk(1, r0.token.family, "exact-client", now + 2000);
    foreign.account_id = AccountId::new();
    assert!(!db.revoke_account_client_family_sql(&foreign, &s0, now + 2000, now)?);
    assert!(db.revoke_account_client_family_sql(r0, &s0, now + 2000, now)?);
    assert!(!db.revoke_account_client_family_sql(r0, &s0, now + 2000, now)?);
    assert!(
        db.tenant_token(&a0.token.hash, now)?.is_none()
            && db.tenant_token(&r0.token.hash, now)?.is_none()
    );
    assert!(
        db.tenant_token(&a1.token.hash, now)?.is_some()
            && db.tenant_token(&r1.token.hash, now)?.is_some()
    );
    assert!(
        db.tenant_token(&a2.token.hash, now)?.is_some()
            && db.tenant_token(&r2.token.hash, now)?.is_some()
    );
    assert!(
        db.tenant_family_aliases(account, "exact-client", &s0, &s0)?
            .is_empty()
    );
    assert_eq!(
        db.tenant_family_aliases(account, "exact-client", &s1, &s1)?
            .get(&s1)
            .map(String::as_str),
        Some("Duplicate alias")
    );
    assert_eq!(db.revoke_account_client_sql(account, "exact-client")?, 4); // legacy explicit all-client API

    // No production token count ceiling: over the former 2048 rows,
    // scoped list stays bounded by the actual page and exact selector.
    let mut ids = std::collections::HashSet::new();
    for _ in 0..1030 {
        let f = Uuid::new_v4();
        ids.insert(sql_family_selector(f));
        let a = mk(0, f, "fixture-client", now + 300);
        let b = mk(1, f, "fixture-client", now + 2000);
        assert!(db.issue_pair_sql(&a, &b, now, None)?);
    }
    let mut after = None;
    let mut seen = std::collections::HashSet::new();
    loop {
        let (rows, count, expiry, _, next) =
            db.tenant_family_page(account, "fixture-client", now, after.as_deref(), None)?;
        assert_eq!(count, 1030);
        assert_eq!(expiry, Some(now + 2000));
        assert!(rows.len() <= 32);
        for row in rows {
            assert!(seen.insert(sql_family_selector(row.token.family)));
        }
        if next.is_none() {
            break;
        }
        after = next;
    }
    assert_eq!(seen, ids);
    let selected = ids.iter().next().unwrap();
    assert!(
        db.tenant_refresh_by_selector(account, "fixture-client", selected, now)?
            .is_some()
    );
    assert!(
        db.tenant_refresh_by_selector(AccountId::new(), "fixture-client", selected, now)?
            .is_none()
    );
    assert_eq!(
        db.revoke_account_client_sql(account, "fixture-client")?,
        2060
    );
    for n in 0..25 {
        let client = format!("paged-client-{n:02}");
        let family = Uuid::new_v4();
        assert!(db.issue_pair_sql(
            &mk(0, family, &client, now + 300),
            &mk(1, family, &client, now + 2000),
            now,
            None
        )?);
    }
    let (first, previous, next) = db.tenant_client_page(account, now, None, None)?;
    assert_eq!(first.len(), 20);
    assert!(previous.is_none());
    let (last, previous, next) = db.tenant_client_page(account, now, next.as_deref(), None)?;
    assert_eq!(last.len(), 5);
    assert!(next.is_none());
    assert_eq!(
        db.tenant_client_page(account, now, None, previous.as_deref())?
            .0,
        first
    );
    assert!(
        db.tenant_client_page(AccountId::new(), now, None, None)?
            .0
            .is_empty()
    );
    for client in first.into_iter().chain(last) {
        assert_eq!(db.revoke_account_client_sql(account, &client)?, 2);
    }
    // Persistent public registration is not a lifetime client-count cap;
    // the short-window abuse guard and retry boundary are independent.
    let budget = i64::try_from(
        std::thread::available_parallelism()?
            .get()
            .saturating_mul(64),
    )?;
    let mut registered = Vec::new();
    for n in 0..70 {
        let id = format!("synthetic-client-{n:03}");
        let c = RegisteredClient {
            id: id.clone(),
            name: "Synthetic".into(),
            redirects: vec!["http://127.0.0.1:7777/callback".into()],
            application_type: "native".into(),
            issued: now + n,
        };
        assert!(db.save_tenant_client_limited(&c, now + n * 60)?);
        registered.push(id);
    }
    assert!(db.tenant_client_records_page(None)?.len() >= 70);
    assert!(db.registered_client(&registered[69])?.is_some());
    let throttle_now = now + 100 * 60;
    let slot = throttle_now / 60;
    let key = crate::wire::digest("aic-public-client-registration-rate-v1");
    db.conn.execute(
        "INSERT INTO local_account_limits(bucket,subject,window,n,expires) VALUES(?1,?2,?3,?4,?5)",
        params![
            "oauth-dcr-global",
            key.as_slice(),
            slot,
            budget,
            (slot + 1) * 60
        ],
    )?;
    let c = RegisteredClient {
        id: "synthetic-throttled".into(),
        name: "Synthetic".into(),
        redirects: vec!["http://127.0.0.1:7777/callback".into()],
        application_type: "native".into(),
        issued: throttle_now,
    };
    assert!(!db.save_tenant_client_limited(&c, throttle_now)?);
    assert!(db.registered_client(&c.id)?.is_none());
    assert!(db.save_tenant_client_limited(&c, throttle_now + 60)?);
    Ok(())
}
#[cfg(test)]
#[test]
fn actual_sqlite_atomic_family_authority() -> Result<()> {
    let directory = std::env::temp_dir().join(format!("aic-sql-family-{}", Uuid::new_v4()));
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let cfg = crate::tenant_migration::LegacyConfig {
        auth_identity: &[1; 32],
        relay_identity: &[2; 32],
        session_binding: &[3; 32],
        oidc_issuer: "https://oidc.example.invalid",
        oidc_subject: "owner",
        oauth_subject: "owner",
        static_client: "fixture-client",
        static_redirect: "http://127.0.0.1:7777/callback",
    };
    let (mut auth, prepared) =
        AuthDb::open_tenant_prepare(&directory.join("auth.sqlite"), &cfg, 1000)?;
    let (mut relay, marker) =
        Db::open_tenant_prepare(&directory.join("relay.sqlite"), &prepared, &cfg)?;
    let ready = auth.finish_tenant(&relay, &prepared, &marker, &cfg)?;
    relay.set_tenant_ready(&ready)?;
    exercise_sql_tokens(&mut auth, ready.legacy_account(), cfg.oauth_subject)
}
