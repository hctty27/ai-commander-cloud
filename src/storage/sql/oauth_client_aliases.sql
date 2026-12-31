-- Display metadata only. The active refresh family is the authorization authority.
CREATE TABLE IF NOT EXISTS oauth_client_aliases(
 account_id TEXT NOT NULL REFERENCES local_accounts(id),
 client_id TEXT NOT NULL,
 family_selector TEXT NOT NULL CHECK(length(family_selector)=44),
 alias TEXT NOT NULL CHECK(length(alias) BETWEEN 1 AND 80),
 expires BIGINT NOT NULL,
 PRIMARY KEY(account_id,client_id,family_selector)
);
CREATE INDEX IF NOT EXISTS oauth_client_alias_expiry ON oauth_client_aliases(expires);
