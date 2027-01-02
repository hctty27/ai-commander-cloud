-- Owner-authored inert intent drafts. Never used by runtime authorization.
CREATE TABLE IF NOT EXISTS shared_space_scope_drafts(
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    target_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    target_epoch TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>0),
    rule_json TEXT NOT NULL CHECK(length(rule_json)<=65536),
    updated BIGINT NOT NULL,
    PRIMARY KEY(space_id,target_account_id,target_epoch)
);
