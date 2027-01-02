-- Static scope state. Exact local consent and membership remain mandatory;
-- no draft rule or directory metadata authorizes a runtime by itself.
CREATE UNIQUE INDEX IF NOT EXISTS shared_space_scoped_space_owner ON shared_spaces(id,owner_account_id);
CREATE TABLE IF NOT EXISTS shared_space_scoped_owner_slots(
    owner_account_id TEXT PRIMARY KEY REFERENCES local_accounts(id),
    space_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(space_id,owner_account_id) REFERENCES shared_spaces(id,owner_account_id)
);
CREATE TABLE IF NOT EXISTS shared_space_scoped_pool(
    space_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    device_id TEXT NOT NULL,
    share_epoch TEXT NOT NULL,
    PRIMARY KEY(space_id,device_id),
    FOREIGN KEY(space_id,owner_account_id) REFERENCES shared_spaces(id,owner_account_id)
);
CREATE TABLE IF NOT EXISTS shared_space_scoped_instances(
    instance_epoch TEXT PRIMARY KEY,
    space_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    device_id TEXT NOT NULL,
    share_epoch TEXT NOT NULL,
    member_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    membership_epoch TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    created BIGINT NOT NULL,
    revoked BIGINT CHECK(revoked IS NULL OR revoked>=created),
    CHECK(owner_account_id<>member_account_id),
    FOREIGN KEY(space_id,owner_account_id) REFERENCES shared_spaces(id,owner_account_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS shared_space_scoped_one_active
    ON shared_space_scoped_instances(space_id,member_account_id,device_id) WHERE revoked IS NULL;
