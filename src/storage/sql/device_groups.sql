CREATE UNIQUE INDEX IF NOT EXISTS device_group_device_owner_key ON devices(id,account_id);
CREATE TABLE IF NOT EXISTS device_groups(
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    name_key TEXT NOT NULL,
    UNIQUE(account_id,name_key),
    UNIQUE(id,account_id)
);
CREATE TABLE IF NOT EXISTS device_group_members(
    device_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    FOREIGN KEY(device_id,account_id) REFERENCES devices(id,account_id),
    FOREIGN KEY(group_id,account_id) REFERENCES device_groups(id,account_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS device_group_members_group ON device_group_members(group_id,account_id);
