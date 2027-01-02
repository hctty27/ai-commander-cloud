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

-- Additive: old group names and memberships stay unchanged.
CREATE TABLE IF NOT EXISTS device_group_parents(
    group_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    parent_id TEXT NOT NULL CHECK(parent_id<>group_id),
    FOREIGN KEY(group_id,account_id) REFERENCES device_groups(id,account_id) ON DELETE CASCADE,
    FOREIGN KEY(parent_id,account_id) REFERENCES device_groups(id,account_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS device_group_parent_owner ON device_group_parents(account_id,parent_id);
