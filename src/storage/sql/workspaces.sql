-- Presentation and explicit sharing overlays. Physical device ownership is
-- deliberately immutable and remains enforced by existing tenant constraints.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_device_id_owner_unique ON devices(id,account_id);
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    owner_account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    kind TEXT NOT NULL CHECK(kind IN ('personal','enterprise')),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    name_key TEXT NOT NULL CHECK(length(name_key)>0),
    CHECK((kind='personal' AND id=owner_account_id) OR (kind='enterprise' AND id<>owner_account_id)),
    UNIQUE(owner_account_id,name_key), UNIQUE(id,owner_account_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS workspace_personal_owner_unique ON workspaces(owner_account_id) WHERE kind='personal';
CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
    joined BIGINT NOT NULL CHECK(joined>=0),
    epoch TEXT NOT NULL,
    PRIMARY KEY(workspace_id,account_id)
);
CREATE INDEX IF NOT EXISTS workspace_members_account ON workspace_members(account_id,workspace_id);
CREATE TABLE IF NOT EXISTS workspace_devices (
    device_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    owner_account_id TEXT NOT NULL,
    epoch TEXT NOT NULL,
    FOREIGN KEY(device_id,owner_account_id) REFERENCES devices(id,account_id),
    UNIQUE(workspace_id,device_id)
);
CREATE INDEX IF NOT EXISTS workspace_devices_owner ON workspace_devices(owner_account_id,workspace_id);
CREATE TABLE IF NOT EXISTS device_groups (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    name_key TEXT NOT NULL CHECK(length(name_key)>0),
    UNIQUE(workspace_id,name_key), UNIQUE(workspace_id,id)
);
CREATE TABLE IF NOT EXISTS device_group_members (
    device_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    FOREIGN KEY(workspace_id,device_id) REFERENCES workspace_devices(workspace_id,device_id) ON DELETE CASCADE,
    FOREIGN KEY(workspace_id,group_id) REFERENCES device_groups(workspace_id,id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS device_group_members_workspace ON device_group_members(workspace_id,group_id);
CREATE TABLE IF NOT EXISTS workspace_grants (
    workspace_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    member_account_id TEXT NOT NULL,
    permissions BIGINT NOT NULL CHECK(permissions BETWEEN 1 AND 31),
    granted_by TEXT NOT NULL REFERENCES tenant_owners(account_id),
    granted BIGINT NOT NULL CHECK(granted>=0),
    epoch TEXT NOT NULL,
    FOREIGN KEY(workspace_id,device_id) REFERENCES workspace_devices(workspace_id,device_id) ON DELETE CASCADE,
    FOREIGN KEY(workspace_id,member_account_id) REFERENCES workspace_members(workspace_id,account_id) ON DELETE CASCADE,
    PRIMARY KEY(workspace_id,device_id,member_account_id)
);
CREATE INDEX IF NOT EXISTS workspace_grants_member ON workspace_grants(member_account_id,workspace_id);
CREATE TABLE IF NOT EXISTS workspace_invites (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    invited_by TEXT NOT NULL REFERENCES tenant_owners(account_id),
    email TEXT NOT NULL CHECK(length(email) BETWEEN 3 AND 254),
    role TEXT NOT NULL CHECK(role IN ('admin','member')),
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    created BIGINT NOT NULL CHECK(created>=0),
    expires BIGINT NOT NULL CHECK(expires>created),
    UNIQUE(workspace_id,email)
);
CREATE INDEX IF NOT EXISTS workspace_invites_expiring ON workspace_invites(expires);
CREATE TABLE IF NOT EXISTS workspace_audit (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    actor_account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    device_id TEXT,
    action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 64),
    tool TEXT CHECK(tool IS NULL OR length(tool) BETWEEN 1 AND 64),
    outcome TEXT NOT NULL CHECK(length(outcome) BETWEEN 1 AND 64),
    occurred BIGINT NOT NULL CHECK(occurred>=0)
);
CREATE INDEX IF NOT EXISTS workspace_audit_recent ON workspace_audit(workspace_id,occurred,id);
