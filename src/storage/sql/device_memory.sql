-- Private knowledge, not native device authority. A retained revision row
-- prevents old clients from resurrecting a deleted collection.
CREATE TABLE IF NOT EXISTS device_memory_settings(
    account_id TEXT PRIMARY KEY REFERENCES local_accounts(id),
    enabled BIGINT NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
    entitled BIGINT NOT NULL DEFAULT 1 CHECK(entitled IN (0,1)),
    revision BIGINT NOT NULL DEFAULT 0 CHECK(revision>=0)
);
CREATE TABLE IF NOT EXISTS device_memory_collections(
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    device_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>=1),
    updated BIGINT NOT NULL,
    PRIMARY KEY(account_id,device_id)
);
CREATE TABLE IF NOT EXISTS device_memory_entries(
    account_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    probe_json TEXT,
    probe_path TEXT,
    probe_client TEXT,
    probe_family TEXT,
    probe_space TEXT,
    probe_due BIGINT,
    probe_claim TEXT,
    check_state TEXT NOT NULL DEFAULT 'unverified' CHECK(check_state IN ('unverified','verified','changed','unknown')),
    checked BIGINT,
    updated BIGINT NOT NULL,
    PRIMARY KEY(account_id,device_id,id),
    FOREIGN KEY(account_id,device_id) REFERENCES device_memory_collections(account_id,device_id)
);
CREATE INDEX IF NOT EXISTS device_memory_entries_recent ON device_memory_entries(account_id,device_id,updated DESC,id);
CREATE INDEX IF NOT EXISTS device_memory_probe_due ON device_memory_entries(device_id,probe_due) WHERE probe_path IS NOT NULL;

-- Stateless MCP delivery receipts: no note content or raw paths.
CREATE TABLE IF NOT EXISTS device_memory_context_windows(
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    family_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    expires BIGINT NOT NULL,
    PRIMARY KEY(account_id,family_id,device_id)
);
CREATE INDEX IF NOT EXISTS device_memory_context_expiry ON device_memory_context_windows(expires);
CREATE TABLE IF NOT EXISTS device_memory_auto_windows(
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    device_id TEXT NOT NULL,
    expires BIGINT NOT NULL,
    PRIMARY KEY(account_id,device_id)
);
CREATE INDEX IF NOT EXISTS device_memory_auto_expiry ON device_memory_auto_windows(expires);
-- Bounded digest receipts prevent deleted automatic facts from resurrecting.
CREATE TABLE IF NOT EXISTS device_memory_auto_facts(
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    device_id TEXT NOT NULL,
    path_digest TEXT NOT NULL,
    PRIMARY KEY(account_id,device_id,path_digest)
);
