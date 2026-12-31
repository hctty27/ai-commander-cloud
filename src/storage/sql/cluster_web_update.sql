-- Additive display/coordination metadata only. No browser credentials,
-- signing material, commands, archive URLs or file content are persisted.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS web_update_v1 BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS aic_cluster.web_update_observations (
    device_id TEXT PRIMARY KEY REFERENCES aic_relay.devices(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES aic_relay.tenant_owners(account_id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK(fence>0),
    binding_hash BYTEA NOT NULL CHECK(length(binding_hash)=32),
    offer_id TEXT,
    offer_version TEXT,
    manifest_hash TEXT,
    manual_version TEXT,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK((offer_id IS NULL AND offer_version IS NULL AND manifest_hash IS NULL) OR
          (offer_id IS NOT NULL AND offer_version IS NOT NULL AND length(manifest_hash)=64))
);
CREATE INDEX IF NOT EXISTS web_update_observation_account ON aic_cluster.web_update_observations(account_id);
-- Exactly one latest attempt per device, keyed by the exact signed offer ID.
-- An old offer can never execute on another authenticated generation.
CREATE TABLE IF NOT EXISTS aic_cluster.web_update_attempts (
    device_id TEXT PRIMARY KEY REFERENCES aic_relay.devices(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL REFERENCES aic_relay.tenant_owners(account_id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK(fence>0),
    binding_hash BYTEA NOT NULL CHECK(length(binding_hash)=32),
    offer_id TEXT UNIQUE NOT NULL,
    target_version TEXT NOT NULL,
    manifest_hash TEXT NOT NULL CHECK(length(manifest_hash)=64),
    phase TEXT NOT NULL CHECK(phase IN('admitting','updating','busy','rejected','unknown','success')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS web_update_attempt_account ON aic_cluster.web_update_attempts(account_id);
