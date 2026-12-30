-- Cluster coordination metadata only. No bearer tokens, commands, or results.
-- The caller holds a transaction-scoped migration advisory lock.
CREATE SCHEMA IF NOT EXISTS aic_cluster;
CREATE TABLE IF NOT EXISTS aic_cluster.nodes (
    id TEXT PRIMARY KEY,
    phase TEXT NOT NULL CHECK (phase IN ('starting','ready','draining','stopped')),
    expires_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS http_endpoint TEXT;
-- Epoch 0 denotes an old pre-production fixture. Live incompatible
-- incarnations must drain before a different cluster wire/schema can join.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS protocol_epoch INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS aic_cluster.device_routes (
    device_id TEXT PRIMARY KEY REFERENCES aic_relay.devices(id),
    account_id TEXT NOT NULL REFERENCES aic_relay.tenant_owners(account_id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence > 0),
    expires_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS ready BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS cluster_device_routes_node
    ON aic_cluster.device_routes(node_id);
-- Planned drain snapshots exact online devices, never credentials or runtime
-- contents. A source cannot seal until all still-authorized devices have
-- a newer published generation on a live ready peer.
CREATE TABLE IF NOT EXISTS aic_cluster.drain_devices (
    source_node TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    account_id TEXT NOT NULL REFERENCES aic_relay.tenant_owners(account_id),
    device_id TEXT NOT NULL REFERENCES aic_relay.devices(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence > 0),
    PRIMARY KEY(source_node,device_id)
);
-- Existing pending OAuth, pairing and stream state stays on its owning
-- process. The registry stores only a digest and expiry for exact routing.
CREATE TABLE IF NOT EXISTS aic_cluster.transient_routes (
    kind TEXT NOT NULL CHECK (kind IN ('oidc_state','consent','authorization_code','pairing','review','mcp_session','transfer')),
    route_hash BYTEA NOT NULL CHECK (length(route_hash)=32),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    -- OAuth users can authorize before any device or relay owner row exists.
    account_id TEXT REFERENCES aic_auth.local_accounts(id),
    expires_at TIMESTAMPTZ NOT NULL,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY(kind,route_hash)
);
-- Upgrade only the exact earlier candidate constraint. The authenticated
-- account store, not the device registry, is authoritative for this binding.
DO $aic_migration$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid='aic_cluster.transient_routes'::regclass
          AND conname='transient_routes_account_id_fkey'
          AND confrelid='aic_relay.tenant_owners'::regclass) THEN
        ALTER TABLE aic_cluster.transient_routes DROP CONSTRAINT transient_routes_account_id_fkey;
        ALTER TABLE aic_cluster.transient_routes ADD CONSTRAINT transient_routes_account_id_fkey
            FOREIGN KEY(account_id) REFERENCES aic_auth.local_accounts(id);
    END IF;
END $aic_migration$;
CREATE INDEX IF NOT EXISTS cluster_transient_routes_node
    ON aic_cluster.transient_routes(node_id,expires_at);
CREATE INDEX IF NOT EXISTS cluster_transient_routes_expiry
    ON aic_cluster.transient_routes(expires_at);
-- A logical dispatch has one exact owning device generation. Keep terminal
-- tombstones so duplicate broker deliveries cannot execute the same call twice.
-- No tool arguments, command text, bearer token or result is stored here.
CREATE TABLE IF NOT EXISTS aic_cluster.dispatches (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES aic_relay.tenant_owners(account_id),
    device_id TEXT NOT NULL REFERENCES aic_relay.devices(id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence > 0),
    phase TEXT NOT NULL CHECK (phase IN ('admitted','settled','uncertain')),
    metered BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    settled_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cluster_dispatches_active
    ON aic_cluster.dispatches(node_id) WHERE phase='admitted';

-- Transfer metadata only; the live native coordinator remains on its exact
-- Cloud node. No file contents, capability secret, path or command is stored.
CREATE TABLE IF NOT EXISTS aic_cluster.transfer_routes (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    client_id TEXT NOT NULL,
    family_id TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES aic_relay.devices(id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence>0),
    retired_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cluster_transfer_routes_node ON aic_cluster.transfer_routes(node_id);

-- A remote sink is subordinate to exactly one original transfer coordinator.
-- Its separate native staging session is never a second user operation.
-- Tombstones last with the parent; no path, secret, hash or file bytes here.
CREATE TABLE IF NOT EXISTS aic_cluster.transfer_sinks (
    parent_id TEXT PRIMARY KEY REFERENCES aic_cluster.transfer_routes(id) ON DELETE CASCADE,
    child_id TEXT UNIQUE NOT NULL,
    device_id TEXT NOT NULL REFERENCES aic_relay.devices(id),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    generation TEXT NOT NULL,
    fence BIGINT NOT NULL CHECK (fence>0),
    retired_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cluster_transfer_sinks_node ON aic_cluster.transfer_sinks(node_id);
