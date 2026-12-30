-- Cluster coordination metadata only. No bearer tokens, commands, or results.
-- The caller holds a transaction-scoped migration advisory lock.
CREATE SCHEMA IF NOT EXISTS aic_cluster;
CREATE TABLE IF NOT EXISTS aic_cluster.nodes (
    id TEXT PRIMARY KEY,
    phase TEXT NOT NULL CHECK (phase IN ('starting','ready','draining','stopped')),
    expires_at TIMESTAMPTZ NOT NULL
);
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
-- Existing pending OAuth, pairing and stream state stays on its owning
-- process. The registry stores only a digest and expiry for exact routing.
CREATE TABLE IF NOT EXISTS aic_cluster.transient_routes (
    kind TEXT NOT NULL CHECK (kind IN ('oidc_state','consent','authorization_code','pairing','review','mcp_session','transfer')),
    route_hash BYTEA NOT NULL CHECK (length(route_hash)=32),
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    account_id TEXT REFERENCES aic_relay.tenant_owners(account_id),
    expires_at TIMESTAMPTZ NOT NULL,
    retired BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY(kind,route_hash)
);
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
