-- Cluster coordination metadata only. No bearer tokens, commands, or results.
-- The caller holds a transaction-scoped migration advisory lock.
CREATE SCHEMA IF NOT EXISTS aic_cluster;
CREATE TABLE IF NOT EXISTS aic_cluster.nodes (
    id TEXT PRIMARY KEY,
    phase TEXT NOT NULL CHECK (phase IN ('starting','ready','draining','stopped')),
    expires_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS http_endpoint TEXT;
-- Old v0.5.0 nodes retain the default false on startup/publication. New
-- nodes advertise only when their private HTTPS data endpoint is registered.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS shared_http_v1 BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS shared_space_delete_v1 BOOLEAN NOT NULL DEFAULT FALSE;
CREATE OR REPLACE FUNCTION aic_cluster.require_shared_space_delete_compat() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF NOT NEW.shared_space_delete_v1 AND NEW.phase IN ('starting','ready','draining')
       AND to_regclass('aic_auth.shared_space_deletions') IS NOT NULL THEN
        IF EXISTS(SELECT 1 FROM aic_auth.shared_space_deletions) THEN
            RAISE EXCEPTION 'obsolete Cloud cannot join after shared-space deletion';
        END IF;
    END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS shared_space_delete_compat ON aic_cluster.nodes;
CREATE TRIGGER shared_space_delete_compat BEFORE INSERT OR UPDATE OF phase ON aic_cluster.nodes
    FOR EACH ROW EXECUTE FUNCTION aic_cluster.require_shared_space_delete_compat();
-- New owner-managed sharing requests wait until every live Cloud node has
-- this capability. Existing receipts/owner traffic are unaffected.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS owner_managed_sharing_v1 BOOLEAN NOT NULL DEFAULT FALSE;
-- Distinct function/trigger name is not overwritten by older bootstrap DDL.
-- Guard heartbeat (expires_at) as well as registration and phase transitions.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS scoped_static_v1 BOOLEAN NOT NULL DEFAULT FALSE;
CREATE OR REPLACE FUNCTION aic_cluster.require_scoped_static_compat() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF NOT NEW.scoped_static_v1 AND NEW.phase IN ('starting','ready','draining')
       AND to_regclass('aic_auth.shared_space_scope_mode') IS NOT NULL THEN
        IF EXISTS(SELECT 1 FROM aic_auth.shared_space_scope_mode WHERE id=1) THEN
            RAISE EXCEPTION 'obsolete Cloud cannot register or renew after scoped activation';
        END IF;
    END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS scoped_static_compat ON aic_cluster.nodes;
CREATE TRIGGER scoped_static_compat BEFORE INSERT OR UPDATE ON aic_cluster.nodes
    FOR EACH ROW EXECUTE FUNCTION aic_cluster.require_scoped_static_compat();

-- Dynamic mode is a separate old-node fence. A static-capable binary must
-- still be rejected if it cannot coordinate dynamic directory mutations.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS scoped_dynamic_v1 BOOLEAN NOT NULL DEFAULT FALSE;
CREATE OR REPLACE FUNCTION aic_cluster.require_scoped_dynamic_compat() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF NOT NEW.scoped_dynamic_v1 AND NEW.phase IN ('starting','ready','draining')
       AND to_regclass('aic_auth.account_credential_schema') IS NOT NULL THEN
        IF EXISTS(SELECT 1 FROM aic_auth.account_credential_schema WHERE id=1 AND version=3) THEN
            RAISE EXCEPTION 'obsolete Cloud cannot register or renew after dynamic activation';
        END IF;
    END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS scoped_dynamic_compat ON aic_cluster.nodes;
CREATE TRIGGER scoped_dynamic_compat BEFORE INSERT OR UPDATE ON aic_cluster.nodes
    FOR EACH ROW EXECUTE FUNCTION aic_cluster.require_scoped_dynamic_compat();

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
-- Display-only capability of the exact published runtime generation. Older
-- Cloud versions do not populate these columns; a changed generation can
-- never inherit the old route's observation.
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS sharing_seen_generation TEXT;
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS owner_managed_sharing BOOLEAN;
-- Self-reported release metadata belongs to exactly one authenticated live
-- generation/fence. Old Cloud writes omit these additive columns; their
-- next claim cannot inherit the previous writer's observation.
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS release_seen_generation TEXT;
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS release_seen_fence BIGINT;
ALTER TABLE aic_cluster.device_routes
    ADD COLUMN IF NOT EXISTS release_version TEXT;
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

-- Shared cross-node copy metadata is additive; legacy owned transfer rows
-- retain their meaning. Actor remains transfer_routes.account_id. Physical
-- owners and exact consent epochs are captured separately before source I/O.
CREATE TABLE IF NOT EXISTS aic_cluster.transfer_copy_bindings (
    parent_id TEXT PRIMARY KEY REFERENCES aic_cluster.transfer_routes(id) ON DELETE CASCADE,
    child_id TEXT UNIQUE NOT NULL,
    source_owner TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    destination_owner TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    source_device TEXT NOT NULL REFERENCES aic_relay.devices(id),
    destination_device TEXT NOT NULL REFERENCES aic_relay.devices(id),
    destination_node TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    destination_generation TEXT NOT NULL,
    destination_fence BIGINT NOT NULL CHECK(destination_fence>0),
    pair_digest TEXT NOT NULL CHECK(length(pair_digest)=64),
    source_space TEXT,
    source_member_epoch TEXT,
    source_share_epoch TEXT,
    source_receipt_id TEXT,
    source_consent_digest TEXT,
    destination_space TEXT,
    destination_member_epoch TEXT,
    destination_share_epoch TEXT,
    destination_receipt_id TEXT,
    destination_consent_digest TEXT,
    CHECK(source_device<>destination_device),
    CHECK(parent_id<>child_id),
    CHECK(source_space IS NOT NULL OR destination_space IS NOT NULL),
    CHECK((source_space IS NULL AND source_member_epoch IS NULL AND source_share_epoch IS NULL
            AND source_receipt_id IS NULL AND source_consent_digest IS NULL)
        OR (source_space IS NOT NULL AND source_member_epoch IS NOT NULL AND source_share_epoch IS NOT NULL
            AND source_receipt_id IS NOT NULL AND source_consent_digest IS NOT NULL AND length(source_consent_digest)=64)),
    CHECK((destination_space IS NULL AND destination_member_epoch IS NULL AND destination_share_epoch IS NULL
            AND destination_receipt_id IS NULL AND destination_consent_digest IS NULL)
        OR (destination_space IS NOT NULL AND destination_member_epoch IS NOT NULL AND destination_share_epoch IS NOT NULL
            AND destination_receipt_id IS NOT NULL AND destination_consent_digest IS NOT NULL AND length(destination_consent_digest)=64))
);

-- Delegated raw HTTPS metadata. This is never a capability or file spool:
-- OAuth actor and exact generation/fence remain in transfer_routes, while
-- the physical owner and immutable member/native-consent identity are pinned.
CREATE TABLE IF NOT EXISTS aic_cluster.transfer_http_bindings (
    transfer_id TEXT PRIMARY KEY REFERENCES aic_cluster.transfer_routes(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    space_id TEXT NOT NULL,
    member_epoch TEXT NOT NULL,
    share_epoch TEXT NOT NULL,
    receipt_id TEXT NOT NULL,
    consent_digest TEXT NOT NULL CHECK(length(consent_digest)=64),
    direction TEXT NOT NULL CHECK(direction IN ('upload','download')),
    closed_at TIMESTAMPTZ
);
