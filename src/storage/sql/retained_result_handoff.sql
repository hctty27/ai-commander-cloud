-- No command content, bearer or raw capability. Original dispatch tombstone
-- remains unchanged; a separate owner row routes only terminal result reads.
ALTER TABLE aic_cluster.nodes ADD COLUMN IF NOT EXISTS retained_result_handoff_v1 BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS aic_cluster.retained_result_routes (
    id TEXT PRIMARY KEY REFERENCES aic_cluster.dispatches(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS aic_cluster.retained_result_handoffs (
    id TEXT PRIMARY KEY REFERENCES aic_cluster.dispatches(id) ON DELETE CASCADE,
    attempt TEXT UNIQUE NOT NULL,
    source_node TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    target_node TEXT NOT NULL REFERENCES aic_cluster.nodes(id),
    token_hash BYTEA NOT NULL CHECK(length(token_hash)=32),
    authority_hash BYTEA NOT NULL CHECK(length(authority_hash)=32),
    payload_hash BYTEA NOT NULL CHECK(length(payload_hash)=32),
    payload_size BIGINT NOT NULL CHECK(payload_size BETWEEN 1 AND 1048576),
    expires_at TIMESTAMPTZ NOT NULL,
    committed BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK(source_node<>target_node)
);
-- Earlier binaries also hold the migration lock on startup; don't allow one
-- to become live while a new result owner remains retrievable.
CREATE OR REPLACE FUNCTION aic_cluster.require_retained_result_handoff_compat() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF NOT NEW.retained_result_handoff_v1 AND NEW.phase IN ('starting','ready','draining')
       AND EXISTS(SELECT 1 FROM aic_cluster.retained_result_routes r JOIN aic_cluster.nodes n ON n.id=r.node_id
          WHERE n.phase IN ('starting','ready','draining') AND n.expires_at>clock_timestamp()
              AND r.expires_at>clock_timestamp()) THEN
        RAISE EXCEPTION 'obsolete Cloud cannot join while a handed-off result is retained';
    END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS retained_result_handoff_compat ON aic_cluster.nodes;
CREATE TRIGGER retained_result_handoff_compat BEFORE INSERT OR UPDATE OF phase ON aic_cluster.nodes
    FOR EACH ROW EXECUTE FUNCTION aic_cluster.require_retained_result_handoff_compat();
