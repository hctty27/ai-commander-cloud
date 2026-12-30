-- Exact delegated call routing metadata; no tool args, result, or bearer.
CREATE TABLE IF NOT EXISTS aic_cluster.shared_dispatches(
    id TEXT PRIMARY KEY,
    actor_account TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    client_id TEXT NOT NULL,
    oauth_family TEXT NOT NULL,
    owner_account TEXT NOT NULL REFERENCES aic_auth.local_accounts(id),
    device_id TEXT NOT NULL,
    route_json TEXT NOT NULL,
    proof_json TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS cluster_shared_dispatches_expiry ON aic_cluster.shared_dispatches(expires_at);
