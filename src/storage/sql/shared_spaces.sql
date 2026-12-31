-- Shared-space metadata in the authoritative auth store. No device grants,
-- API routes, or executable authorization are enabled by this migration.
CREATE TABLE IF NOT EXISTS shared_spaces(
    id TEXT PRIMARY KEY,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    created BIGINT NOT NULL,
    epoch TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_spaces_owner ON shared_spaces(owner_account_id,id);
CREATE TABLE IF NOT EXISTS shared_space_members(
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    joined BIGINT NOT NULL,
    epoch TEXT NOT NULL,
    PRIMARY KEY(space_id,account_id)
);
CREATE INDEX IF NOT EXISTS shared_space_member_account ON shared_space_members(account_id,space_id);
CREATE TABLE IF NOT EXISTS shared_space_invites(
    token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64),
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    email TEXT NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT NOT NULL CHECK(expires>created),
    consumed BIGINT,
    revoked BIGINT
);
CREATE INDEX IF NOT EXISTS shared_space_invite_expiry ON shared_space_invites(space_id,expires);
CREATE TABLE IF NOT EXISTS shared_space_audit(
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    target_account_id TEXT REFERENCES local_accounts(id),
    action TEXT NOT NULL CHECK(action IN ('create','invite','accept','remove','revoke_invite','leave')),
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_audit_space ON shared_space_audit(space_id,created,id);
-- Pending share intentions never constitute runtime authorization.
CREATE TABLE IF NOT EXISTS shared_space_device_requests(
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    share_epoch TEXT NOT NULL UNIQUE,
    created BIGINT NOT NULL,
    revoked BIGINT,
    PRIMARY KEY(space_id,device_id)
);
CREATE INDEX IF NOT EXISTS shared_space_device_request_owner ON shared_space_device_requests(owner_account_id,space_id);
CREATE TABLE IF NOT EXISTS shared_space_device_audit(
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    share_epoch TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('request','cancel_request')),
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_device_audit_space ON shared_space_device_audit(space_id,created,id);
-- An activated request must match the exact local native receipt.
-- No credential or command output is held here.
CREATE TABLE IF NOT EXISTS shared_space_device_consents(
    share_epoch TEXT PRIMARY KEY REFERENCES shared_space_device_requests(share_epoch),
    receipt_id TEXT NOT NULL UNIQUE,
    receipt_json TEXT NOT NULL,
    activated BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS shared_space_consent_audit(
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    share_epoch TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('activate','local_revoke','withdraw')),
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_consent_audit_space ON shared_space_consent_audit(space_id,created,id);
-- Verified provider email claims only; this is neither an account linking
-- table nor a sign-in credential. Multiple accounts may have the same email;
-- invitation acceptance rejects ambiguous proof instead of merging identities.
CREATE TABLE IF NOT EXISTS shared_space_oidc_mail(
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    email TEXT,
    verified BIGINT NOT NULL,
    PRIMARY KEY(issuer,subject),
    FOREIGN KEY(issuer,subject) REFERENCES tenant_oidc_identities(issuer,subject)
);
CREATE INDEX IF NOT EXISTS shared_space_oidc_mail_email ON shared_space_oidc_mail(email,account_id);
CREATE TABLE IF NOT EXISTS shared_space_member_revocations(
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    account_id TEXT NOT NULL REFERENCES local_accounts(id),
    revoked_revision BIGINT NOT NULL,
    PRIMARY KEY(space_id,account_id)
);
-- Monotonic per-space revision avoids same-second revoke/re-invite races.
CREATE TABLE IF NOT EXISTS shared_space_invitation_clock(
    space_id TEXT PRIMARY KEY REFERENCES shared_spaces(id),
    revision BIGINT NOT NULL CHECK(revision>=0)
);
CREATE TABLE IF NOT EXISTS shared_space_invitation_order(
    token_hash TEXT PRIMARY KEY REFERENCES shared_space_invites(token_hash),
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    revision BIGINT NOT NULL CHECK(revision>0)
);
CREATE TABLE IF NOT EXISTS shared_space_runtime_audit(
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    share_epoch TEXT NOT NULL,
    member_epoch TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    client_digest TEXT NOT NULL,
    oauth_family_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('started','completed','denied','interrupted','failed','revoked')),
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_runtime_audit_actor ON shared_space_runtime_audit(actor_account_id,created,id);
CREATE INDEX IF NOT EXISTS shared_space_runtime_audit_space ON shared_space_runtime_audit(space_id,created,id);
-- Durable revoke outbox survives Cloud reconnects until exact native acknowledgement.
CREATE TABLE IF NOT EXISTS shared_space_device_revocations(
    share_epoch TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    space_name TEXT NOT NULL,
    receipt_json TEXT,
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_device_revocation_owner ON shared_space_device_revocations(owner_account_id,device_id,created);
CREATE TABLE IF NOT EXISTS shared_space_member_runtime_revocations(
    share_epoch TEXT NOT NULL,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    member_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    member_epoch TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    created BIGINT NOT NULL,
    PRIMARY KEY(share_epoch,member_account_id,member_epoch)
);
CREATE INDEX IF NOT EXISTS shared_space_member_runtime_revocation_owner ON shared_space_member_runtime_revocations(owner_account_id,device_id,created);

-- Exact negative local receipts remain after ACK and epoch replacement.
CREATE TABLE IF NOT EXISTS shared_space_revoked_consents(
    share_epoch TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    device_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    receipt_json TEXT NOT NULL,
    revoked BIGINT NOT NULL
);
-- Soft-deletion tombstone preserves audit history and durable native
-- revocations without deleting any paired devices.
CREATE TABLE IF NOT EXISTS shared_space_deletions(
    space_id TEXT PRIMARY KEY REFERENCES shared_spaces(id),
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    deleted BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS shared_space_lifecycle_audit(
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES shared_spaces(id),
    actor_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    action TEXT NOT NULL CHECK(action IN ('rename','delete')),
    previous_name TEXT NOT NULL,
    new_name TEXT,
    created BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS shared_space_lifecycle_audit_space ON shared_space_lifecycle_audit(space_id,created,id);
