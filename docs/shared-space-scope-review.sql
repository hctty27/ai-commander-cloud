-- REVIEW ONLY. Not imported into Cloud storage initialization or migrations.
-- Uses SQLite-compatible and PostgreSQL-compatible common syntax.
-- This read projection is NOT runtime authorization. In particular it does
-- not validate native receipt JSON, live OAuth, device owner binding or route.

CREATE UNIQUE INDEX scope_preview_space_owner_identity
    ON shared_spaces(id,owner_account_id);

-- Populate only after old spaces have been safely soft-deleted, their
-- native revoke outboxes drained and audit history retained.
CREATE TABLE scope_preview_owned_slot(
    owner_account_id TEXT PRIMARY KEY REFERENCES local_accounts(id),
    space_id TEXT NOT NULL UNIQUE,
    FOREIGN KEY(space_id,owner_account_id)
        REFERENCES shared_spaces(id,owner_account_id)
);

-- An authority-side durable freeze is required before cross-store directory
-- mutations. Reconciliation may advance revision and unfreeze only after all
-- relevant exact revocation records have committed. This preview has NO
-- implementation of that cross-store transaction or cluster capability gate.
CREATE TABLE scope_preview_revision(
    space_id TEXT PRIMARY KEY REFERENCES shared_spaces(id),
    revision BIGINT NOT NULL CHECK(revision>0),
    frozen INTEGER NOT NULL CHECK(frozen IN (0,1))
);

-- Desired edges are intent, never native authority. Keep stable device IDs
-- and verified parent membership identity, not editable directory names.
CREATE TABLE scope_preview_pool_edge(
    space_id TEXT NOT NULL REFERENCES scope_preview_revision(space_id),
    device_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>0),
    PRIMARY KEY(space_id,device_id)
);
CREATE TABLE scope_preview_member_edge(
    space_id TEXT NOT NULL REFERENCES scope_preview_revision(space_id),
    member_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    membership_epoch TEXT NOT NULL,
    device_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK(revision>0),
    PRIMARY KEY(space_id,member_account_id,device_id)
);

-- An immutable access instance UUID is never reused as a new grant. Retain
-- revoked rows forever for this prototype's proof; final retention policy
-- must preserve anti-replay guarantees and existing runtime audit.
-- Do not FK historical instances to mutable membership/request rows.
CREATE TABLE scope_preview_instance(
    instance_epoch TEXT PRIMARY KEY,
    space_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL,
    member_account_id TEXT NOT NULL REFERENCES local_accounts(id),
    membership_epoch TEXT NOT NULL,
    device_id TEXT NOT NULL,
    share_epoch TEXT NOT NULL,
    receipt_id TEXT NOT NULL,
    created BIGINT NOT NULL,
    revoked BIGINT CHECK(revoked IS NULL OR revoked>=created),
    CHECK(owner_account_id<>member_account_id),
    FOREIGN KEY(space_id,owner_account_id)
        REFERENCES shared_spaces(id,owner_account_id)
);
CREATE UNIQUE INDEX scope_preview_one_active_instance
    ON scope_preview_instance(space_id,member_account_id,device_id)
    WHERE revoked IS NULL;

-- Read-only candidate projection. All rows must currently intersect;
-- neither scope intent nor a historical instance is enough by itself.
-- Runtime must revalidate immutable receipt contents, local native consent,
-- OAuth actor, generation and route, then atomically enqueue/publish under
-- the reviewed lock/fence; do not wire this view as an authorization gate.
CREATE VIEW scope_preview_read_projection AS
SELECT i.space_id,i.owner_account_id,i.member_account_id,i.membership_epoch,
       i.device_id,i.share_epoch,i.receipt_id,i.instance_epoch
FROM scope_preview_instance i
JOIN scope_preview_owned_slot o ON o.space_id=i.space_id
    AND o.owner_account_id=i.owner_account_id
JOIN shared_space_members m ON m.space_id=i.space_id
    AND m.account_id=i.member_account_id AND m.epoch=i.membership_epoch
JOIN scope_preview_revision v ON v.space_id=i.space_id AND v.frozen=0
JOIN scope_preview_pool_edge p ON p.space_id=i.space_id
    AND p.device_id=i.device_id AND p.revision=v.revision
JOIN scope_preview_member_edge e ON e.space_id=i.space_id
    AND e.member_account_id=i.member_account_id AND e.membership_epoch=i.membership_epoch
    AND e.device_id=i.device_id AND e.revision=v.revision
JOIN shared_space_device_requests r ON r.space_id=i.space_id
    AND r.device_id=i.device_id AND r.owner_account_id=i.owner_account_id
    AND r.share_epoch=i.share_epoch AND r.revoked IS NULL
JOIN shared_space_device_consents c ON c.share_epoch=i.share_epoch
    AND c.receipt_id=i.receipt_id
WHERE i.revoked IS NULL
AND NOT EXISTS(SELECT 1 FROM shared_space_deletions d WHERE d.space_id=i.space_id);
