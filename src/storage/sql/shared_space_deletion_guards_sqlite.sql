-- Guard obsolete Cloud writes after a durable deletion.
CREATE TRIGGER IF NOT EXISTS shared_space_members_deleted_insert BEFORE INSERT ON shared_space_members
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id)
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_members_deleted_update BEFORE UPDATE ON shared_space_members
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id)
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_invites_deleted_insert BEFORE INSERT ON shared_space_invites
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id) AND NEW.revoked IS NULL
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_invites_deleted_update BEFORE UPDATE ON shared_space_invites
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id) AND NEW.revoked IS NULL
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_device_requests_deleted_insert BEFORE INSERT ON shared_space_device_requests
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id) AND NEW.revoked IS NULL
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_device_requests_deleted_update BEFORE UPDATE ON shared_space_device_requests
WHEN EXISTS(SELECT 1 FROM shared_space_deletions WHERE space_id=NEW.space_id) AND NEW.revoked IS NULL
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
CREATE TRIGGER IF NOT EXISTS shared_space_device_consents_deleted_insert BEFORE INSERT ON shared_space_device_consents
WHEN EXISTS(SELECT 1 FROM shared_space_device_requests r JOIN shared_space_deletions d ON d.space_id=r.space_id WHERE r.share_epoch=NEW.share_epoch)
BEGIN SELECT RAISE(ABORT,'shared space deleted'); END;
