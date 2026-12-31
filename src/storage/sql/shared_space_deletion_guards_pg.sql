CREATE OR REPLACE FUNCTION aic_auth.guard_deleted_member() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
 IF EXISTS(SELECT 1 FROM aic_auth.shared_space_deletions WHERE space_id=NEW.space_id) THEN
  RAISE EXCEPTION 'shared space deleted';
 END IF;
 RETURN NEW;
END $aic$;
CREATE OR REPLACE FUNCTION aic_auth.guard_deleted_active_share() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
 IF NEW.revoked IS NULL AND EXISTS(SELECT 1 FROM aic_auth.shared_space_deletions WHERE space_id=NEW.space_id) THEN
  RAISE EXCEPTION 'shared space deleted';
 END IF;
 RETURN NEW;
END $aic$;
CREATE OR REPLACE FUNCTION aic_auth.guard_deleted_consent() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
 IF EXISTS(SELECT 1 FROM aic_auth.shared_space_device_requests r JOIN aic_auth.shared_space_deletions d ON d.space_id=r.space_id WHERE r.share_epoch=NEW.share_epoch) THEN
  RAISE EXCEPTION 'shared space deleted';
 END IF;
 RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS shared_space_members_deleted_guard ON shared_space_members;
CREATE TRIGGER shared_space_members_deleted_guard BEFORE INSERT OR UPDATE ON shared_space_members FOR EACH ROW EXECUTE FUNCTION aic_auth.guard_deleted_member();
DROP TRIGGER IF EXISTS shared_space_invites_deleted_guard ON shared_space_invites;
CREATE TRIGGER shared_space_invites_deleted_guard BEFORE INSERT OR UPDATE ON shared_space_invites FOR EACH ROW EXECUTE FUNCTION aic_auth.guard_deleted_active_share();
DROP TRIGGER IF EXISTS shared_space_device_requests_deleted_guard ON shared_space_device_requests;
CREATE TRIGGER shared_space_device_requests_deleted_guard BEFORE INSERT OR UPDATE ON shared_space_device_requests FOR EACH ROW EXECUTE FUNCTION aic_auth.guard_deleted_active_share();
DROP TRIGGER IF EXISTS shared_space_device_consents_deleted_guard ON shared_space_device_consents;
CREATE TRIGGER shared_space_device_consents_deleted_guard BEFORE INSERT ON shared_space_device_consents FOR EACH ROW EXECUTE FUNCTION aic_auth.guard_deleted_consent();
