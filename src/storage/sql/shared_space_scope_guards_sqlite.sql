-- An activated compatibility marker cannot be silently removed or downgraded.
CREATE TRIGGER IF NOT EXISTS scoped_mode_no_delete
BEFORE DELETE ON shared_space_scope_mode
BEGIN SELECT RAISE(ABORT,'scoped activation marker cannot be removed'); END;
CREATE TRIGGER IF NOT EXISTS scoped_mode_no_update
BEFORE UPDATE ON shared_space_scope_mode
BEGIN SELECT RAISE(ABORT,'scoped activation marker cannot be changed'); END;
CREATE TRIGGER IF NOT EXISTS scoped_mode_no_downgrade
BEFORE UPDATE OF version ON account_credential_schema
WHEN OLD.version=2 AND NEW.version<>2
BEGIN SELECT RAISE(ABORT,'scoped compatibility version cannot downgrade'); END;
CREATE TRIGGER IF NOT EXISTS scoped_mode_no_version_delete
BEFORE DELETE ON account_credential_schema
WHEN OLD.version=2
BEGIN SELECT RAISE(ABORT,'scoped compatibility version cannot be removed'); END;

CREATE TRIGGER IF NOT EXISTS scoped_dynamic_mode_no_downgrade
BEFORE UPDATE OF version ON account_credential_schema WHEN OLD.version=3 AND NEW.version<>3
BEGIN SELECT RAISE(ABORT,'dynamic compatibility version cannot downgrade'); END;
CREATE TRIGGER IF NOT EXISTS scoped_dynamic_mode_no_delete
BEFORE DELETE ON account_credential_schema WHEN OLD.version=3
BEGIN SELECT RAISE(ABORT,'dynamic compatibility version cannot be removed'); END;
