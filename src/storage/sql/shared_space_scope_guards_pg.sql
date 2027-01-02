CREATE OR REPLACE FUNCTION refuse_scoped_mode_mutation() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    RAISE EXCEPTION 'scoped activation marker cannot change';
END $aic$;
DROP TRIGGER IF EXISTS scoped_mode_no_mutation ON shared_space_scope_mode;
CREATE TRIGGER scoped_mode_no_mutation BEFORE UPDATE OR DELETE ON shared_space_scope_mode
    FOR EACH ROW EXECUTE FUNCTION refuse_scoped_mode_mutation();
CREATE OR REPLACE FUNCTION refuse_scoped_version_downgrade() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF OLD.version=2 THEN
        IF TG_OP='DELETE' OR NEW.version<>2 THEN
            RAISE EXCEPTION 'scoped compatibility version cannot downgrade or be removed';
        END IF;
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS scoped_mode_no_downgrade ON account_credential_schema;
CREATE TRIGGER scoped_mode_no_downgrade BEFORE UPDATE OF version OR DELETE ON account_credential_schema
    FOR EACH ROW EXECUTE FUNCTION refuse_scoped_version_downgrade();

CREATE OR REPLACE FUNCTION refuse_dynamic_version_downgrade() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF OLD.version=3 THEN
        IF TG_OP='DELETE' OR NEW.version<>3 THEN
            RAISE EXCEPTION 'dynamic compatibility version cannot downgrade or be removed';
        END IF;
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END $aic$;
DROP TRIGGER IF EXISTS scoped_dynamic_no_downgrade ON account_credential_schema;
CREATE TRIGGER scoped_dynamic_no_downgrade BEFORE UPDATE OF version OR DELETE ON account_credential_schema
    FOR EACH ROW EXECUTE FUNCTION refuse_dynamic_version_downgrade();
