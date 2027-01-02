-- Review-only PostgreSQL proof: isolated temporary schema in CI.
-- No Cloud service, OAuth credential, native Agent or production database.
BEGIN;
CREATE SCHEMA scope_preview_fixture;
SET LOCAL search_path TO scope_preview_fixture;
CREATE TABLE local_accounts(id TEXT PRIMARY KEY);
CREATE TABLE tenant_oidc_identities(issuer TEXT,subject TEXT,PRIMARY KEY(issuer,subject));
\ir ../src/storage/sql/shared_spaces.sql
\ir ../docs/shared-space-scope-review.sql

INSERT INTO local_accounts VALUES ('owner'),('member'),('other'),('foreign');
INSERT INTO shared_spaces VALUES ('space','owner','Room',1,'space-epoch'),
    ('legacy','owner','Legacy',1,'legacy-epoch'),('foreign-space','foreign','Foreign',1,'foreign-epoch');
INSERT INTO scope_preview_owned_slot VALUES ('owner','space'),('foreign','foreign-space');
INSERT INTO scope_preview_revision VALUES ('space',1,0);
INSERT INTO shared_space_members VALUES ('space','member',1,'member-v1'),('space','other',1,'other-v1');
INSERT INTO shared_space_device_requests VALUES ('space','d1','owner','share1',1,NULL),
    ('space','d2','owner','share2',1,NULL),('space','pending','owner','share3',1,NULL);
INSERT INTO shared_space_device_consents VALUES ('share1','receipt1','{}',1),('share2','receipt2','{}',1);
INSERT INTO scope_preview_pool_edge VALUES ('space','d1',1),('space','d2',1),('space','pending',1);
INSERT INTO scope_preview_member_edge VALUES
    ('space','member','member-v1','d1',1),('space','member','member-v1','d2',1),
    ('space','member','member-v1','pending',1),('space','other','other-v1','d1',1);
INSERT INTO scope_preview_instance VALUES
    ('old1','space','owner','member','member-v1','d1','share1','receipt1',1,NULL),
    ('old2','space','owner','member','member-v1','d2','share2','receipt2',1,NULL),
    ('other1','space','owner','other','other-v1','d1','share1','receipt1',1,NULL),
    ('pending1','space','owner','member','member-v1','pending','share3','receipt3',1,NULL);

DO $$
BEGIN
    IF (SELECT count(*) FROM scope_preview_read_projection WHERE member_account_id='member') <> 2 THEN
        RAISE EXCEPTION 'pending intent or unrelated device leaked';
    END IF;
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection WHERE member_account_id='foreign') THEN
        RAISE EXCEPTION 'foreign account leaked';
    END IF;
    BEGIN
        INSERT INTO scope_preview_owned_slot VALUES ('owner','legacy');
        RAISE EXCEPTION 'multiple active owner slots accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO scope_preview_instance VALUES ('cross','space','foreign','member','member-v1','distinct-device','distinct-share','distinct-receipt',1,NULL);
        RAISE EXCEPTION 'foreign owner accepted';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
END $$;

UPDATE scope_preview_instance SET revoked=2 WHERE instance_epoch='old1';
DELETE FROM scope_preview_member_edge WHERE member_account_id='member' AND device_id='d1';
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection WHERE instance_epoch='old1') OR
       NOT EXISTS(SELECT 1 FROM scope_preview_read_projection WHERE instance_epoch='other1') THEN
        RAISE EXCEPTION 'selective revoke affected wrong instance';
    END IF;
END $$;
INSERT INTO scope_preview_member_edge VALUES ('space','member','member-v1','d1',1);
INSERT INTO scope_preview_instance VALUES ('new1','space','owner','member','member-v1','d1','share1','receipt1',3,NULL);
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection WHERE instance_epoch='old1') OR
       NOT EXISTS(SELECT 1 FROM scope_preview_read_projection WHERE instance_epoch='new1') THEN
        RAISE EXCEPTION 'fresh grant revived old epoch or failed fresh epoch';
    END IF;
    BEGIN
        INSERT INTO scope_preview_instance VALUES ('old1','space','owner','member','member-v1','d1','share1','receipt1',3,NULL);
        RAISE EXCEPTION 'old instance ID reused';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
END $$;
UPDATE scope_preview_revision SET frozen=1 WHERE space_id='space';
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection) THEN RAISE EXCEPTION 'frozen scope leaked'; END IF;
END $$;
UPDATE scope_preview_revision SET frozen=0, revision=2 WHERE space_id='space';
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection) THEN RAISE EXCEPTION 'stale revision leaked'; END IF;
END $$;
UPDATE scope_preview_pool_edge SET revision=2 WHERE space_id='space';
UPDATE scope_preview_member_edge SET revision=2 WHERE space_id='space';
UPDATE shared_space_members SET epoch='member-v2' WHERE space_id='space' AND account_id='member';
UPDATE shared_space_device_consents SET receipt_id='replacement' WHERE share_epoch='share1';
DO $$
BEGIN
    IF EXISTS(SELECT 1 FROM scope_preview_read_projection) THEN RAISE EXCEPTION 'old membership or receipt survived'; END IF;
END $$;
ROLLBACK;
\echo 'PASS review-only PostgreSQL scope projection semantics'
