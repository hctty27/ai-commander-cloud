CREATE OR REPLACE FUNCTION guard_signup_oidc_mail() RETURNS trigger LANGUAGE plpgsql AS $aic$
BEGIN
    IF EXISTS(SELECT 1 FROM aic_auth.shared_space_oidc_mail p
              WHERE p.email=NEW.email AND p.verified>0 AND p.account_id<>NEW.account_id) THEN
        RAISE EXCEPTION 'account email already claimed' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$aic$;
DO $aic$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='local_account_mail'::regclass
                      AND tgname='signup_oidc_mail_guard' AND NOT tgisinternal) THEN
        CREATE TRIGGER signup_oidc_mail_guard BEFORE INSERT ON local_account_mail
        FOR EACH ROW EXECUTE FUNCTION guard_signup_oidc_mail();
    END IF;
END;
$aic$;
