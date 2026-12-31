-- Protect email signup even while a pre-registration binary briefly serves
-- another listener during a rolling update. Existing claims are unchanged.
CREATE TRIGGER IF NOT EXISTS signup_oidc_mail_guard
BEFORE INSERT ON local_account_mail
WHEN EXISTS(SELECT 1 FROM shared_space_oidc_mail p
            WHERE p.email=NEW.email AND p.verified>0 AND p.account_id<>NEW.account_id)
BEGIN
    SELECT RAISE(ABORT,'account email already claimed');
END;
