CREATE TABLE IF NOT EXISTS account_membership (
    account_id TEXT PRIMARY KEY REFERENCES tenant_owners(account_id),
    plan TEXT NOT NULL CHECK(plan IN ('free','pro')),
    expires_at BIGINT,
    revision BIGINT NOT NULL CHECK(revision>0),
    CHECK((plan='free' AND expires_at IS NULL) OR (plan='pro' AND expires_at IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS membership_config (
    id BIGINT PRIMARY KEY CHECK(id=1),
    active BIGINT NOT NULL DEFAULT 0 CHECK(active IN (0,1)),
    free_monthly_limit BIGINT NOT NULL CHECK(free_monthly_limit>0),
    pro_price_display TEXT,
    revision BIGINT NOT NULL CHECK(revision>=0)
);
INSERT INTO membership_config(id,free_monthly_limit,revision) VALUES(1,20000,0) ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS account_usage_bonuses (
    account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    period_start BIGINT NOT NULL,
    bonus_calls BIGINT NOT NULL CHECK(bonus_calls>=0),
    PRIMARY KEY(account_id,period_start)
);
