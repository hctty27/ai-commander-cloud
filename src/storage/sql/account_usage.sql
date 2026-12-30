-- 0 = unlimited entitlement; missing row = default monthly allowance.
CREATE TABLE IF NOT EXISTS account_usage_limits (
    account_id TEXT PRIMARY KEY REFERENCES tenant_owners(account_id),
    monthly_limit BIGINT NOT NULL CHECK(monthly_limit>=0)
);
CREATE TABLE IF NOT EXISTS account_usage_periods (
    account_id TEXT NOT NULL REFERENCES tenant_owners(account_id),
    period_start BIGINT NOT NULL,
    period_end BIGINT NOT NULL CHECK(period_end>period_start),
    used BIGINT NOT NULL CHECK(used>=0),
    reserved BIGINT NOT NULL CHECK(reserved>=0),
    PRIMARY KEY(account_id,period_start)
);
CREATE TABLE IF NOT EXISTS account_usage_reservations (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    period_start BIGINT NOT NULL,
    FOREIGN KEY(account_id,period_start) REFERENCES account_usage_periods(account_id,period_start)
);
