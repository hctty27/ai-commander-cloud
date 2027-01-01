# Commercial membership authority (payment excluded)

The relay database owns the plan, expiry, configuration, and period-specific bonus. Cloud-authenticated owners and MCP callers use the same authority. PostgreSQL admission and memory checks take a shared account-row lock; operator plan mutations take the exclusive lock. Device memory has no account-shared entitlement mirror, and remains private per account/device.

## Rolling upgrade

Schema initialization is additive. The `membership_config.active=0` seed is intentional: while mixed v0.6.1 and new nodes coexist, prior quotas (10,000 unless explicitly overridden) and memory preferences/entitlement are unchanged. New UI hides commercial status until activation. Stage configuration, roll both nodes, verify old nodes have drained, then atomically set `active=1` (and increment configuration revision). Do not advertise commercial enforcement before both nodes are updated. Do not downgrade to an old Cloud binary with commercial enforcement active.

After activation: Free defaults to 20,000 calls each calendar anniversary cycle (configurable); Pro remains unlimited until its exact expiry timestamp and continues counting usage. Existing legacy explicit quota overrides are grandfathered to prevent unexpected loss of access; the first intentional plan mutation replaces the override. A bonus is applied only to the current specific period. Used and reserved counters are never reset by a plan change; admitted work can settle even if the account has exceeded the Free quota after downgrade.

Device memory is Pro-only when active, independent of the owner's account-wide memory switch. Existing notes remain available to the owner for management and deletion; new notes, AI memory access and automated verification are forbidden without current entitlement. Plan revisions prevent a stale probe claimed before cancellation/renewal from committing after renewal. No devices, shared spaces or transfer size limits are tiered. Price is a display string only; payment and checkout are not implemented.

SQLite attaches the existing protected relay file read-only to the auth store for membership checks. PostgreSQL reads the same authoritative schema and database clock across nodes. SQLite-to-PostgreSQL migration copies membership rows, bonuses and activation status if present; older schemas retain seeded defaults. Existing 7-day call history retention remains unchanged.
