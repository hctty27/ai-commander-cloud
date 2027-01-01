# Cloud v0.7.0

## Membership

- Two straightforward plans: Free has a configurable default 20,000 monthly MCP calls; Pro has unlimited monthly calls and device memory. Both support device binding, groups, shared spaces, and file transfers without plan-specific limits. Payment, checkout, and pricing are not integrated; the display price starts unset.
- Account-based registration-anniversary billing cycles and atomic usage reservations/settlements are unchanged. Pro expiry, downgrade, and manual adjustments preserve usage and stored memories; existing legacy explicit overrides are grandfathered until an intentional plan change. Account and device authorization remain enforced. A user can manage/delete existing notes after losing the memory entitlement.
- The commercial switch defaults to inactive for safe mixed-version rolling upgrades. Before activation, old quota and memory behavior remain effective. Activate only after every Cloud node is updated and old nodes are drained; do not downgrade while active. See [membership authority](../membership-commercial.md).

## Independent operator console

- At `/operator`, securely manage users, account access, plan settings, Pro grants/expiry, per-period bonus, aggregate usage, abuse suspensions, and audit records. A single password is supported; configure the same offline-generated Argon2id password hash on all nodes after rolling update. No default password, user signup, payment, or ordinary account/MCP/Agent access. All writes require a reason, CSRF and canonical origin; audit and change are committed together.
- Separate desktop and touch-first mobile layouts with restrained Liquid Glass surfaces, dedicated mobile navigation, account cards, and mobile editing sheets. Actual Chromium and WebKit fixtures cover 320/390-pixel phones, landscape and desktop 1440. Account contents, command output, files, private memories and secrets are not exposed. See [operator console](../operator-console.md).

## Abuse protection

- Per-node request gates isolate expensive login, OAuth, console, MCP, pairing and attachment workloads. Account-level new-work admission is shared atomically across PostgreSQL nodes (SQLite standalone) with bounded cooldown and configurable initial 32 requests/second, burst 128. Both plans are protected; Pro has no monthly cap. Existing recovery/continuation work retains its established authorization checks; denied work does not enter quota or Agent dispatch. Manual call suspension remains reversible and independent of login disabling.
- The operator overview clearly separates shared admission metrics from serving-node ingress and relay payload counters. No payload contents or per-request unbounded history. See [abuse protection](../cloud-abuse-protection.md).

## Upgrade

Cloud-only release. Additive PostgreSQL/SQLite schema initialization and migration compatibility; retain the existing Agent release and Web release channel. During rollout, keep commercial activation disabled. Verify current device access, cluster health, membership migration and both node versions before configuring the single administrator password or activating the commercial switch. Do not commit credentials. The website, separate connection-plane work, Android and all Agent releases are unchanged.
