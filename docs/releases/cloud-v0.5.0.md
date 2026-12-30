# Cloud v0.5.0

- PostgreSQL-backed Cloud clustering with authenticated TLS NATS control routing,
  explicit private peer connectivity, generation-fenced device ownership, and
  coordinated draining/rolling handoffs. Drain a node before updating it;
  active non-migratable work must finish or explicitly interrupt rather than
  being moved or replayed as an arbitrary process. Interrupted commit outcomes
  remain explicit. The first conversion from a standalone PostgreSQL Cloud
  to cluster mode requires stopping the old exclusive instance first.
- Device grouping is available in the dashboard and MCP device listing. Shared
  spaces are distinct from personal groups: owners select individual devices,
  invite verified member accounts and withdraw access; one device may belong
  to multiple spaces without duplicate device records.
- Shared calls retain the member's own OAuth family, exact space/member/device
  consent and native agent generation. Device owners retain physical ownership
  and explicitly approve sharing locally. Existing local and OAuth permissions
  remain enforced; independent member and owner sessions are not substituted.
- Shared runtime supports delegated ordinary file/command/process operations,
  asynchronous result polling, and relay device-to-device copying across Cloud
  nodes. Shared result data remains ephemeral; audit records capture actual actor
  and outcome without storing command/file payload. Revocation prevents further
  access and cancels matching active work without affecting unrelated families.
- Standalone named HTTPS tenant deployments support shared raw upload/download
  using both the exact authenticated bearer and per-transfer capability. Clustered
  deployments explicitly refuse shared HTTP attachments in this release; shared
  device-to-device copying remains available. External provider attachment import
  is unchanged for personal devices and is not enabled for delegated devices.
- SQLite standalone remains supported. Production cluster mode requires
  PostgreSQL, TLS NATS and validated private peer configuration; existing device
  pairings and independent platform update streams are retained.
- CI builds each pinned native executable once per required profile and reuses it
  for real cross-node, standalone, local-consent and backward-compatibility
  fixtures. This release requires the matching v0.5.0 Agents for shared access;
  older Agents retain existing personal behavior and do not advertise sharing.
