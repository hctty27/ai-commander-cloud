# Cloud v0.7.2

This integrated release combines the approved product homepage, independent
connection plane, and private device-memory context and maintenance.

## Product homepage

- Public bilingual responsive product page at `/product`, with independent
  same-origin assets. Existing console `/`, OAuth, MCP and installer addresses
  remain unchanged. Agent source remains open; Cloud is a separate product.
  The page links actual historical older-kernel verification and does not imply
  unsupported platforms, downstream marketplace listing or self-hosting.

## Independent connection plane

- PostgreSQL serializable rollbacks during metadata admission now receive a bounded retry of the full transaction, with fresh grant, fence, duplicate and quota checks. Native execution is never replayed, and uncertain commits still fail closed.

- The same Rust Cloud binary can run as unified, business or device connection
  service. Two business nodes and two connection nodes can share one public
  HAProxy/Tunnel, PostgreSQL and TLS NATS. Ordinary business replacement keeps
  Agent WebSocket connections and ongoing native jobs/file streams on the
  connection plane. Exact operation/result identity, quotas and permissions
  remain fenced by durable ownership.
- Compatible Agents can authenticate a standby WebSocket on a distinct live
  connection node before retiring the old one; the standby has no executable
  authority before promotion. Active tasks, retained output and transfer
  receipts stay on the old node until their normal lifecycle permits retirement.
  Operators can inspect blockers or safely abort. Older Agents use the prior
  handoff protocol. Planned updates are distinct from arbitrary crashes; this
  does not promise zero-latency migration or live migration of open native
  handles. See [connection-plane rollout and rollback](../architecture/connection-plane.md).

## Mobile console refinements

- Mobile Devices, Shared Spaces and AI Clients follow the Account page's
  grouped card style. Compact update indications preserve normal row height.
  Single-choice menus retain selected highlighting and accessibility semantics
  without redundant check marks. Desktop layouts remain unchanged.
- The standalone operator page uses the same touch zoom behavior as the user
  console. Navigation switches immediately, renders a centered loading state,
  and ignores previous-view responses so stale data or errors cannot replace
  the current page.

## Device memory

- A compact, bounded private memory context may accompany appropriate ordinary
  metadata responses once per authenticated family/window across business
  nodes. Raw terminal/file output remains unchanged. Verified typed directory
  metadata can maintain reusable facts without another MCP call; no arbitrary
  background shell, credential harvesting or cross-account sharing. Semantic
  notes still use explicit revision-checked memory tools.
- Existing Free/Pro terms, active commercial authority, account usage,
  operator controls, abuse protection, and seven-day call retention remain in
  effect. Schema upgrades are additive. See [memory behavior](../device-memory.md).

Cloud release is independent of the separately versioned Agent components;
the negotiated standby capability requires compatible Agent software.
Follow the staged topology migration, keeping current device access and
commercial settings intact. Do not force-seal active or retained work.
Android, public marketplace submission and payment remain outside this release.
