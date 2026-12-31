# Cloud v0.5.5

## Rolling update and cross-node reliability

- Planned drain retires idle public HTTP/1 connections and HTTP/2 streams at the origin while preserving accepted responses. Private peer TLS remains available until work and retained-data gates are sealed. The operator only reports stop readiness after exact peer health and ingress quiescence are verified.
- Fenced native routing and NATS forwarding preserve the original admitted logical call ID. A lost or malformed broker reply is reconciled through PostgreSQL's exact account, OAuth family, device, binding, generation and fence. Existing admitted work is read by its original result ID; it is never replayed. A demonstrably unadmitted request can retarget its same ID once to a distinct confirmed route. Truly unknown outcomes remain explicit and are not automatically replayed.
- Exact terminal personal result payloads move over private authenticated peer TLS before a planned replacement. SQL retains coordination metadata only; the ephemeral contents are not persisted to PostgreSQL. Original result ID, authority, TTL, memory bounds and tenant isolation remain intact. A failed transfer keeps its source and prevents premature stop. Shared results that cannot safely migrate remain on the exact source until their existing valid lease ends; new forwarded immediate results receive a bounded short reply-recovery lease, while existing deferred results retain their normal lease.
- Source-local admission refusals and ambiguous transport outcomes are distinct, including file-transfer no-send errors. Production logs emit bounded reason categories without tool arguments, credentials, tenant/device IDs or result payloads.

- Owner web update status and exact signed offer requests work through either compatible Cloud ingress. Exact route/fence, browser session, CSRF and native consent are revalidated; compact PostgreSQL attempt metadata suppresses duplicate execution and restores status after browser refresh. Older peers report unknown rather than claim a capability. No NATS ACL or Agent wire change is required.

## Authorized clients

- Each exact OAuth authorization has its own row, independent expiry and actions. An optional alias replaces the displayed client name; without an alias, the original client name is shown. Revoking one selected authorization does not revoke another active authorization from the same client. Existing authorizations and client metadata remain unchanged.

## Console refinements

- Shared spaces use a compact responsive selection and action layout that keeps membership, ownership, device sharing and revocation cues visible.
- Connector setup command and MCP URL copy fields have consistent glass styling, retain exact clipboard text, and support desktop and touch layouts.
- Mobile navigation and header are edge-to-edge with a single independently scrolling content pane, safe-area spacing and phone landscape/keyboard handling. Desktop layout remains unchanged.

## Deployment

Cloud-only release; no Agent upgrade, new component, Redis or additional server required. Existing HAProxy, PostgreSQL and NATS deployment remains supported. Apply one node at a time; do not force-stop a drain that is still holding active work, untransferred retained payloads or a non-quiescent ingress. During mixed old/new versions an unsupported handoff fails safely; update the other node before relying on the new migration path.

SQLite standalone behavior remains supported. This release does not add a new public MCP tool or change the existing Agent wire protocol.
